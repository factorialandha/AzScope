using AzScope.Core.Access;
using CommunityToolkit.Mvvm.ComponentModel;

namespace AzScope.App.ViewModels;

/// <summary>
/// Users tab: "Read all" reads the audit log of everyone in the list who hasn't been read from the chosen source yet,
/// one person after another, off the UI thread. The grid fills in as each person is done; Stop keeps what was read.
/// </summary>
public sealed partial class AccessViewModel
{
    private CancellationTokenSource? _readAll;

    /// <summary>Everyone in the list is being read.</summary>
    [ObservableProperty] private bool _isReadingAll;
    /// <summary>"Reading 3 of 25: Alice Example…", or what the last Read all did.</summary>
    [ObservableProperty] private string _readAllStatus = "";
    /// <summary>0 to 1, for the progress bar.</summary>
    [ObservableProperty] private double _readAllProgress;

    /// <summary>Read all is offered while anyone listed still needs reading from the chosen source.</summary>
    public bool CanReadAll => !IsReadingAll && View == AccessView.LeastPrivilege && main.Identity is { Meta.IsSample: false, Access: { } a }
        && Unread(a).Count > 0 && (!UseWorkspace || SelectedWorkspace is not null);

    partial void OnIsReadingAllChanged(bool value) => OnPropertyChanged(nameof(CanReadAll));

    /// <summary>The listed people (search and filter applied) whose log hasn't been read from the chosen source yet.</summary>
    private List<(string Id, string Name)> Unread(AccessReport a)
    {
        var source = UseWorkspace ? AuditSource.Workspace : AuditSource.Graph;
        return Rows.Where(r => r.PrincipalId.Length > 0 && AuditLookup.Needed(a, r.PrincipalId, source))
            .Select(r => (r.PrincipalId, r.Principal)).DistinctBy(x => x.PrincipalId, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Reads everyone still unread, in list order (riskiest first). One person at a time keeps Graph from throttling.</summary>
    public async Task ReadAll()
    {
        if (IsReadingAll || main.Identity is not { Access: { } access } snap || snap.Meta.IsSample) return;
        var people = Unread(access);
        if (people.Count == 0) return;
        var useWorkspace = UseWorkspace;
        var workspace = SelectedWorkspace;
        if (useWorkspace && workspace is null) { ReadAllStatus = "Choose a workspace first."; return; }
        _lookup?.Cancel();   // a single lookup in flight would read the same log twice
        var cts = _readAll = new CancellationTokenSource();
        IsReadingAll = true;
        ReadAllProgress = 0;
        int done = 0, failed = 0;
        string? stoppedWhy = null;
        try
        {
            using var graph = useWorkspace ? null : main.CreateGraphClient();
            using var la = useWorkspace ? main.CreateLogAnalyticsClient() : null;
            foreach (var (id, name) in people)
            {
                if (cts.IsCancellationRequested) break;
                ReadAllStatus = $"Reading {done + 1} of {people.Count}: {name}…";
                var why = await Task.Run(() => useWorkspace
                    ? AuditLookup.ReadAsync(la!, workspace!, access, id, DateTimeOffset.UtcNow, cts.Token)
                    : AuditLookup.ReadAsync(graph!, access, id, DateTimeOffset.UtcNow, new AuditReadOptions { Stop = () => cts.IsCancellationRequested }, cts.Token), cts.Token);
                if (!ReferenceEquals(main.Identity?.Access, access)) { ReadAllStatus = ""; return; }   // another snapshot opened meanwhile
                done++;
                if (why is not null) failed++;
                ReadAllProgress = (double)done / people.Count;
                await RefreshAsync(force: true);   // the grid fills in as each person is read
                // A refusal (a missing permission or licence) applies to everyone: stop and say why.
                if (!useWorkspace && access.Entra is { AuditRead: false }) { stoppedWhy = why; break; }
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { stoppedWhy = AzScope.Core.Auth.DelegatedCredential.CleanMessage(ex.Message); }
        finally
        {
            if (ReferenceEquals(_readAll, cts)) _readAll = null;
            cts.Dispose();
            IsReadingAll = false;
        }
        var source = useWorkspace ? $"{workspace!.Name}" : "Microsoft Graph";
        ReadAllStatus = stoppedWhy is not null ? $"Stopped after {done} of {people.Count}: {stoppedWhy}"
            : done < people.Count ? $"Stopped. Read {done} of {people.Count} from {source}; the rest are still marked Not read yet."
            : $"Read {done} {(done == 1 ? "person" : "people")} from {source}{(failed > 0 ? $"; {failed} couldn't be read in full (select one to see why)" : "")}.";
        OnPropertyChanged(nameof(CanReadAll));
    }

    public void StopReadAll() => _readAll?.Cancel();
}
