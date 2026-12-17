using System.Collections.ObjectModel;
using AzScope.Core.Analysis;
using CommunityToolkit.Mvvm.ComponentModel;

namespace AzScope.App.ViewModels;

/// <summary>One failing resource in the Guardrails detail panel.</summary>
public sealed record GuardFailureRow(string Resource, string What, string Why, string Evidence, string? ResourceId)
{
    public bool HasEvidence => Evidence.Length > 0;
    public bool CanShow => ResourceId is not null;
}

/// <summary>One rule in one subscription: a Pass, Fail or n/a button in the matrix.</summary>
public sealed partial class GuardCellRow : ObservableObject
{
    public required string RuleTitle { get; init; }
    public required string Subscription { get; init; }
    public required string Status { get; init; }          // Pass, Fail, NotApplicable
    public required string Note { get; init; }
    /// <summary>The Azure Policy behind the rule in this subscription, or empty when policy wasn't read.</summary>
    public string Policy { get; init; } = "";
    public bool HasPolicy => Policy.Length > 0;
    public required IReadOnlyList<GuardFailureRow> Failures { get; init; }

    [ObservableProperty] private bool _ruleEnabled;
    [ObservableProperty] private bool _isSelected;

    public string Label => Status switch { "Fail" => $"Fail · {Failures.Count}", "Pass" => "Pass", _ => "n/a" };
    public string AutomationName => $"{RuleTitle}, {Subscription}: {Label}";
}

/// <summary>One guardrail rule as a row of the matrix, with its on/off switch.</summary>
public sealed partial class GuardRuleRow(GuardrailsViewModel owner, string id) : ObservableObject
{
    public string Id { get; } = id;
    public required string Title { get; init; }
    public required string Description { get; init; }
    public required IReadOnlyList<GuardCellRow> Cells { get; init; }

    [ObservableProperty] private bool _enabled;

    partial void OnEnabledChanged(bool value)
    {
        foreach (var c in Cells) c.RuleEnabled = value;
        owner.RuleToggled(this);
    }
}

/// <summary>
/// The Guardrails tab (F3): landing-zone rules by subscription, with the failing resources of the picked cell.
/// Snapshot only. Turning a rule off only hides it from the count and the export; nothing in Azure changes.
/// </summary>
public sealed partial class GuardrailsViewModel(MainViewModel main) : ObservableObject
{
    private object? _loadedFor;
    private bool _loading;

    [ObservableProperty] private bool _hasSnapshot;
    [ObservableProperty] private string _headline = "Open or scan a snapshot to check it against the guardrails.";
    [ObservableProperty] private GuardCellRow? _selected;

    public ObservableCollection<string> Subscriptions { get; } = [];
    public ObservableCollection<GuardRuleRow> Rules { get; } = [];
    public bool HasSelection => Selected is not null;
    public bool SelectedFails => Selected?.Status == "Fail";

    partial void OnSelectedChanged(GuardCellRow? oldValue, GuardCellRow? newValue)
    {
        if (oldValue is not null) oldValue.IsSelected = false;
        if (newValue is not null) newValue.IsSelected = true;
        OnPropertyChanged(nameof(HasSelection));
        OnPropertyChanged(nameof(SelectedFails));
    }

    /// <summary>Recomputes when a different snapshot is open; a redraw of the same one keeps the selection.</summary>
    /// The rules are evaluated on a worker thread so the window stays responsive; only the results are applied here.
    public async void Refresh(bool force = false)
    {
        var snap = main.Snapshot;
        if (!force && ReferenceEquals(snap, _loadedFor)) return;
        _loadedFor = snap;
        HasSnapshot = snap is not null;
        GuardrailReport report;
        try { report = await Task.Run(main.Guardrails); }
        catch (Exception ex) { Headline = $"Could not evaluate the guardrails: {ex.Message}"; return; }
        if (!ReferenceEquals(main.Snapshot, snap)) return;   // a newer snapshot opened while this ran

        _loading = true;
        Selected = null;
        Subscriptions.Clear();
        foreach (var s in report.Subscriptions) Subscriptions.Add(s.Name.Length > 0 ? s.Name : s.Id);
        Rules.Clear();
        foreach (var r in report.Results)
        {
            var cells = r.Cells.Select(c => new GuardCellRow
            {
                RuleTitle = r.Rule.Title,
                Subscription = c.SubscriptionName.Length > 0 ? c.SubscriptionName : c.SubscriptionId,
                Status = c.Status.ToString(),
                Note = c.Note,
                Policy = c.Policy ?? "",
                Failures = c.Failures.Select(f => new GuardFailureRow(f.Resource, f.What, f.Why, f.Evidence?.ToString() ?? "", f.ResourceId)).ToList(),
                RuleEnabled = r.Enabled,
            }).ToList();
            Rules.Add(new GuardRuleRow(this, r.Rule.Id) { Title = r.Rule.Title, Description = r.Rule.Description, Cells = cells, Enabled = r.Enabled });
        }
        _loading = false;

        Headline = snap is null ? "Open or scan a snapshot to check it against the guardrails." : report.Summary;
        Selected = Rules.Where(r => r.Enabled).SelectMany(r => r.Cells).FirstOrDefault(c => c.Status == "Fail");
    }

    /// <summary>Saves the switch and refreshes the header. The rows stay, so keyboard focus stays on the switch.</summary>
    internal async void RuleToggled(GuardRuleRow rule)
    {
        if (_loading) return;
        main.SetGuardrailEnabled(rule.Id, rule.Enabled);
        try { Headline = (await Task.Run(main.Guardrails)).Summary; } catch (Exception ex) { Headline = ex.Message; }
        if (!rule.Enabled && Selected is not null && rule.Cells.Contains(Selected)) Selected = null;
    }

    public Task<string> CsvAsync() => Task.Run(main.GuardrailsCsv);
}
