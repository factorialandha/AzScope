using System.Collections.ObjectModel;
using System.ComponentModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AzScope.App.ViewModels;

/// <summary>
/// A multi-select subscription filter, shown by <c>Views/SubscriptionPickerView</c>. Tick several to show just those;
/// none ticked (or all ticked) shows every subscription. Used by the network diagram and the Resource access page.
/// </summary>
public sealed partial class SubscriptionPicker : ObservableObject
{
    private bool _bulk;

    public ObservableCollection<SubscriptionPick> Picks { get; } = [];

    /// <summary>What the closed picker shows: "All subscriptions (N)", one name, or how many are ticked.</summary>
    [ObservableProperty] private string _text = "All subscriptions";

    /// <summary>Search box in the picker: narrows the list by name or ID. Ticks are kept while hidden.</summary>
    [ObservableProperty] private string _search = "";

    /// <summary>Raised once per change of the ticked set (a bulk change raises it once).</summary>
    public event Action? Changed;

    /// <summary>The ticked subscription IDs, or null when none or all are ticked, meaning every subscription.</summary>
    public HashSet<string>? SelectedIds
    {
        get
        {
            var ticked = Picks.Where(c => c.IsSelected).Select(c => c.Id).ToList();
            if (ticked.Count == 0 || ticked.Count == Picks.Count) return null;
            return new HashSet<string>(ticked, StringComparer.OrdinalIgnoreCase);
        }
    }

    /// <summary>True when the subscription passes the filter.</summary>
    public bool Includes(string subscriptionId) => SelectedIds is not { } ids || ids.Contains(subscriptionId);

    /// <summary>Replaces the list. With <paramref name="keepTicks"/>, subscriptions ticked before stay ticked. Does not raise <see cref="Changed"/>.</summary>
    public void Load(IEnumerable<(string Id, string Name)> subscriptions, bool keepTicks = false)
    {
        var before = keepTicks ? Picks.Where(c => c.IsSelected).Select(c => c.Id).ToHashSet(StringComparer.OrdinalIgnoreCase) : [];
        _bulk = true;
        foreach (var c in Picks) c.PropertyChanged -= Pick_Changed;
        Picks.Clear();
        foreach (var (id, name) in subscriptions)
        {
            var c = new SubscriptionPick(id, name) { IsSelected = before.Contains(id) };
            c.PropertyChanged += Pick_Changed;
            Picks.Add(c);
        }
        _bulk = false;
        Search = "";
        UpdateText();
    }

    public void Clear() => Load([]);

    partial void OnSearchChanged(string value)
    {
        var q = value.Trim();
        foreach (var c in Picks)
            c.IsShown = q.Length == 0 || c.Name.Contains(q, StringComparison.OrdinalIgnoreCase) || c.Id.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private void Pick_Changed(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName != nameof(SubscriptionPick.IsSelected) || _bulk) return;
        UpdateText();
        Changed?.Invoke();
    }

    /// <summary>Clears every tick, so every subscription shows again.</summary>
    [RelayCommand]
    private void ShowAll() => SetTicks(_ => false);

    /// <summary>Ticks only this subscription, for a quick look at one.</summary>
    [RelayCommand]
    private void ShowOnly(SubscriptionPick? only)
    {
        if (only is not null) SetTicks(c => ReferenceEquals(c, only));
    }

    private void SetTicks(Func<SubscriptionPick, bool> ticked)
    {
        bool changed = false;
        _bulk = true;
        foreach (var c in Picks)
        {
            bool want = ticked(c);
            if (c.IsSelected != want) { c.IsSelected = want; changed = true; }
        }
        _bulk = false;
        if (!changed) return;
        UpdateText();
        Changed?.Invoke();
    }

    private void UpdateText()
    {
        var ticked = Picks.Where(c => c.IsSelected).ToList();
        Text = ticked.Count == 0 || ticked.Count == Picks.Count ? $"All subscriptions ({Picks.Count})"
            : ticked.Count == 1 ? ticked[0].Name
            : $"{ticked.Count} of {Picks.Count} subscriptions";
    }
}
