using System.Windows;
using System.Windows.Input;
using AzScope.App.Services;
using AzScope.Core.Analysis;

namespace AzScope.App.Views;

/// <summary>One place Ctrl+K can jump to. Key is a rail row's Uid for a view, or a subnet's resource ID.</summary>
public sealed record GoToItem(string Label, string Detail, string Kind, string Key, bool IsSubnet, string? Prefix = null);

/// <summary>Ctrl+K: type to jump to any view, or to a subnet by name, VNet, subscription or an IP address it holds.</summary>
public partial class GoToWindow : Window
{
    private readonly IReadOnlyList<GoToItem> _items;

    public GoToItem? Picked { get; private set; }

    public GoToWindow(IReadOnlyList<GoToItem> items)
    {
        _items = items;
        InitializeComponent();
        SourceInitialized += (_, _) => ThemeManager.ApplyTitleBar(this);
        Loaded += (_, _) => { Filter(); QueryBox.Focus(); };
    }

    private void Query_Changed(object sender, System.Windows.Controls.TextChangedEventArgs e) => Filter();

    private void Filter()
    {
        var q = QueryBox.Text.Trim();
        // An address (10.20.4.7) or prefix (10.20.4.0/24) finds the subnets that hold it.
        IpPrefix probe = default;
        var isAddress = q.Length > 0 && IpPrefix.TryParse(q.Contains('/') ? q : q + (q.Contains(':') ? "/128" : "/32"), out probe);
        var matches = _items.Where(i => q.Length == 0
                || i.Label.Contains(q, StringComparison.OrdinalIgnoreCase)
                || i.Detail.Contains(q, StringComparison.OrdinalIgnoreCase)
                || (isAddress && i.Prefix is not null && IpPrefix.TryParse(i.Prefix, out var p) && p.Contains(probe)))
            .Take(201).ToList();
        bool truncated = matches.Count > 200;
        if (truncated) matches.RemoveAt(200);
        ResultList.ItemsSource = matches;
        if (matches.Count > 0) ResultList.SelectedIndex = 0;
        HintText.Text = matches.Count == 0 ? "Nothing matches. Try a view name, a subnet or VNet name, or an IP address."
            : truncated ? "Showing the first 200 matches. Refine the search to see more."
            : "Enter opens the selected match. Up and Down move through the list. Esc closes.";
    }

    private void Query_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        var count = ResultList.Items.Count;
        switch (e.Key)
        {
            case Key.Down when count > 0: ResultList.SelectedIndex = Math.Min(count - 1, ResultList.SelectedIndex + 1); ResultList.ScrollIntoView(ResultList.SelectedItem); e.Handled = true; break;
            case Key.Up when count > 0: ResultList.SelectedIndex = Math.Max(0, ResultList.SelectedIndex - 1); ResultList.ScrollIntoView(ResultList.SelectedItem); e.Handled = true; break;
            case Key.Enter: Pick(); e.Handled = true; break;
            case Key.Escape: DialogResult = false; e.Handled = true; break;
        }
    }

    private void Result_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) { Pick(); e.Handled = true; }
    }

    private void Result_DoubleClick(object sender, MouseButtonEventArgs e) => Pick();

    private void Pick()
    {
        if (ResultList.SelectedItem is not GoToItem item) return;
        Picked = item;
        DialogResult = true;
    }
}
