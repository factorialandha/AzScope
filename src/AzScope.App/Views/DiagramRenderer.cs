using System.IO;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Automation.Provider;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using AzScope.Core.Export;
using AzScope.Core.Layout;
using WpfPath = System.Windows.Shapes.Path;

namespace AzScope.App.Views;

/// <summary>
/// Draws the shared <see cref="Diagram"/> layout onto a WPF canvas, so what you see matches the
/// Visio and draw.io exports. Colours come from theme tokens (resource references), so switching
/// light/dark restyles the diagram without redrawing it.
/// </summary>
public static class DiagramRenderer
{
    private static readonly Dictionary<string, BitmapImage?> IconCache = [];

    /// <summary>
    /// Draws the diagram. A click on an item or line calls back so the window can highlight it (see <see cref="DiagramFocus"/>);
    /// dragging an item moves it and everything inside it, with its lines following, and reports the move when dropped.
    /// </summary>
    public static void Render(Canvas canvas, Diagram d, ISet<DiagramLayer> hidden, string? selectedSubnetKey, DiagramFocus? focus, DiagramEvents ev)
    {
        canvas.Children.Clear();
        canvas.Width = d.Width;
        canvas.Height = d.Height + 10;
        canvas.Background = Brushes.Transparent; // so a click on empty space reaches the canvas and clears the highlight
        var lit = DiagramFocus.LitFor(d, focus);
        var hosts = new Dictionary<string, DiagramNode>(StringComparer.OrdinalIgnoreCase);
        var children = d.Shapes.Where(s => s.ParentId is not null).ToLookup(s => s.ParentId!, StringComparer.OrdinalIgnoreCase);
        var lines = new List<LineParts>();

        foreach (var s in d.Shapes)
        {
            bool selected = s.Kind == ShapeKind.Subnet && s.Id == selectedSubnetKey;
            bool focused = focus is not null && focus.Shapes.Contains(s.Id);
            var host = new DiagramNode { Width = s.W, Height = s.H, Background = Brushes.Transparent, Key = s.Id, IsSubnet = s.Kind == ShapeKind.Subnet };
            var box = new Rectangle
            {
                RadiusX = s.Kind == ShapeKind.Subnet ? 4 : 6, RadiusY = s.Kind == ShapeKind.Subnet ? 4 : 6,
                StrokeThickness = selected || focused ? 2.5 : 1.25,
            };
            string fill, stroke;
            bool dashed = false;
            var key = s.Id;
            switch (s.Kind)
            {
                case ShapeKind.Subscription when DiagramLayout.IsFolded(s):
                case ShapeKind.Vnet when DiagramLayout.IsFolded(s):
                    // A folded spoke: a card that opens in place, by click or by keyboard.
                    fill = s.Warning ? "WarnSoft" : "Panel"; stroke = focused ? "Ring" : s.Warning ? "Warn" : "Text2"; dashed = s.Kind == ShapeKind.Subscription;
                    host.Focusable = true;
                    host.FocusVisualStyle = (Style)Application.Current.FindResource("FocusRing");
                    AutomationProperties.SetName(host, $"Spoke {(s.Kind == ShapeKind.Vnet ? "VNet" : "subscription")} {s.Label}, folded, {string.Join(", ", s.Lines)}");
                    AutomationProperties.SetHelpText(host, "Press Enter to open this spoke and draw its subnets.");
                    host.Activate = () => ev.ShapeClick(key);
                    host.KeyDown += (_, e) => { if (e.Key is Key.Enter or Key.Space) { ev.ShapeClick(key); e.Handled = true; } };
                    host.GotKeyboardFocus += (_, _) => host.BringIntoView();
                    break;
                case ShapeKind.Subscription:
                case ShapeKind.ExternalColumn:
                case ShapeKind.EdgeGroup:
                    fill = ""; stroke = "Text2"; dashed = true;
                    AutomationProperties.SetName(host, s.Kind == ShapeKind.Subscription ? $"Subscription {s.Label}" : s.Label);
                    break;
                case ShapeKind.Vnet:
                    fill = "Muted"; stroke = focused ? "Ring" : "Border";
                    AutomationProperties.SetName(host, $"Virtual network {s.Label}");
                    break;
                case ShapeKind.Subnet:
                    fill = s.Warning ? "WarnSoft" : "Panel";
                    stroke = selected || focused ? "Ring" : s.Warning ? "Warn" : "Text2";
                    host.Focusable = true;
                    host.FocusVisualStyle = (Style)Application.Current.FindResource("FocusRing");
                    AutomationProperties.SetName(host, $"Subnet {s.Label}, {string.Join(", ", s.Lines)}");
                    AutomationProperties.SetHelpText(host, "Press Enter to trace this subnet's paths. Arrow keys move to the nearest subnet. Drag to move it.");
                    if (selected) AutomationProperties.SetItemStatus(host, "Selected");
                    host.Activate = () => ev.ShapeClick(key);
                    host.KeyDown += (_, e) => { if (e.Key is Key.Enter or Key.Space) { ev.ShapeClick(key); e.Handled = true; } };
                    // Keep the focused subnet on screen when tabbing through a large diagram.
                    host.GotKeyboardFocus += (_, _) => host.BringIntoView();
                    break;
                default:
                    // Appliances flagged by the layout (a public App Gateway without WAF) look like warning subnets.
                    fill = s.Warning ? "WarnSoft" : "Panel";
                    stroke = focused ? "Ring" : s.Warning ? "Warn" : s.External ? "Text2" : "Text"; dashed = s.External;
                    AutomationProperties.SetName(host, $"{s.Label}, {string.Join(", ", s.Lines)}{(s.Warning ? ", warning" : "")}");
                    if (DiagramLayout.IsGroupId(s.Id))
                    {
                        // "N more resources" opens in place, by click or by keyboard.
                        host.Focusable = true;
                        host.FocusVisualStyle = (Style)Application.Current.FindResource("FocusRing");
                        AutomationProperties.SetHelpText(host, s.Label == "Show fewer" ? "Press Enter to fold these resources back into a summary." : "Press Enter to show every resource in this subnet.");
                        host.Activate = () => ev.ShapeClick(key);
                        host.KeyDown += (_, e) => { if (e.Key is Key.Enter or Key.Space) { ev.ShapeClick(key); e.Handled = true; } };
                        host.GotKeyboardFocus += (_, _) => host.BringIntoView();
                    }
                    break;
            }
            if (fill.Length > 0) box.SetResourceReference(Shape.FillProperty, fill);
            box.SetResourceReference(Shape.StrokeProperty, stroke);
            if (dashed) box.StrokeDashArray = [5, 3];
            host.Children.Add(box);
            host.Children.Add(Content(s, ev));
            host.HasControls = DiagramLayout.IsSpoke(s) && !DiagramLayout.IsFolded(s);
            host.ToolTip = DiagramLayout.IsFolded(s) ? $"{s.ResourceId}\nClick to open this spoke" : s.ResourceId;
            host.Opacity = DiagramFocus.ShapeOpacity(s, lit);
            bool background = s.Kind is ShapeKind.Subscription or ShapeKind.Vnet or ShapeKind.ExternalColumn or ShapeKind.EdgeGroup && !DiagramLayout.IsFolded(s);
            host.Cursor = background ? null : Cursors.Hand;
            Canvas.SetLeft(host, s.X);
            Canvas.SetTop(host, s.Y);
            canvas.Children.Add(host);
            hosts[s.Id] = host;
            // A click highlights the item and a drag moves it. A box (subscription, VNet, group) moves by its title strip;
            // the rest of it is empty space, where a drag pans the view and a click clears the highlight (see MainWindow).
            double grab = background ? Math.Min(s.H, s.Kind == ShapeKind.Vnet ? DiagramLayout.HeaderH : 34) : double.PositiveInfinity;
            AttachDrag(canvas, host, s, d, hosts, children, lines, () => { if (background) ev.Clear(); else ev.ShapeClick(key); }, ev, grab);
        }

        foreach (var c in d.Connectors)
        {
            if (hidden.Contains(c.Layer)) continue;
            var a = d.Find(c.FromId); var b = d.Find(c.ToId);
            if (a is null || b is null) continue;
            if (c.Points.Count < 2) continue;
            // Same route and emphasis as the exports: the focused item's lines are bold, the rest fade.
            var (on, width, opacity) = DiagramFocus.Emphasis(c, focus);
            var brushKey = BrushKey(c.Layer);
            var parts = new LineParts(c, a, b);
            var geo = Geometry.Parse(DiagramLayout.PathData(c.Points));
            parts.Path = new WpfPath { Data = geo, StrokeThickness = width, Opacity = opacity, IsHitTestVisible = false };
            parts.Path.SetResourceReference(Shape.StrokeProperty, brushKey);
            if (c.Dashed) parts.Path.StrokeDashArray = [4, 3];
            canvas.Children.Add(parts.Path);
            // A wide invisible stroke on top makes the line easy to click.
            var id = c.Id;
            parts.Hit = new WpfPath { Data = geo, StrokeThickness = 12, Stroke = Brushes.Transparent, Cursor = Cursors.Hand, ToolTip = Tip(c) };
            parts.Hit.MouseLeftButtonUp += (_, e) => { ev.ConnectorClick(id); e.Handled = true; };
            canvas.Children.Add(parts.Hit);

            if (c.Layer != DiagramLayer.Peering)
            {
                parts.Head = new Polygon { Opacity = opacity, IsHitTestVisible = false };
                parts.Head.SetResourceReference(Shape.FillProperty, brushKey);
                PlaceHead(parts.Head, c.Points);
                canvas.Children.Add(parts.Head);
            }
            if (c.Label.Length > 0)
            {
                var t = new TextBlock { Text = c.Label, FontSize = 11, FontWeight = on ? FontWeights.SemiBold : FontWeights.Medium, Padding = new Thickness(3, 0, 3, 0), IsHitTestVisible = false, Opacity = focus is null || on ? 1 : 0.3 };
                t.SetResourceReference(TextBlock.ForegroundProperty, brushKey);
                t.SetResourceReference(TextBlock.BackgroundProperty, "Bg");
                t.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
                Canvas.SetLeft(t, c.LabelX - t.DesiredSize.Width / 2);
                Canvas.SetTop(t, c.LabelY - t.DesiredSize.Height / 2);
                canvas.Children.Add(t);
                parts.Label = t;
            }
            lines.Add(parts);
        }
    }

    private sealed class LineParts(DiagramConnector c, DiagramShape a, DiagramShape b)
    {
        public DiagramConnector C { get; } = c;
        public DiagramShape A { get; } = a;
        public DiagramShape B { get; } = b;
        public WpfPath Path { get; set; } = null!;
        public WpfPath Hit { get; set; } = null!;
        public Polygon? Head { get; set; }
        public TextBlock? Label { get; set; }
    }

    // Arrow head at the end of the route, pointing along its last run.
    private static void PlaceHead(Polygon head, IReadOnlyList<DiagramPoint> pts)
    {
        var end = pts[^1]; var before = pts[^2];
        double dx = end.X - before.X, dy = end.Y - before.Y, len = Math.Max(0.001, Math.Sqrt(dx * dx + dy * dy));
        double ux = dx / len, uy = dy / len;
        head.Points = [new Point(end.X, end.Y), new Point(end.X - 9 * ux - 5 * uy, end.Y - 9 * uy + 5 * ux), new Point(end.X - 9 * ux + 5 * uy, end.Y - 9 * uy - 5 * ux)];
    }

    /// <summary>
    /// Click or drag on a shape. Past a few pixels it is a drag: the shape and everything inside it follow the mouse and
    /// their lines are redrawn as simple elbows; on release the window stores the move and routes the lines properly.
    /// </summary>
    private static void AttachDrag(Canvas canvas, DiagramNode host, DiagramShape s, Diagram d, Dictionary<string, DiagramNode> hosts,
        ILookup<string, DiagramShape> children, List<LineParts> lines, Action click, DiagramEvents ev, double grab)
    {
        Point start = default;
        bool dragging = false;
        HashSet<string>? moving = null;
        if (!double.IsPositiveInfinity(grab))
        {
            // Only the title strip shows the move cursor; below it the canvas's pan cursor applies.
            host.MouseMove += (_, e) => { if (!host.IsMouseCaptured) host.Cursor = e.GetPosition(host).Y <= grab ? Cursors.SizeAll : null; };
            host.MouseLeave += (_, _) => { if (!host.IsMouseCaptured) host.Cursor = null; };
        }
        host.MouseLeftButtonDown += (_, e) =>
        {
            if (e.GetPosition(host).Y > grab) return; // a box's body: let the press reach the canvas, which pans
            start = e.GetPosition(canvas);
            dragging = false;
            host.CaptureMouse();
            e.Handled = true;
        };
        host.MouseMove += (_, e) =>
        {
            if (!host.IsMouseCaptured) return;
            var p = e.GetPosition(canvas);
            double dx = p.X - start.X, dy = p.Y - start.Y;
            if (!dragging && Math.Abs(dx) + Math.Abs(dy) < 5) return;
            if (!dragging)
            {
                dragging = true;
                moving = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var stack = new Stack<DiagramShape>([s]);
                while (stack.Count > 0) { var x = stack.Pop(); if (moving.Add(x.Id)) foreach (var ch in children[x.Id]) stack.Push(ch); }
                foreach (var l in lines.Where(l => moving.Contains(l.A.Id) || moving.Contains(l.B.Id)))
                    if (l.Label is not null) l.Label.Visibility = Visibility.Collapsed;
            }
            foreach (var id in moving!)
                if (hosts.TryGetValue(id, out var h) && d.Find(id) is { } shape) { Canvas.SetLeft(h, shape.X + dx); Canvas.SetTop(h, shape.Y + dy); }
            foreach (var l in lines)
            {
                bool ma = moving.Contains(l.A.Id), mb = moving.Contains(l.B.Id);
                if (!ma && !mb) continue;
                var pts = ma && mb
                    ? l.C.Points.Select(q => new DiagramPoint(q.X + dx, q.Y + dy)).ToList()
                    : Elbow(l.A, ma ? dx : 0, ma ? dy : 0, l.B, mb ? dx : 0, mb ? dy : 0);
                var geo = Geometry.Parse(DiagramLayout.PathData(pts));
                l.Path.Data = geo; l.Hit.Data = geo;
                if (l.Head is not null) PlaceHead(l.Head, pts);
            }
            e.Handled = true;
        };
        host.MouseLeftButtonUp += (_, e) =>
        {
            if (!host.IsMouseCaptured) return;
            host.ReleaseMouseCapture();
            e.Handled = true;
            var p = e.GetPosition(canvas);
            if (dragging) ev.ShapeMoved(s.Id, p.X - start.X, p.Y - start.Y);
            else click();
            dragging = false;
        };
    }

    private static List<DiagramPoint> Elbow(DiagramShape a, double adx, double ady, DiagramShape b, double bdx, double bdy)
    {
        double ax = a.X + adx, ay = a.CenterY + ady, bx = b.X + bdx, by = b.CenterY + bdy;
        bool right = bx + b.W / 2 >= ax + a.W / 2;
        double x1 = right ? ax + a.W : ax, x2 = right ? bx : bx + b.W, mx = (x1 + x2) / 2;
        return [new(x1, ay), new(mx, ay), new(mx, by), new(x2, by)];
    }

    /// <summary>A line's hover text: its label, then its details (such as each DNAT rule), if any.</summary>
    private static string? Tip(DiagramConnector c)
    {
        var parts = (c.Label.Length > 0 ? [c.Label] : new List<string>()).Concat(c.Details).ToList();
        return parts.Count == 0 ? null : string.Join("\n", parts);
    }

    public static string BrushKey(DiagramLayer l) => l switch
    {
        DiagramLayer.Internet => "Internet",
        DiagramLayer.OnPremises => "OnPrem",
        DiagramLayer.EastWest => "EastWest",
        DiagramLayer.Inbound => "Inbound",
        _ => "Peering",
    };

    private static UIElement Content(DiagramShape s, DiagramEvents ev)
    {
        bool folded = DiagramLayout.IsFolded(s);
        bool header = s.Kind is ShapeKind.Subscription or ShapeKind.Vnet or ShapeKind.ExternalColumn or ShapeKind.EdgeGroup;
        double iconSize = s.Kind switch { ShapeKind.Subnet => 18, _ when header => 20, _ => s.H >= 60 ? 26 : 20 };
        var root = new Grid { Margin = new Thickness(header ? 12 : 8, header ? 10 : 7, 8, 6), IsHitTestVisible = s.Kind != ShapeKind.Subnet };
        root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        root.ColumnDefinitions.Add(new ColumnDefinition());
        if (s.Icon is not null && Icon(s.Icon) is { } img)
            root.Children.Add(new Image { Source = img, Width = iconSize, Height = iconSize, Margin = new Thickness(0, 0, 8, 0), VerticalAlignment = VerticalAlignment.Top });
        var text = new StackPanel();
        Grid.SetColumn(text, 1);
        root.Children.Add(text);
        var title = new TextBlock { Text = s.Label, FontWeight = FontWeights.SemiBold, FontSize = header ? 13.5 : 12.5, TextTrimming = TextTrimming.CharacterEllipsis };
        title.SetResourceReference(TextBlock.ForegroundProperty, "Text");
        text.Children.Add(title);
        if (header && !folded)
        {
            if (DiagramLayout.IsSpoke(s))
            {
                // An open spoke folds back to its card from a button in its header.
                root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                var key = s.Id;
                var fold = new Button { Content = "Fold", Style = (Style)Application.Current.FindResource("LinkButton"), VerticalAlignment = VerticalAlignment.Top,
                                        ToolTip = "Fold this spoke to a one-line card", Cursor = Cursors.Hand };
                AutomationProperties.SetName(fold, $"Fold spoke {s.Label}");
                fold.Click += (_, e) => { ev.ShapeClick(key); e.Handled = true; };
                Grid.SetColumn(fold, 2);
                root.Children.Add(fold);
            }
            return root;
        }
        foreach (var line in s.Lines)
        {
            var t = new TextBlock { Text = line, FontSize = 11.5, Margin = new Thickness(0, 2, 0, 0), TextTrimming = TextTrimming.CharacterEllipsis };
            t.SetResourceReference(TextBlock.ForegroundProperty, line is "bypasses firewall" or "NSG denies internet" ? "Warn" : "Text2");
            if (line.Length > 0 && char.IsDigit(line[0]) && line.Contains('/')) t.SetResourceReference(TextBlock.FontFamilyProperty, "Font.Mono");
            text.Children.Add(t);
        }
        if (s.Kind == ShapeKind.Subnet)
        {
            // Lines start under the icon in a subnet tile, which is narrow.
            Grid.SetColumn(text, 0); Grid.SetColumnSpan(text, 2);
            title.Margin = new Thickness(iconSize + 8, 0, 0, 4);
        }
        return root;
    }

    public static BitmapImage? Icon(string key)
    {
        if (IconCache.TryGetValue(key, out var cached)) return cached;
        var png = Icons.Png(key);
        BitmapImage? img = null;
        if (png is not null)
        {
            img = new BitmapImage();
            img.BeginInit();
            img.StreamSource = new MemoryStream(png);
            img.CacheOption = BitmapCacheOption.OnLoad;
            img.EndInit();
            img.Freeze();
        }
        return IconCache[key] = img;
    }
}

/// <summary>What the window does when the diagram is clicked or an item is dragged.</summary>
public sealed class DiagramEvents
{
    public required Action<string> ShapeClick { get; init; }
    public required Action<string> ConnectorClick { get; init; }
    public required Action Clear { get; init; }
    public required Action<string, double, double> ShapeMoved { get; init; }
}

/// <summary>
/// A diagram shape. Plain panels have no automation peer, so without this Narrator could not see the
/// diagram at all. Subnets are exposed as buttons (Invoke traces the subnet); other shapes as groups.
/// The node's name already carries its text, so its inner text blocks are hidden from the tree.
/// </summary>
public sealed class DiagramNode : Grid
{
    public string Key { get; init; } = "";
    public bool IsSubnet { get; init; }
    public Action? Activate { get; set; }
    /// <summary>Shows the node's own controls (an open spoke's Fold button) to Narrator.</summary>
    public bool HasControls { get; set; }

    protected override AutomationPeer OnCreateAutomationPeer() => new DiagramNodePeer(this);

    private sealed class DiagramNodePeer(DiagramNode owner) : FrameworkElementAutomationPeer(owner), IInvokeProvider
    {
        // Subnets, "N more resources" groups and folded spokes do something when invoked, so they are buttons.
        protected override AutomationControlType GetAutomationControlTypeCore() =>
            owner.IsSubnet || owner.Activate is not null ? AutomationControlType.Button : AutomationControlType.Group;
        protected override string GetClassNameCore() => nameof(DiagramNode);
        protected override List<AutomationPeer>? GetChildrenCore() => owner.HasControls ? base.GetChildrenCore() : null;
        public override object? GetPattern(PatternInterface p) =>
            p == PatternInterface.Invoke && (owner.IsSubnet || owner.Activate is not null) ? this : base.GetPattern(p);
        public void Invoke() => owner.Activate?.Invoke();
    }
}
