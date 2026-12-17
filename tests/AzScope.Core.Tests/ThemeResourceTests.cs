using System.Xml.Linq;

namespace AzScope.Core.Tests;

/// <summary>
/// Checks the WPF theme dictionaries as plain XML, so it runs on Linux CI. A key defined in two merged
/// dictionaries silently shadows the earlier one (a Style named like a brush crashed the app on startup).
/// </summary>
public class ThemeResourceTests
{
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";

    private static string Themes()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "AzScope.slnx"))) dir = dir.Parent;
        Assert.NotNull(dir);
        return Path.Combine(dir!.FullName, "src", "AzScope.App", "Themes");
    }

    private static Dictionary<string, string> Keys(string file) =>
        XDocument.Load(Path.Combine(Themes(), file)).Root!.Elements()
            .Where(e => e.Attribute(X + "Key") is not null)
            .ToDictionary(e => e.Attribute(X + "Key")!.Value, e => e.Name.LocalName);

    [Fact]
    public void No_key_is_defined_in_more_than_one_merged_dictionary()
    {
        var palette = Keys("Light.xaml");
        var all = new Dictionary<string, string>();
        foreach (var file in new[] { "Light.xaml", "Brand.xaml", "Controls.xaml" })
            foreach (var (key, kind) in Keys(file))
                Assert.True(all.TryAdd(key, $"{kind} in {file}"),
                    $"Key '{key}' is defined twice: {all.GetValueOrDefault(key)} and {kind} in {file}. The later one shadows the earlier.");
        Assert.NotEmpty(palette);
    }

    [Fact]
    public void Light_and_dark_define_the_same_tokens_with_the_same_types()
    {
        var light = Keys("Light.xaml");
        var dark = Keys("Dark.xaml");
        Assert.Equal(light.OrderBy(k => k.Key), dark.OrderBy(k => k.Key));
    }
}
