using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using Microsoft.Win32;

namespace AzScope.App.Services;

public enum ThemeChoice { System, Light, Dark }

/// <summary>Follows the Windows app theme by default, with a user override (saved per user).</summary>
public static class ThemeManager
{
    public static ThemeChoice Choice { get; private set; } = ThemeChoice.System;
    public static bool IsDark { get; private set; }
    public static event Action? Changed;

    public static void Initialize()
    {
        Choice = Settings.Load().Theme;
        SystemEvents.UserPreferenceChanged += (_, e) =>
        {
            if (e.Category == UserPreferenceCategory.General && Choice == ThemeChoice.System)
                Application.Current.Dispatcher.Invoke(Apply);
        };
        Apply();
    }

    public static void Set(ThemeChoice choice)
    {
        Choice = choice;
        var s = Settings.Load();
        s.Theme = choice;
        s.Save();
        Apply();
    }

    private static void Apply()
    {
        IsDark = Choice == ThemeChoice.Dark || (Choice == ThemeChoice.System && SystemIsDark());
        var dicts = Application.Current.Resources.MergedDictionaries;
        dicts[0] = new ResourceDictionary { Source = new Uri(IsDark ? "Themes/Dark.xaml" : "Themes/Light.xaml", UriKind.Relative) };
        foreach (Window w in Application.Current.Windows) ApplyTitleBar(w);
        Changed?.Invoke();
    }

    public static bool SystemIsDark()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            return key?.GetValue("AppsUseLightTheme") is int v && v == 0;
        }
        catch { return false; }
    }

    /// <summary>Dark title bar on Windows 10 2004+ and 11.</summary>
    public static void ApplyTitleBar(Window w)
    {
        var hwnd = new WindowInteropHelper(w).Handle;
        if (hwnd == IntPtr.Zero) { w.SourceInitialized += (_, _) => ApplyTitleBar(w); return; }
        int on = IsDark ? 1 : 0;
        _ = DwmSetWindowAttribute(hwnd, 20, ref on, sizeof(int));
    }

    [DllImport("dwmapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);
}
