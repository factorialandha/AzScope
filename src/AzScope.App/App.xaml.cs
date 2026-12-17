using System.Windows;
using AzScope.App.Services;
using AzScope.App.Views;

namespace AzScope.App;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        ThemeManager.Initialize();
        var window = new MainWindow();
        MainWindow = window;
        window.Show();
        // A snapshot path on the command line opens it straight away (double-click a .json snapshot).
        if (e.Args.Length > 0 && System.IO.File.Exists(e.Args[0])) _ = window.ViewModel.OpenSnapshotAsync(e.Args[0]);
    }
}
