using CommunityToolkit.Mvvm.ComponentModel;

namespace AzScope.App.ViewModels;

/// <summary>The app's three pages, each with its own tabs and scan.</summary>
public enum AppSection { Network, Resource, Entra }

public sealed partial class MainViewModel
{
    /// <summary>
    /// Network (how things connect), Resource access (who can reach which Azure resource, scanned by subscription)
    /// and Entra (roles, PIM, Conditional Access and users, read at tenant level).
    /// </summary>
    [ObservableProperty] private AppSection _section;

    // One bool per switch button; setting one to true picks that page.
    public bool NetworkSection { get => Section == AppSection.Network; set { if (value) Section = AppSection.Network; } }
    public bool ResourceSection { get => Section == AppSection.Resource; set { if (value) Section = AppSection.Resource; } }
    public bool EntraSection { get => Section == AppSection.Entra; set { if (value) Section = AppSection.Entra; } }
    /// <summary>Resource access or Entra: the two pages built from the identity snapshot.</summary>
    public bool IdentitySection => Section != AppSection.Network;

    partial void OnSectionChanged(AppSection value)
    {
        foreach (var n in new[] { nameof(NetworkSection), nameof(ResourceSection), nameof(EntraSection), nameof(IdentitySection) }) OnPropertyChanged(n);
        SectionChanged?.Invoke(this, value);
    }

    /// <summary>Raised when the page changes, so the identity view can show that page's tabs and findings.</summary>
    public event EventHandler<AppSection>? SectionChanged;
}
