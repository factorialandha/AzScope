using System.Windows.Controls;
using System.Windows.Input;

namespace AzScope.App.Views;

public partial class SubscriptionPickerView : UserControl
{
    public SubscriptionPickerView()
    {
        InitializeComponent();
        Popup.Opened += (_, _) => SearchBox.Focus();
    }

    /// <summary>Escape closes the list and puts focus back on its button.</summary>
    private void Popup_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Escape) return;
        Toggle.IsChecked = false;
        Toggle.Focus();
        e.Handled = true;
    }
}
