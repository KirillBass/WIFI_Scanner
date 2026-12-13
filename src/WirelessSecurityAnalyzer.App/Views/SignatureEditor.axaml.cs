using Avalonia.Controls;
using Avalonia.Interactivity;

namespace WirelessSecurityAnalyzer.App.Views;

public partial class SignatureEditor : Window
{
    public SignatureEditor() => InitializeComponent();
    private void CloseClick(object? sender, RoutedEventArgs args) => Close();
}
