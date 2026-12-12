using Avalonia.Controls;
using Avalonia.Interactivity;
using WirelessSecurityAnalyzer.App.ViewModels;

namespace WirelessSecurityAnalyzer.App.Views;

public partial class InvestigationDialog : Window
{
    public InvestigationDialog()
    {
        InitializeComponent();
        Closing += (_, args) =>
        {
            if (DataContext is not InvestigationViewModel vm) return;
            if (vm.Busy) args.Cancel = true;
            vm.Stop();
        };
    }

    private void CloseDialog(object? sender, RoutedEventArgs args) => Close();
}
