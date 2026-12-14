using Avalonia.Controls;
using Avalonia.Interactivity;
using WirelessSecurityAnalyzer.App.ViewModels;

namespace WirelessSecurityAnalyzer.App.Views;

public partial class ReviewDialog : Window
{
    public ReviewDialog()
    {
        InitializeComponent();
        Closing += (_, e) => e.Cancel = DataContext is ReviewViewModel { Busy: true };
    }

    private void CancelClick(object? sender, RoutedEventArgs e) => Close();

    private async void SaveClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is ReviewViewModel model && await model.SaveAsync()) Close();
    }
}
