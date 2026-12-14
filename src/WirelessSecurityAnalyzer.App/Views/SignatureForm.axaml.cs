using Avalonia.Controls;
using Avalonia.Interactivity;
using WirelessSecurityAnalyzer.App.ViewModels;

namespace WirelessSecurityAnalyzer.App.Views;

public partial class SignatureForm : Window
{
    public SignatureForm()
    {
        InitializeComponent();
        Closing += (_, e) => e.Cancel = !Actions.IsEnabled;
    }

    private void CancelClick(object? sender, RoutedEventArgs e) => Close(false);

    private async void SaveClick(object? sender, RoutedEventArgs e)
    {
        if (Owner is not SignatureEditor { DataContext: SignatureEditorViewModel vm } ||
            DataContext is not SignatureDraft draft || vm.Busy) return;
        Actions.IsEnabled = Form.IsEnabled = false;
        Feedback.Text = "Сохранение редакции…";
        bool saved = await vm.SaveAsync(draft);
        Actions.IsEnabled = Form.IsEnabled = true;
        if (saved) Close(true);
        else Feedback.Text = vm.Notice;
    }
}
