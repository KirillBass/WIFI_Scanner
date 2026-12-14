using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using Avalonia.VisualTree;
using WirelessSecurityAnalyzer.App.ViewModels;

namespace WirelessSecurityAnalyzer.App.Views;

public partial class SignatureEditor : Window
{
    private SignatureEditorViewModel Model => (SignatureEditorViewModel)DataContext!;

    public SignatureEditor()
    {
        InitializeComponent();
        Closing += (_, e) => e.Cancel = DataContext is SignatureEditorViewModel { Busy: true };
    }

    private void CloseClick(object? sender, RoutedEventArgs args) => Close();
    private async void AddCategory(object? sender, RoutedEventArgs e) => await Edit(Model.EditCategory(true));
    private async void EditCategory(object? sender, RoutedEventArgs e) => await Edit(Model.EditCategory(false));
    private async void AddRule(object? sender, RoutedEventArgs e) => await Edit(Model.EditRule(true));
    private async void EditRule(object? sender, RoutedEventArgs e) => await Edit(Model.EditRule(false));
    private async void ToggleRule(object? sender, RoutedEventArgs e) => await PreserveScroll(Model.ToggleAsync);
    private async void DeleteCategory(object? sender, RoutedEventArgs e) => await Delete(true);
    private async void DeleteRule(object? sender, RoutedEventArgs e) => await Delete(false);

    private Task Edit(SignatureDraft draft) => PreserveScroll(() =>
        new SignatureForm { DataContext = draft }.ShowDialog<bool>(this), draft);

    private async Task PreserveScroll(Func<Task<bool>> operation, SignatureDraft? draft = null)
    {
        var groups = GroupList.GetVisualDescendants().OfType<ScrollViewer>().FirstOrDefault();
        var rules = RuleList.GetVisualDescendants().OfType<ScrollViewer>().FirstOrDefault();
        var left = groups?.Offset ?? default;
        var right = rules?.Offset ?? default;
        var category = Model.Group?.Value.Id;
        if (!await operation()) return;
        Dispatcher.UIThread.Post(() =>
        {
            if (groups != null) groups.Offset = left;
            if (rules != null && Model.Group?.Value.Id == category) rules.Offset = right;
            if (draft is not { New: true }) return;
            if (draft.RuleMode && Model.Rule?.Value.Id == draft.Id.Trim()) RuleList.ScrollIntoView(Model.Rule);
            if (!draft.RuleMode && Model.Group?.Value.Id == draft.Id.Trim()) GroupList.ScrollIntoView(Model.Group);
        }, DispatcherPriority.Loaded);
    }

    private Task Delete(bool category) =>
        PreserveScroll(() => Model.DeleteAsync(category, prompt => ConfirmDeletion(category, prompt)));

    private Task<bool> ConfirmDeletion(bool category, string prompt)
    {
        var cancel = new Button { Content = "Отмена", IsCancel = true, IsDefault = true };
        var remove = new Button { Content = category ? "Удалить категорию" : "Удалить правило" };
        var confirmation = new Window
        {
            Title = "Подтверждение удаления", Width = 455, SizeToContent = SizeToContent.Height, CanResize = false,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Content = new StackPanel
            {
                Margin = new Thickness(18), Spacing = 18, Children =
                {
                    new TextBlock { Text = prompt, TextWrapping = TextWrapping.Wrap },
                    new StackPanel
                    {
                        Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right,
                        Spacing = 10, Children = { cancel, remove }
                    }
                }
            }
        };
        cancel.Click += (_, _) => confirmation.Close(false);
        remove.Click += (_, _) => confirmation.Close(true);
        return confirmation.ShowDialog<bool>(this);
    }
}
