using System.Text;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Media;
using WirelessSecurityAnalyzer.App.ViewModels;

namespace WirelessSecurityAnalyzer.App.Views;

public partial class ContentAnalysisView : UserControl
{
    public ContentAnalysisView() => InitializeComponent();

    private async void RulesClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not ContentAnalysisViewModel vm || TopLevel.GetTopLevel(this) is not Window parent) return;
        try
        {
            var set = await Task.Run(vm.Library.Read);
            var window = new SignatureEditor { DataContext = new SignatureEditorViewModel(vm.Library, set) };
            await window.ShowDialog(parent);
            vm.Refresh();
        }
        catch { vm.Message = "База сигнатур недоступна. Проверьте папку Data/Signatures."; }
    }

    private async void ModelsClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not ContentAnalysisViewModel vm || TopLevel.GetTopLevel(this) is not Window parent) return;
        var text = new StringBuilder("Встроенные примеры применяются до подключения локального набора Data/Models. " +
            "Модели загружаются из папок Text и Images. После замены набора нажмите «Обновить».\n");
        if (vm.Setup is { } setup)
        {
            foreach (var m in setup.Models)
                text.AppendLine().AppendLine($"{m.Name} · {m.Version} · {(m.Demo ? "Тестовая модель" : "Готова")}")
                    .AppendLine($"{setup.NameOf(m.CategoryId)} · {m.Input} · {m.ScoreType} ≥ {m.Threshold:G8}")
                    .AppendLine(m.Source).AppendLine(m.Metrics).AppendLine($"SHA-256 · {m.Hash}");
            foreach (var issue in setup.ModelIssues) text.AppendLine().AppendLine(issue);
            foreach (var category in setup.Rules.Categories.Where(c => c.Enabled))
            {
                var kinds = setup.Models.Where(x => x.CategoryId == category.Id).Select(x => x.Input);
                var missing = new[] { "Text", "Images" }.Except(kinds).ToArray();
                if (missing.Length != 0) text.AppendLine($"{category.Name} · нет модели для {string.Join(", ", missing)}");
            }
        }
        else text.AppendLine("Нет доступного набора моделей.");
        var window = new Window
        {
            Title = "ML-модели", Width = 660, Height = 490, WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Content = new ScrollViewer
            {
                Margin = new(16), Content = new SelectableTextBlock { Text = text.ToString(), TextWrapping = TextWrapping.Wrap }
            }
        };
        await window.ShowDialog(parent);
    }
}
