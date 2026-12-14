using CommunityToolkit.Mvvm.ComponentModel;
using WirelessSecurityAnalyzer.Core.Content;

namespace WirelessSecurityAnalyzer.App.ViewModels;

public sealed partial class ReviewViewModel : ViewModelBase
{
    private readonly Func<Decision, Task> _save;
    private readonly Dictionary<string, Decision> _drafts;
    public Category[] Categories { get; }
    public string[] Decisions { get; } = Enum.GetValues<Review>().Select(AnalysisLabels.Verdict).ToArray();
    [ObservableProperty] private Category? _category;
    [ObservableProperty] private int _verdict;
    [ObservableProperty] private string _comment = "", _notice = "";
    [ObservableProperty] private bool _busy;

    public ReviewViewModel(Category[] categories, Decision[] existing, Func<Decision, Task> save)
    {
        Categories = categories;
        _save = save;
        _drafts = existing.ToDictionary(x => x.CategoryId);
        Category = categories.First();
    }

    partial void OnCategoryChanged(Category? value)
    {
        var record = value == null ? null : _drafts.GetValueOrDefault(value.Id);
        Verdict = (int)(record?.Verdict ?? Review.Pending);
        Comment = record?.Comment ?? "";
        Notice = record == null ? "" : $"Сохранено {record.Time.ToLocalTime():dd.MM.yyyy HH:mm:ss}";
    }

    public async Task<bool> SaveAsync()
    {
        if (Busy || Category == null) return false;
        Busy = true;
        try
        {
            await _save(new(Category.Id, (Review)Verdict, Comment.Trim(), DateTimeOffset.UtcNow));
            return true;
        }
        catch { Notice = "Не удалось записать решение. Проверьте доступ к исследованию."; return false; }
        finally { Busy = false; }
    }
}
