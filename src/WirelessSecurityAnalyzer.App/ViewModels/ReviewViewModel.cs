using CommunityToolkit.Mvvm.ComponentModel;
using WirelessSecurityAnalyzer.Core.Content;

namespace WirelessSecurityAnalyzer.App.ViewModels;

public sealed record ReviewCategory(CategoryKey Key, string Title)
{
    public override string ToString() => Title;
}

public sealed partial class ReviewViewModel : ViewModelBase
{
    private readonly Func<Decision, Task> _save;
    private readonly Dictionary<CategoryKey, Decision> _drafts;
    public ReviewCategory[] Categories { get; }
    public string[] Decisions { get; } = Enum.GetValues<Review>().Select(AnalysisLabels.Verdict).ToArray();
    [ObservableProperty] private ReviewCategory? _category;
    [ObservableProperty] private int _verdict;
    [ObservableProperty] private string _comment = "", _notice = "";
    [ObservableProperty] private bool _busy;

    public ReviewViewModel(ReviewCategory[] categories, Decision[] existing, Func<Decision, Task> save)
    {
        Categories = categories;
        _save = save;
        _drafts = existing.ToDictionary(x => x.Category);
        Category = categories.First();
    }

    partial void OnCategoryChanged(ReviewCategory? value)
    {
        var record = value == null ? null : _drafts.GetValueOrDefault(value.Key);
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
            await _save(new(Category.Key, (Review)Verdict, Comment.Trim(), DateTimeOffset.UtcNow));
            return true;
        }
        catch { Notice = "Не удалось записать решение. Проверьте доступ к исследованию."; return false; }
        finally { Busy = false; }
    }
}
