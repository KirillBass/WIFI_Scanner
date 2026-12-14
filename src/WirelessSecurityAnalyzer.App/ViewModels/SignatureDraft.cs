using CommunityToolkit.Mvvm.ComponentModel;
using WirelessSecurityAnalyzer.Core.Content;

namespace WirelessSecurityAnalyzer.App.ViewModels;

// Editing takes place on a private copy. Only a successful commit updates the lists.
public sealed partial class SignatureDraft : ViewModelBase
{
    private readonly RuleSet _catalog;
    private readonly Category? _original;
    private readonly string? _fixedId;
    public static string[] Types { get; } = ["Слово", "Фраза", "Регулярное выражение", "Комбинация", "SHA-256"];
    public Category[] Categories => _catalog.Categories;
    public bool RuleMode { get; }
    public bool New { get; }
    public bool CanChangeDemo { get; }
    public string Heading => RuleMode ? New ? "Новое правило" : "Изменение правила" :
        New ? "Новая категория" : "Изменение категории";
    public bool IsCombination => RuleMode && Kind == (int)RuleKind.Combination;
    public bool CanMatchCase => RuleMode && Kind != (int)RuleKind.Sha256;
    public string TextLabel => RuleMode ? "Условие поиска" : "Описание категории";
    public string Hint => !RuleMode ? "Укажите, какие признаки объединяет категория." : (RuleKind)Kind switch
    {
        RuleKind.Word => "Целое слово. Словоформы и е/ё различаются.",
        RuleKind.Phrase => "Последовательность слов. Пробелы и пунктуация между ними могут различаться.",
        RuleKind.Regex => "Выражение .NET. Время одного поиска ограничено 200 мс.",
        RuleKind.Combination => "Каждый признак на отдельной строке. Минимум 1 означает ИЛИ, число всех строк означает И.",
        _ => "64 шестнадцатеричные цифры. Сравнение без учёта регистра."
    };

    [ObservableProperty] private int _kind;
    [ObservableProperty] private string _id = "", _title = "", _text = "", _source = "", _minimum = "1";
    [ObservableProperty] private bool _enabled = true, _matchCase, _demo;
    [ObservableProperty] private Category? _category;

    internal SignatureDraft(RuleSet catalog, bool ruleMode, bool create, Category? category, Signature? rule)
    {
        _catalog = catalog;
        RuleMode = ruleMode;
        New = create;
        _original = ruleMode || create ? null : category;
        _fixedId = rule?.Id ?? _original?.Id;
        Id = _fixedId ?? (ruleMode ? Guid.NewGuid().ToString("N") : "");
        Title = AnalysisLabels.Caption(_original?.Name ?? "");
        Text = rule?.Pattern ?? _original?.Description ?? "";
        Source = rule?.Source ?? _original?.Source ?? "";
        Enabled = rule?.Enabled ?? _original?.Enabled ?? true;
        Demo = rule?.Demo ?? _original?.Demo ?? false;
        CanChangeDemo = !Demo;
        Kind = (int)(rule?.Kind ?? RuleKind.Word);
        MatchCase = rule?.MatchCase ?? false;
        Minimum = (rule?.Minimum ?? 1).ToString();
        Category = category;
    }

    partial void OnKindChanged(int value)
    {
        OnPropertyChanged(nameof(Hint));
        OnPropertyChanged(nameof(IsCombination));
        OnPropertyChanged(nameof(CanMatchCase));
        if (!CanMatchCase) MatchCase = false;
    }

    internal RuleSet Save(ISignatureLibrary library)
    {
        var id = Id.Trim();
        if (!New && id != _fixedId) throw new InvalidDataException("Постоянный ID нельзя изменить.");
        if (New && (_catalog.Rules.Any(r => r.Id == id) || Categories.Any(c => c.Id == id)))
            throw new InvalidDataException("Такой идентификатор уже существует.");
        if (!RuleMode)
        {
            var name = _original != null && Title == AnalysisLabels.Caption(_original.Name) ? _original.Name : Title.Trim();
            return library.Save(_catalog.Revision, new(id, name, Text.Trim(), Source.Trim(), default, Enabled, Demo), null);
        }
        int minimum = 1;
        if (IsCombination && !int.TryParse(Minimum, out minimum))
            throw new InvalidDataException("Укажите минимальное число признаков.");
        if (Category == null) throw new InvalidDataException("Выберите категорию.");
        return library.Save(_catalog.Revision, null, new(id, Category.Id, (RuleKind)Kind, Text.Trim(),
            Source.Trim(), default, Enabled, MatchCase, minimum, Demo));
    }
}
