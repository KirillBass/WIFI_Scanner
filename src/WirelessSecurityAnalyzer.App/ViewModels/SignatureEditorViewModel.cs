using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using WirelessSecurityAnalyzer.Core.Content;

namespace WirelessSecurityAnalyzer.App.ViewModels;

public sealed partial class SignatureEditorViewModel : ViewModelBase
{
    private readonly ISignatureLibrary _library;
    private RuleSet _catalog;
    public string[] Types { get; } = ["Слово", "Фраза", "Регулярное выражение", "Комбинация", "SHA-256"];
    public string[] Tabs { get; } = ["Правила", "Категории"];
    public string Revision => $"Редакция {_catalog.Revision} · активных правил {_catalog.Active.Count()}";
    public Category[] Categories => _catalog.Categories;
    public bool RuleMode => Tab == 0;
    public bool New => Current == null;
    public bool IsCombination => RuleMode && Kind == (int)RuleKind.Combination;
    public string Hint => !RuleMode ? "Опишите признаки и укажите источник." : (RuleKind)Kind switch
    {
        RuleKind.Word => "Целое слово. Словоформы и е/ё различаются.",
        RuleKind.Phrase => "Последовательность слов. Пробелы и пунктуация между ними могут различаться.",
        RuleKind.Regex => "Выражение .NET. Время одного поиска ограничено 200 мс.",
        RuleKind.Combination => "Каждый признак на отдельной строке. Минимум 1 означает ИЛИ, число всех строк означает И.",
        _ => "64 шестнадцатеричные цифры. Сравнение без учёта регистра."
    };

    public sealed record Entry(string Id, string Title, string Source, string Text, bool Active, bool Demo)
    {
        public string Label => (Active ? "" : "[Выкл.] ") + Title;
    }

    public Entry[] Entries => (RuleMode
        ? _catalog.Rules.Select(x => new Entry(x.Id, x.Pattern.ReplaceLineEndings(" "), x.Source, x.Pattern, x.Enabled, x.Demo))
        : _catalog.Categories.Select(x => new Entry(x.Id, x.Name, x.Source, x.Description, x.Enabled, x.Demo)))
        .Where(x => $"{x.Title} {x.Id} {x.Text} {x.Source}".Contains(Search ?? "", StringComparison.OrdinalIgnoreCase)).ToArray();

    [ObservableProperty] private int _tab, _kind;
    [ObservableProperty] private string _search = "", _id = "", _title = "", _text = "", _source = "", _notice = "", _minimum = "1";
    [ObservableProperty] private bool _enabled = true, _matchCase, _demo;
    [ObservableProperty] private Category? _category;
    [ObservableProperty] private Entry? _current;

    public SignatureEditorViewModel(ISignatureLibrary library, RuleSet catalog)
    {
        _library = library;
        _catalog = catalog;
        Current = Entries.FirstOrDefault();
        if (Current == null) Fill();
    }

    partial void OnSearchChanged(string value) => OnPropertyChanged(nameof(Entries));
    partial void OnTabChanged(int value)
    {
        Search = "";
        OnPropertyChanged(nameof(RuleMode));
        OnPropertyChanged(nameof(Entries));
        Current = Entries.FirstOrDefault();
        Fill();
    }
    partial void OnCurrentChanged(Entry? value) => Fill();
    partial void OnKindChanged(int value)
    {
        OnPropertyChanged(nameof(Hint));
        OnPropertyChanged(nameof(IsCombination));
        if (value == (int)RuleKind.Sha256) MatchCase = false;
    }

    private void Fill()
    {
        var rule = RuleMode ? _catalog.Rules.FirstOrDefault(x => x.Id == Current?.Id) : null;
        OnPropertyChanged(nameof(New));
        Id = Current?.Id ?? (RuleMode ? Guid.NewGuid().ToString("N") : "");
        Title = Current?.Title ?? "";
        Text = Current?.Text ?? "";
        Source = Current?.Source ?? "";
        Enabled = Current?.Active ?? true;
        Demo = Current?.Demo ?? false;
        Kind = (int)(rule?.Kind ?? RuleKind.Word);
        MatchCase = rule?.MatchCase ?? false;
        Minimum = (rule?.Minimum ?? 1).ToString();
        Category = Categories.FirstOrDefault(c => c.Id == rule?.CategoryId) ?? Categories.FirstOrDefault();
        Notice = "";
        OnPropertyChanged(nameof(Hint));
        OnPropertyChanged(nameof(IsCombination));
    }
    [RelayCommand] private void Add() { Current = null; Fill(); }

    [RelayCommand] private async Task Save()
    {
        try
        {
            string id = Id.Trim();
            if (New && (RuleMode ? _catalog.Rules.Any(r => r.Id == id) : Categories.Any(c => c.Id == id)))
                throw new InvalidDataException("Такой идентификатор уже существует.");
            int minimum = 1;
            if (IsCombination && !int.TryParse(Minimum, out minimum))
                throw new InvalidDataException("Укажите минимальное число признаков.");
            if (RuleMode && Category == null) throw new InvalidDataException("Выберите категорию.");
            var category = RuleMode ? null : new Category(id, Title.Trim(), Text.Trim(), Source.Trim(), default, Enabled, Demo);
            var rule = RuleMode ? new Signature(id, Category!.Id, (RuleKind)Kind, Text.Trim(), Source.Trim(),
                default, Enabled, MatchCase, minimum, Demo) : null;
            var revision = _catalog.Revision;
            _catalog = await Task.Run(() => _library.Save(revision, category, rule));
            Search = "";
            OnPropertyChanged(nameof(Categories));
            OnPropertyChanged(nameof(Entries));
            OnPropertyChanged(nameof(Revision));
            Current = Entries.FirstOrDefault(x => x.Id == id);
            Fill();
            Notice = "Сохранено в новой редакции.";
        }
        catch (InvalidDataException ex) { Notice = ex.Message; }
        catch { Notice = "Не удалось записать редакцию. Проверьте доступ к базе правил."; }
    }
}
