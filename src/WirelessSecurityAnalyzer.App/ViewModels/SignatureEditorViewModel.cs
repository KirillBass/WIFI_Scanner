using CommunityToolkit.Mvvm.ComponentModel;
using WirelessSecurityAnalyzer.Core.Content;

namespace WirelessSecurityAnalyzer.App.ViewModels;

public sealed record SignatureGroup(Category Value, Signature[] Rules)
{
    public string Name => AnalysisLabels.Caption(Value.Name);
    public string State => (Value.Enabled, Value.Demo) switch
    {
        (true, true) => "Демо", (true, false) => "Включена",
        (false, true) => "Отключена, демо", _ => "Отключена"
    };
    public string Count => $"Правил {Rules.Length}";
    public string Details => $"ID {Value.Id}, {State.ToLowerInvariant()}. Источник: {Value.Source}";
}

public sealed record RuleEntry(Signature Value)
{
    public string Title => Value.Pattern.ReplaceLineEndings(" ");
    public string Type => SignatureDraft.Types[(int)Value.Kind];
    public string State => (Value.Enabled ? "Включено" : "Отключено") + (Value.Demo ? ", демо" : "");
    public string Details => $"ID {Value.Id}, источник: {Value.Source}";
}

public sealed partial class SignatureEditorViewModel : ViewModelBase
{
    private readonly ISignatureLibrary _library;
    private Index _index;
    private bool _refreshing;

    // Build the index once per revision on a worker. Bind only the current group's rows.
    private sealed class Index
    {
        public RuleSet Catalog { get; }
        public SignatureGroup[] Groups { get; }
        public int Active { get; }

        public Index(RuleSet catalog)
        {
            Catalog = catalog;
            var rules = catalog.Rules.ToLookup(r => r.CategoryId);
            Groups = catalog.Categories.Select(c => new SignatureGroup(c, rules[c.Id].ToArray())).ToArray();
            Active = catalog.Active.Count();
        }
    }

    [ObservableProperty] private string _categoryFilter = "", _ruleFilter = "", _notice = "";
    [ObservableProperty] private SignatureGroup[] _groups = [];
    [ObservableProperty] private RuleEntry[] _rules = [];
    [ObservableProperty] private SignatureGroup? _group;
    [ObservableProperty] private RuleEntry? _rule;
    [ObservableProperty] private bool _busy;

    public string Revision => $"Редакция {_index.Catalog.Revision}, активных правил {_index.Active}";
    public string GroupCount => $"Категории {Count(Groups.Length, _index.Groups.Length)}";
    public string RuleCount => $"Правила категории {Count(Rules.Length, Group?.Rules.Length ?? 0)}";
    private static string Count(int shown, int total) => shown == total ? $"({total})" : $"({shown} из {total})";
    public bool HasGroup => Group != null;
    public bool HasRule => Rule != null;
    public string ToggleLabel => Rule?.Value.Enabled == true ? "Отключить" : "Включить";
    public string EmptyGroups => Groups.Length != 0 ? "" : _index.Groups.Length == 0 ?
        "Создайте первую категорию." : "Категории не найдены.";
    public string EmptyRules => Rules.Length != 0 || Group == null ? "" : Group.Rules.Length == 0 ?
        "В этой категории пока нет правил." : "Подходящих правил в категории нет.";

    public SignatureEditorViewModel(ISignatureLibrary library, RuleSet catalog)
    {
        _library = library;
        _index = new(catalog);
        FilterGroups(null, null);
    }

    partial void OnCategoryFilterChanged(string value) => FilterGroups(Group?.Value.Id, Rule?.Value.Id);
    partial void OnRuleFilterChanged(string value) => FilterRules(Rule?.Value.Id);
    partial void OnGroupChanged(SignatureGroup? value)
    {
        if (!_refreshing) FilterRules(null);
    }
    partial void OnRuleChanged(RuleEntry? value)
    {
        OnPropertyChanged(nameof(HasRule));
        OnPropertyChanged(nameof(ToggleLabel));
    }

    private void FilterGroups(string? groupId, string? ruleId)
    {
        _refreshing = true;
        try
        {
            var text = CategoryFilter.Trim();
            Groups = text.Length == 0 ? _index.Groups : _index.Groups.Where(g =>
                g.Name.Contains(text, StringComparison.OrdinalIgnoreCase) ||
                g.Value.Id.Contains(text, StringComparison.OrdinalIgnoreCase)).ToArray();
            Group = Groups.FirstOrDefault(g => g.Value.Id == groupId) ?? Groups.FirstOrDefault();
        }
        finally { _refreshing = false; }
        OnPropertyChanged(nameof(GroupCount));
        OnPropertyChanged(nameof(EmptyGroups));
        FilterRules(ruleId);
    }

    private void FilterRules(string? ruleId)
    {
        var text = RuleFilter.Trim();
        bool Match(string field) => field.Contains(text, StringComparison.OrdinalIgnoreCase);
        Rules = Group?.Rules.Where(r => text.Length == 0 || Match(r.Pattern) || Match(r.Id) || Match(r.Source))
            .Select(r => new RuleEntry(r)).ToArray() ?? [];
        Rule = Rules.FirstOrDefault(r => r.Value.Id == ruleId) ?? Rules.FirstOrDefault();
        OnPropertyChanged(nameof(HasGroup));
        OnPropertyChanged(nameof(RuleCount));
        OnPropertyChanged(nameof(EmptyRules));
    }

    public SignatureDraft EditCategory(bool create) => new(_index.Catalog, false, create, Group?.Value, null);
    public SignatureDraft EditRule(bool create) => new(_index.Catalog, true, create, Group?.Value, create ? null : Rule?.Value);

    public async Task<bool> SaveAsync(SignatureDraft draft)
    {
        var id = draft.Id.Trim();
        bool moved = draft.RuleMode && draft.Category?.Id != Group?.Value.Id;
        bool saved = await Change(() => draft.Save(_library), draft.RuleMode ? Group?.Value.Id : id,
            draft.RuleMode ? id : Rule?.Value.Id, moved ? $"Правило перенесено в «{draft.Category}»." : "Изменения сохранены.");
        if (saved && !moved && (draft.RuleMode ? Rule?.Value.Id : Group?.Value.Id) != id)
            Notice = "Изменения сохранены. Запись скрыта фильтром поиска.";
        return saved;
    }

    public Task<bool> ToggleAsync()
    {
        if (Rule?.Value is not { } rule) return Task.FromResult(false);
        var revision = _index.Catalog.Revision;
        return Change(() => _library.Save(revision, null, rule with { Enabled = !rule.Enabled }),
            rule.CategoryId, rule.Id, rule.Enabled ? "Правило отключено." : "Правило включено.");
    }

    private string RemovalText(bool category) => category && Group is { } g
        ? $"Удалить категорию «{g.Name}»?\n\nСвязанных правил: {g.Rules.Length}. " +
          (g.Rules.Length > 0 ? "Все они также будут удалены из действующего справочника. " : "") +
          "Сохранённые запуски и их результаты останутся в истории."
        : $"Удалить правило «{Rule?.Value.Id}» из категории «{Group?.Name}»?\n\nВ новых запусках оно больше не используется. История сохраняется.";

    public async Task<bool> DeleteAsync(bool category, Func<string, Task<bool>> confirm)
    {
        if (Busy || Group == null || (!category && Rule == null)) return false;
        var revision = _index.Catalog.Revision;
        var id = Group.Value.Id;
        var rule = Rule?.Value.Id;
        var prompt = RemovalText(category);
        if (category)
        {
            Busy = true;
            Notice = "Проверка связей с моделями…";
            try { await Task.Run(() => _library.CheckCategoryRemoval(id)); }
            catch (InvalidDataException ex) { Notice = ex.Message; return false; }
            catch { Notice = "Не удалось проверить связи с моделями. Удаление отменено."; return false; }
            finally { Busy = false; }
        }
        Notice = "";
        if (!await confirm(prompt)) return false;
        return await (category
            ? Change(() => _library.DeleteCategory(revision, id), null, null, "Категория удалена.")
            : Change(() => _library.DeleteRule(revision, rule!), id, null, "Правило удалено."));
    }

    private async Task<bool> Change(Func<RuleSet> save, string? groupId, string? ruleId, string success)
    {
        if (Busy) return false;
        Busy = true;
        Notice = "Сохранение редакции…";
        try
        {
            _index = await Task.Run(() => new Index(save()));
            FilterGroups(groupId, ruleId);
            OnPropertyChanged(nameof(Revision));
            Notice = success;
            return true;
        }
        catch (InvalidDataException ex) { Notice = ex.Message; }
        catch { Notice = "Не удалось записать редакцию. Проверьте доступ к базе правил."; }
        finally { Busy = false; }
        return false;
    }
}
