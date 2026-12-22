using System.Text.Json.Serialization;
using WirelessSecurityAnalyzer.Core.Acquisition;

namespace WirelessSecurityAnalyzer.Core.Content;

// Value 4 is reserved for archived rules and evidence.
public enum RuleKind { Word, Phrase, Regex, Combination, Sha256 }
public enum Scope { All, New, Marked }
public enum Review { Pending, Confirmed, Rejected }
public enum Coverage { Off, Current, Pending, Complete, Partial, Skipped, Error, Cancelled }
public enum RunState { Running, Complete, Partial, Cancelled, Interrupted }

public sealed record Category(string Id, string Name, string Description, string Source, DateTimeOffset Updated,
    bool Enabled = true, bool Demo = false)
{
    // Only the original built-in captions carried a generated prefix.
    [JsonIgnore]
    public string DisplayName => (Demo, Id, Name) switch
    {
        (true, "demo.space", "Демо · Космос" or "Демо: Космос") => "Космос",
        (true, "demo.garden", "Демо · Сад" or "Демо: Сад") => "Сад",
        (true, "demo.warm", "Демо · Тёплые цвета" or "Демо: Тёплые цвета") => "Тёплые цвета",
        _ => Name
    };
    public override string ToString() => DisplayName + (Enabled ? "" : " (отключена)");
}

public sealed record Signature(string Id, string CategoryId, RuleKind Kind, string Pattern, string Source,
    DateTimeOffset Updated, bool Enabled = true, bool MatchCase = false, int Minimum = 1, bool Demo = false);

public sealed record RuleSet(long Revision, string Hash, Category[] Categories, Signature[] Rules)
{
    // Absent in older revisions. Removed IDs stay reserved even after further edits.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string[]? RetiredIds { get; init; }

    [JsonIgnore]
    public IEnumerable<Signature> TextRules => Rules.Where(r => r.Kind != RuleKind.Sha256);

    [JsonIgnore]
    public IEnumerable<Signature> Active
    {
        get
        {
            var enabled = Categories.Where(c => c.Enabled).Select(c => c.Id).ToHashSet();
            return TextRules.Where(r => r.Enabled && enabled.Contains(r.CategoryId));
        }
    }
}

public interface ISignatureLibrary
{
    RuleSet Read();
    RuleSet Save(long expectedRevision, Category? category, Signature? rule);
    RuleSet DeleteRule(long expectedRevision, string ruleId);
    RuleSet DeleteCategory(long expectedRevision, string categoryId);
}

public sealed record ModelInfo(string Name, string Version, string Input, string CategoryId, string Hash,
    double Threshold, string ScoreType, string Schema, string Library, string Source, string Training,
    string Metrics, bool Demo, string? CategoryName = null)
{
    [JsonIgnore]
    public string CategoryTitle => string.IsNullOrWhiteSpace(CategoryName) ? CategoryId : CategoryName;
}

public enum AnalysisMethod { Legacy, Signatures, Ml }
public readonly record struct CategoryKey(AnalysisMethod Method, string Id)
{
    public string Label => Method switch
    {
        AnalysisMethod.Signatures => "Сигнатуры", AnalysisMethod.Ml => "ML.NET", _ => ""
    };
}

public sealed record AnalysisSetup(RuleSet Rules, ModelInfo[] Models, string[] ModelIssues, string ModelVersion)
{
    // Old snapshots have a single category namespace and a single review per category.
    public bool IndependentCategories { get; init; }
    [JsonIgnore] public bool CanSign => Rules.Active.Any();
    [JsonIgnore] public bool CanPredict => Models.Length > 0;
    [JsonIgnore] public string RuleVersion => (Rules.Rules.Any(r => r.Kind == RuleKind.Sha256) ? "rules-2/" : "rules-1/") + Rules.Hash;

    public CategoryKey Key(AnalysisMethod method, string id) =>
        new(IndependentCategories ? method : AnalysisMethod.Legacy, id);

    public string DisplayNameOf(CategoryKey key)
    {
        var name = key.Method == AnalysisMethod.Ml
            ? Models.FirstOrDefault(m => m.CategoryId == key.Id)?.CategoryTitle
            : Rules.Categories.FirstOrDefault(c => c.Id == key.Id)?.DisplayName;
        return (key.Method == AnalysisMethod.Legacy ? "" : key.Label + ": ") + (name ?? key.Id);
    }
}

public sealed record Selection(string Directory, string[] Sources, Scope Scope, long[] Marked,
    bool Signatures, bool Ml, string RuleVersion, string ModelVersion)
{
    // A UI launch only includes IDs visible in its last successful archive snapshot.
    public long[]? FixedIds { get; init; }
}

public sealed record InputStamp(StoredMaterial File, int Handler, string Charset, string TextHash,
    string Format, string Method, string Processed);

public sealed record Evidence(string RuleId, long Revision, string Fragment, int Offset, int Length, int Count);
public sealed record Assessment(string CategoryId, bool Positive, Evidence[] Evidence, double? Score = null,
    double? Threshold = null, string ScoreType = "", string Model = "");
public sealed record MethodResult(Coverage State, string Note, Assessment[] Results)
{
    public bool Positive => Results.Any(r => r.Positive);
    public static MethodResult Empty(Coverage state, string note = "") => new(state, note, []);
}
public sealed record Decision(CategoryKey Category, Review Verdict, string Comment, DateTimeOffset Time);
public sealed record ItemResult(long ItemId, InputStamp Input, string Integrity, string Preparation,
    MethodResult Signatures, MethodResult Ml, Decision[] Reviews)
{
    public bool Flagged => Signatures.Positive || Ml.Positive;
    public IEnumerable<CategoryKey> PositiveCategories(AnalysisSetup setup) =>
        Signatures.Results.Where(x => x.Positive).Select(x => setup.Key(AnalysisMethod.Signatures, x.CategoryId))
            .Concat(Ml.Results.Where(x => x.Positive).Select(x => setup.Key(AnalysisMethod.Ml, x.CategoryId)))
            .Distinct();
    public Coverage State
    {
        get
        {
            var a = new[] { Signatures.State, Ml.State }.Where(s => s is not (Coverage.Off or Coverage.Current)).ToArray();
            if (a.Contains(Coverage.Pending)) return Coverage.Pending;
            if (a.Contains(Coverage.Cancelled)) return Coverage.Cancelled;
            if (a.Contains(Coverage.Error)) return Coverage.Error;
            if (a.Length == 0 || a.All(s => s == Coverage.Skipped)) return Coverage.Skipped;
            return a.All(s => s == Coverage.Complete) ? Coverage.Complete : Coverage.Partial;
        }
    }
}

public sealed record RunHeader(long Id, string InvestigationId, string Name, string Network,
    DateTimeOffset Started, DateTimeOffset? Ended, RunState State, Selection Selection, AnalysisSetup Setup);
public sealed record RunChoice(long Id, string Title)
{
    public override string ToString() => Title;
}
public sealed record MaterialSummary(long ResourceId, string Name, string Source, long ItemId = 0,
    string Signatures = "", string Ml = "", string Categories = "", string Status = "", bool Flagged = false,
    Coverage State = Coverage.Pending, bool NeedsSign = false, bool NeedsMl = false);
public sealed record Workspace(string InvestigationId, MaterialSummary[] Files, RunChoice[] History,
    MaterialSummary[] Results, RunState? State, AnalysisSetup? Snapshot, Selection? Parameters);
public sealed record AnalysisProgress(long Run, int Total, int Processed, int Flagged, int Errors);
public interface IContentAnalysis
{
    AnalysisSetup Inspect();
    Workspace Read(string directory, long run, string rules, string models, CancellationToken token);
    ItemResult Details(string directory, long run, long item);
    Task<long> RunAsync(Selection selection, string investigationId, IProgress<AnalysisProgress> progress, CancellationToken token);
    void Review(string directory, string investigationId, long run, long item, Decision decision);
    string Export(string directory, string investigationId, long run, string? destination, CancellationToken token);
}

public static class AnalysisLabels
{
    // Only captions produced by earlier releases. Never apply to paths, IDs, patterns or evidence.
    public static string Caption(string text) => text.Replace(" · ", ": ").Replace(" • ", ": ");
    public static string Fields(string text) => text.Replace(" · ", ", ").Replace(" • ", ", ");

    public static string State(RunState state) => state switch
    {
        RunState.Running => "Идёт анализ", RunState.Complete => "Завершён", RunState.Cancelled => "Остановлен",
        RunState.Partial => "Неполный результат", _ => "Прерван"
    };
    public static string Status(Coverage state) => state switch
    {
        Coverage.Off => "Не выбран", Coverage.Current => "Уже проверено", Coverage.Pending => "В очереди",
        Coverage.Partial => "Частично", Coverage.Skipped => "Пропущено", Coverage.Error => "Ошибка",
        Coverage.Cancelled => "Отменено", _ => "Выполнено"
    };
    public static string Verdict(Review decision) => decision switch
    {
        Review.Confirmed => "Признаки подтверждены специалистом",
        Review.Rejected => "Отклонено", _ => "Не проверено"
    };
    public static string ScopeName(Scope scope) => scope switch
    {
        Scope.New => "Только новые", Scope.Marked => "Отмеченные", _ => "Все материалы"
    };
    public static string Method(MethodResult result, bool ml)
    {
        if (result.Results.Length == 0) return Status(result.State);
        string text = ml ? $"P макс. {result.Results.Max(x => x.Score):0.000}" :
            $"Совпадений {result.Results.Sum(x => x.Evidence.Sum(m => (long)m.Count))}";
        return result.State == Coverage.Complete ? text : $"{Status(result.State)}, {text}";
    }
    public static string Outcome(ItemResult item, bool legacyDivergence = false) =>
        (!item.Flagged ? item.State == Coverage.Complete ? "Не выявлено" : "" :
            legacyDivergence ? "Расхождение" : "К проверке") +
        (item.State == Coverage.Complete ? "" : (item.Flagged ? ", " : "") + Status(item.State));
}
