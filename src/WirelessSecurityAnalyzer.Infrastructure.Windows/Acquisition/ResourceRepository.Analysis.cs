using System.Text.Json;
using Microsoft.Data.Sqlite;
using WirelessSecurityAnalyzer.Core.Acquisition;
using WirelessSecurityAnalyzer.Core.Content;

namespace WirelessSecurityAnalyzer.Infrastructure.Windows.Acquisition;

internal sealed partial class ResourceRepository
{
    private const int AnalysisVersion = 2;
    private bool HasAnalysis => Scalar("PRAGMA user_version") == AnalysisVersion;
    private const string AnalysisSchema = """
        CREATE TABLE AnalysisRuns(
          Id INTEGER PRIMARY KEY, InvestigationId TEXT NOT NULL REFERENCES Investigations(Id),
          Name TEXT NOT NULL, Network TEXT NOT NULL, Started TEXT NOT NULL, Ended TEXT,
          State TEXT NOT NULL, Parameters TEXT NOT NULL, Setup TEXT NOT NULL);
        CREATE TABLE AnalysisRunItems(
          Id INTEGER PRIMARY KEY, RunId INTEGER NOT NULL REFERENCES AnalysisRuns(Id),
          ResourceId INTEGER NOT NULL REFERENCES AcquiredResources(Id), Name TEXT NOT NULL, Source TEXT NOT NULL,
          Snapshot TEXT NOT NULL, SignKey TEXT NOT NULL, MlKey TEXT NOT NULL,
          Status TEXT NOT NULL DEFAULT 'Pending', SignState TEXT NOT NULL, MlState TEXT NOT NULL,
          SignNote TEXT NOT NULL DEFAULT '', MlNote TEXT NOT NULL DEFAULT '',
          Integrity TEXT NOT NULL DEFAULT '', Preparation TEXT NOT NULL DEFAULT '',
          Categories TEXT NOT NULL DEFAULT '', SignLabel TEXT NOT NULL DEFAULT '', MlLabel TEXT NOT NULL DEFAULT '',
          Outcome TEXT NOT NULL DEFAULT '', UNIQUE(RunId, ResourceId));
        CREATE INDEX ByRules ON AnalysisRunItems(ResourceId,SignKey,SignState);
        CREATE INDEX ByModel ON AnalysisRunItems(ResourceId,MlKey,MlState);
        CREATE TABLE AnalysisResults(
          Id INTEGER PRIMARY KEY, ItemId INTEGER NOT NULL REFERENCES AnalysisRunItems(Id),
          Method TEXT NOT NULL, CategoryId TEXT NOT NULL, Positive INTEGER NOT NULL,
          Score REAL, Threshold REAL, ScoreType TEXT NOT NULL, Model TEXT NOT NULL, UNIQUE(ItemId,Method,CategoryId));
        CREATE TABLE SignatureMatches(
          Id INTEGER PRIMARY KEY, ResultId INTEGER NOT NULL REFERENCES AnalysisResults(Id), RuleId TEXT NOT NULL,
          Revision INTEGER NOT NULL, Fragment TEXT NOT NULL, Offset INTEGER NOT NULL, Length INTEGER NOT NULL,
          Occurrences INTEGER NOT NULL);
        CREATE INDEX ByResult ON SignatureMatches(ResultId);
        CREATE TABLE ReviewDecisions(
          Id INTEGER PRIMARY KEY, ItemId INTEGER NOT NULL REFERENCES AnalysisRunItems(Id),
          CategoryId TEXT NOT NULL, Verdict TEXT NOT NULL, Comment TEXT NOT NULL, Time TEXT NOT NULL,
          UNIQUE(ItemId,CategoryId));
        """;

    public string Study()
    {
        using var cmd = Command("SELECT Id FROM Investigations LIMIT 2", null);
        using var rows = cmd.ExecuteReader();
        if (!rows.Read()) throw new InvalidDataException();
        var id = rows.GetString(0);
        if (rows.Read()) throw new InvalidDataException();
        return id;
    }

    public void CheckStudy(string expected)
    {
        if (Study() != expected) throw new MaterialException("Исследование заменено. Обновите список.");
    }

    // One writer lease per folder. Readers do not acquire it, and merely opening a legacy archive never migrates it.
    public FileStream Lease()
    {
        var path = StoragePaths.Resolve(Folder, ".analysis.lock");
        try { return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose); }
        catch (IOException) { throw new MaterialException("Уже выполняется анализ либо недоступна запись в папку."); }
    }

    public void PrepareHistory()
    {
        CheckTables();
        if (!HasAnalysis)
        {
            StoragePaths.CheckCapacity(Folder, new FileInfo(DatabasePath(Folder)).Length);
            var backup = StoragePaths.Resolve(Folder, $"investigation.before-analysis-{Guid.NewGuid():N}.db");
            var staging = backup + ".part";
            try
            {
                using (var copy = new SqliteConnection(new SqliteConnectionStringBuilder
                       { DataSource = staging, Pooling = false }.ToString()))
                {
                    copy.Open();
                    _db.BackupDatabase(copy);
                    using var verify = copy.CreateCommand();
                    verify.CommandText = "PRAGMA quick_check";
                    if (verify.ExecuteScalar() as string != "ok") throw new InvalidDataException("Ошибка проверки копии.");
                }
                File.Move(staging, backup);
            }
            finally { if (File.Exists(staging)) File.Delete(staging); }
            using var tx = _db.BeginTransaction();
            Run(AnalysisSchema, tx);
            Run($"PRAGMA user_version={AnalysisVersion}", tx);
            tx.Commit();
        }
        // Only the holder of the lease can conclude another run was interrupted.
        using var cmd = Command("SELECT Id FROM AnalysisRuns WHERE State='Running'", null);
        var ids = new List<long>();
        using (var rows = cmd.ExecuteReader()) while (rows.Read()) ids.Add(rows.GetInt64(0));
        foreach (var id in ids) FinishRun(id, RunState.Interrupted);
    }

    private InputStamp Stamp(StoredMaterial file)
    {
        using var cmd = Command("""
            SELECT ifnull(e.HandlerVersion,0),ifnull(a.Charset,''),ifnull(substr(e.Text,1,2000000),''),
              ifnull(e.Format,''),ifnull(e.Method,''),ifnull(e.Processed,'')
            FROM AcquiredResources a LEFT JOIN ExtractedContents e ON e.ResourceId=a.Id WHERE a.Id=$id
            """, null, ("id", file.Id));
        using var r = cmd.ExecuteReader();
        if (!r.Read()) throw new InvalidDataException();
        return new(file, r.GetInt32(0), r.GetString(1), StoragePaths.Digest(r.GetString(2)),
            r.GetString(3), r.GetString(4), r.GetString(5));
    }

    private (bool Sign, bool Ml) Needs(long id, string signKey, string mlKey)
    {
        using var cmd = Command("""
            SELECT NOT EXISTS(SELECT 1 FROM AnalysisRunItems WHERE ResourceId=$id AND SignKey=$s AND SignState='Complete'),
                   NOT EXISTS(SELECT 1 FROM AnalysisRunItems WHERE ResourceId=$id AND MlKey=$m AND MlState='Complete')
            """, null, ("id", id), ("s", signKey), ("m", mlKey));
        using var r = cmd.ExecuteReader();
        r.Read();
        return (r.GetBoolean(0), r.GetBoolean(1));
    }

    private static string Key(InputStamp stamp, string version) =>
        StoragePaths.Digest(JsonSerializer.Serialize(stamp) + "|" + version + "|local-extraction-1");

    public Workspace Workspace(long run, string rules, string models, CancellationToken token)
    {
        var files = new List<MaterialSummary>();
        var history = new List<RunChoice> { new(0, "Материалы исследования") };
        var results = new List<MaterialSummary>();
        var migrated = HasAnalysis;
        var study = Study();
        foreach (var file in List().Where(f => f.Available))
        {
            token.ThrowIfCancellationRequested();
            bool sign = true, ml = true;
            if (migrated && run == 0)
            {
                var stamp = Stamp(file);
                (sign, ml) = Needs(file.Id, Key(stamp, rules), Key(stamp, models));
            }
            files.Add(new(file.Id, file.Name, file.Protocol, Status: file.Preparation switch
            {
                PreparationState.Ready => "Текст готов", PreparationState.Image => "Изображение",
                PreparationState.Partial => "Часть текста", _ => "Без текста"
            }, NeedsSign: sign, NeedsMl: ml));
        }

        RunHeader? header = null;
        if (migrated)
        {
            using var cmd = Command("SELECT Id,Started,State FROM AnalysisRuns ORDER BY Id DESC", null);
            using (var r = cmd.ExecuteReader())
                while (r.Read())
                {
                    var state = ObservedState(Enum.Parse<RunState>(r.GetString(2)));
                    history.Add(new(r.GetInt64(0), $"№ {r.GetInt64(0)}, {r.GetDateTimeOffset(1).ToLocalTime():dd.MM HH:mm:ss}, {AnalysisLabels.State(state)}"));
                }
            if (run > 0 && history.Any(h => h.Id == run))
            {
                header = GetRun(run);
                var legacyLabels = LegacyLabels(header, token);
                using var query = Command("""
                    SELECT ResourceId,Name,Source,Id,SignLabel,MlLabel,Categories,Outcome,Status,SignState,MlState
                    FROM AnalysisRunItems WHERE RunId=$id ORDER BY Id
                    """, null, ("id", run));
                using var r = query.ExecuteReader();
                while (r.Read())
                {
                    token.ThrowIfCancellationRequested();
                    string Label(int label, int state) => r.GetString(label).Length > 0 ? r.GetString(label) :
                        header.State == RunState.Interrupted && r.GetString(state) == "Pending" ? "Не завершено" :
                        AnalysisLabels.Status(Enum.Parse<Coverage>(r.GetString(state)));
                    var itemId = r.GetInt64(3);
                    var labels = legacyLabels.GetValueOrDefault(itemId) ?? r.GetString(6);
                    results.Add(new(r.GetInt64(0), r.GetString(1), r.GetString(2), itemId, Label(4, 9),
                        Label(5, 10), labels, Label(7, 8), labels.Length > 0, Enum.Parse<Coverage>(r.GetString(8))));
                }
            }
        }
        return new(study, [.. files], [.. history], [.. results], header?.State, header?.Setup, header?.Selection);
    }

    // Older rows contain a comma-separated caption. Resolve the original IDs in one query
    // rather than rewriting the database or replacing text inside user-defined names.
    private Dictionary<long, string> LegacyLabels(RunHeader run, CancellationToken token)
    {
        var categories = run.Setup.Rules.Categories;
        if (run.Setup.IndependentCategories || !categories.Any(c => c.Name != c.DisplayName)) return [];
        var names = categories.ToDictionary(c => c.Id, c => c.DisplayName);
        using var cmd = Command("""
            SELECT r.ItemId, r.CategoryId FROM AnalysisRunItems i JOIN AnalysisResults r ON i.Id=r.ItemId
            WHERE i.RunId=$run AND r.Positive=1 GROUP BY r.ItemId,r.CategoryId ORDER BY min(r.Id)
            """, null, ("run", run.Id));
        using var reader = cmd.ExecuteReader();
        var labels = new Dictionary<long, List<string>>();
        while (reader.Read())
        {
            token.ThrowIfCancellationRequested();
            var item = reader.GetInt64(0);
            var id = reader.GetString(1);
            if (!labels.TryGetValue(item, out var list)) labels[item] = list = [];
            list.Add(names.GetValueOrDefault(id, id));
        }
        return labels.ToDictionary(x => x.Key, x => string.Join(", ", x.Value));
    }

    private RunState ObservedState(RunState state)
    {
        if (state != RunState.Running) return state;
        var path = StoragePaths.Resolve(Folder, ".analysis.lock");
        if (!File.Exists(path)) return RunState.Interrupted;
        try
        {
            // A stale marker can survive a hard process termination. A live lease denies this open.
            using var check = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return RunState.Interrupted;
        }
        catch (IOException) { return RunState.Running; }
    }

    public RunHeader GetRun(long run)
    {
        using var cmd = Command("""
            SELECT InvestigationId,Name,Network,Started,Ended,State,Parameters,Setup FROM AnalysisRuns WHERE Id=$id
            """, null, ("id", run));
        using var r = cmd.ExecuteReader();
        if (!r.Read()) throw new InvalidDataException("Запуск не найден.");
        return new(run, r.GetString(0), r.GetString(1), r.GetString(2), r.GetDateTimeOffset(3),
            r.IsDBNull(4) ? null : r.GetDateTimeOffset(4), ObservedState(Enum.Parse<RunState>(r.GetString(5))),
            JsonSerializer.Deserialize<Selection>(r.GetString(6))!, JsonSerializer.Deserialize<AnalysisSetup>(r.GetString(7))!);
    }

    public sealed record Work(long Id, InputStamp Stamp, Coverage Sign, Coverage Ml);
    public (long Id, List<Work> Items) Start(Selection selection, AnalysisSetup setup, CancellationToken token)
    {
        var ruleVersion = selection.Signatures ? setup.RuleVersion : "";
        var modelVersion = selection.Ml ? setup.ModelVersion : "";
        var fixedIds = selection.FixedIds?.ToHashSet();
        var marked = selection.Marked.ToHashSet();
        var work = new List<Work>();
        var header = Header();
        var study = Study();
        // Pin only metadata and input fingerprints, never retain a collection of document texts.
        foreach (var file in List().Where(f => f.Available && selection.Sources.Contains(f.Protocol)))
        {
            token.ThrowIfCancellationRequested();
            if (fixedIds != null && !fixedIds.Contains(file.Id)) continue;
            if (selection.Scope == Scope.Marked && !marked.Contains(file.Id)) continue;
            var stamp = Stamp(file);
            var needs = selection.Scope == Scope.New
                ? Needs(file.Id, Key(stamp, ruleVersion), Key(stamp, modelVersion)) : (true, true);
            Coverage Method(bool selected, bool needed) => !selected ? Coverage.Off : needed ? Coverage.Pending : Coverage.Current;
            var sign = Method(selection.Signatures, needs.Item1);
            var ml = Method(selection.Ml, needs.Item2);
            if (sign == Coverage.Pending || ml == Coverage.Pending) work.Add(new(0, stamp, sign, ml));
        }
        if (selection.Scope == Scope.Marked && fixedIds != null && work.Count != fixedIds.Count)
            throw new MaterialException("Список доступных материалов изменился. Обновите исследование и проверьте отметки.");
        if (work.Count == 0) throw new MaterialException("Нет доступных материалов для анализа.");
        using var tx = _db.BeginTransaction();
        using var cmd = Command("""
            INSERT INTO AnalysisRuns(InvestigationId,Name,Network,Started,State,Parameters,Setup)
            VALUES($study,$name,$network,$now,'Running',$selection,$setup) RETURNING Id
            """, tx, ("study", study), ("name", header.Name), ("network", header.Network), ("now", DateTimeOffset.UtcNow),
            ("selection", JsonSerializer.Serialize(selection with
                { Directory = "", FixedIds = null, RuleVersion = ruleVersion, ModelVersion = modelVersion })),
            ("setup", JsonSerializer.Serialize(setup)));
        long run = (long)cmd.ExecuteScalar()!;
        for (int i = 0; i < work.Count; i++)
        {
            token.ThrowIfCancellationRequested();
            var job = work[i];
            var file = job.Stamp.File;
            using var insert = Command("""
                INSERT INTO AnalysisRunItems(RunId,ResourceId,Name,Source,Snapshot,SignState,MlState,SignKey,MlKey)
                VALUES($run,$id,$name,$protocol,$input,$s,$m,$sk,$mk) RETURNING Id
                """, tx, ("run", run), ("id", file.Id), ("name", file.Name), ("protocol", file.Protocol),
                ("input", JsonSerializer.Serialize(job.Stamp)), ("s", job.Sign.ToString()), ("m", job.Ml.ToString()),
                ("sk", selection.Signatures ? Key(job.Stamp, ruleVersion) : ""),
                ("mk", selection.Ml ? Key(job.Stamp, modelVersion) : ""));
            work[i] = job with { Id = (long)insert.ExecuteScalar()! };
        }
        tx.Commit();
        return (run, work);
    }

    public bool Unchanged(InputStamp stamp, AnalysisInput input) => input.Resource == stamp.File &&
        stamp.TextHash == StoragePaths.Digest(input.Text) && Stamp(input.Resource) == stamp;

    public void Store(ItemResult item, AnalysisSetup setup)
    {
        using var tx = _db.BeginTransaction();
        var s = item.Signatures;
        var m = item.Ml;
        if (Run("""
            UPDATE AnalysisRunItems SET Status=$status,SignState=$s,MlState=$m,SignNote=$sn,MlNote=$mn,
              Integrity=$integrity,Preparation=$prep,Categories=$categories,SignLabel=$sl,MlLabel=$ml,Outcome=$outcome
              WHERE Id=$id AND Status='Pending'
            """, tx, ("status", item.State.ToString()), ("s", s.State.ToString()), ("m", m.State.ToString()),
            ("sn", s.Note), ("mn", m.Note), ("integrity", item.Integrity), ("prep", item.Preparation),
            ("categories", string.Join(", ", item.PositiveCategories(setup).Select(setup.DisplayNameOf))),
            ("sl", AnalysisLabels.Method(s, false)), ("ml", AnalysisLabels.Method(m, true)),
            ("outcome", AnalysisLabels.Outcome(item)), ("id", item.ItemId)) != 1) throw new InvalidDataException();
        foreach (var (method, result) in new[] { ("Signatures", s), ("ML.NET", m) })
        foreach (var a in result.Results)
        {
            using var add = Command("""
                INSERT INTO AnalysisResults(ItemId,Method,CategoryId,Positive,Score,Threshold,ScoreType,Model)
                VALUES($item,$method,$category,$positive,$score,$threshold,$type,$model) RETURNING Id
                """, tx, ("item", item.ItemId), ("method", method), ("category", a.CategoryId), ("positive", a.Positive),
                ("score", a.Score), ("threshold", a.Threshold), ("type", a.ScoreType), ("model", a.Model));
            var id = (long)add.ExecuteScalar()!;
            foreach (var e in a.Evidence)
                Run("""
                    INSERT INTO SignatureMatches(ResultId,RuleId,Revision,Fragment,Offset,Length,Occurrences)
                    VALUES($id,$rule,$rev,$part,$offset,$length,$count)
                    """, tx, ("id", id), ("rule", e.RuleId), ("rev", e.Revision), ("part", e.Fragment),
                    ("offset", e.Offset), ("length", e.Length), ("count", e.Count));
        }
        tx.Commit();
    }

    public void FinishRun(long id, RunState state)
    {
        using var tx = _db.BeginTransaction();
        Run("""
            UPDATE AnalysisRunItems SET Status='Cancelled',SignState=CASE WHEN SignState='Pending' THEN 'Cancelled' ELSE SignState END,
                MlState=CASE WHEN MlState='Pending' THEN 'Cancelled' ELSE MlState END
            WHERE RunId=$id AND Status='Pending'
            """, tx, ("id", id));
        Run("UPDATE AnalysisRuns SET State=$state,Ended=$now WHERE Id=$id AND State='Running'", tx,
            ("state", state.ToString()), ("now", DateTimeOffset.UtcNow), ("id", id));
        tx.Commit();
    }
}
