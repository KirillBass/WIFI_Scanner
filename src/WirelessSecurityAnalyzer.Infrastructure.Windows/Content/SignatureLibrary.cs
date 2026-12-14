using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using WirelessSecurityAnalyzer.Core.Content;
using WirelessSecurityAnalyzer.Infrastructure.Windows.Acquisition;

namespace WirelessSecurityAnalyzer.Infrastructure.Windows.Content;

// A revision is an immutable catalog, including previous and disabled definitions.
public sealed class SignatureLibrary(string data) : ISignatureLibrary
{
    public SignatureLibrary() : this(PortableData.DirectoryPath) { }

    private SqliteConnection Open()
    {
        var folder = StoragePaths.Resolve(StoragePaths.Root(data), "Signatures");
        Directory.CreateDirectory(folder);
        foreach (var suffix in new[] { "-journal", "-wal", "-shm" })
            StoragePaths.Resolve(folder, "signatures.db" + suffix);
        var db = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = StoragePaths.Resolve(folder, "signatures.db"), Pooling = false, DefaultTimeout = 2
        }.ToString());
        try
        {
            db.Open();
            using var cmd = db.CreateCommand();
            cmd.CommandText = "PRAGMA trusted_schema=OFF; PRAGMA user_version";
            if ((long)cmd.ExecuteScalar()! == 0)
            {
                using var tx = db.BeginTransaction();
                cmd.Transaction = tx;
                cmd.CommandText = """
                    CREATE TABLE IF NOT EXISTS Revisions(
                       Id INTEGER PRIMARY KEY, Created TEXT NOT NULL, Source TEXT NOT NULL,
                       Hash TEXT NOT NULL, Catalog TEXT NOT NULL);
                    PRAGMA user_version=1;
                    SELECT count(*) FROM Revisions
                    """;
                if ((long)cmd.ExecuteScalar()! == 0)
                {
                    const string demo = "Демонстрационные примеры WSA";
                    var now = DateTimeOffset.UtcNow;
                    Insert(db, tx, 1, [
                        new("demo.space", "Демо · Космос", "Космическая тематика", demo, now, Demo: true),
                        new("demo.garden", "Демо · Сад", "Садоводство", demo, now, Demo: true),
                        new("demo.warm", "Демо · Тёплые цвета", "Изображения в тёплых тонах", demo, now, Demo: true)
                    ], [
                        new("demo.orbit", "demo.space", RuleKind.Phrase, "орбитальная станция", demo, now, Demo: true),
                        new("demo.telescope", "demo.space", RuleKind.Word, "телескоп", demo, now, Demo: true),
                        new("demo.apple", "demo.garden", RuleKind.Word, "яблоня", demo, now, Demo: true)
                    ], demo);
                }
                tx.Commit();
            }
            cmd.Transaction = null;
            cmd.CommandText = "PRAGMA user_version";
            if ((long)cmd.ExecuteScalar()! != 1) throw new InvalidDataException("Версия справочника не поддерживается.");
            return db;
        }
        catch { db.Dispose(); throw; }
    }

    private static RuleSet Latest(SqliteConnection db, SqliteTransaction? tx = null)
    {
        using var cmd = db.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "SELECT Id,Hash,Catalog FROM Revisions ORDER BY Id DESC LIMIT 1";
        using var r = cmd.ExecuteReader();
        if (!r.Read() || r.GetString(1) != StoragePaths.Digest(r.GetString(2)))
            throw new InvalidDataException("Контрольная сумма справочника не совпала.");
        var catalog = JsonSerializer.Deserialize<RuleSet>(r.GetString(2)) ?? throw new InvalidDataException();
        Validate(catalog.Categories, catalog.Rules);
        return catalog with { Revision = r.GetInt64(0), Hash = r.GetString(1) };
    }

    public RuleSet Read()
    {
        using var db = Open();
        return Latest(db);
    }

    private static void Validate(Category[] categories, Signature[] rules)
    {
        static bool ValidId(string id) => Regex.IsMatch(id, @"\A[A-Za-z0-9._-]{1,80}\z");
        if (categories.Any(c => !ValidId(c.Id) || string.IsNullOrWhiteSpace(c.Name) ||
            string.IsNullOrWhiteSpace(c.Description) || string.IsNullOrWhiteSpace(c.Source))
            || categories.DistinctBy(c => c.Id).Count() != categories.Length)
            throw new InvalidDataException("Для категории нужны уникальный ID (A-Z, a-z, 0-9, ._-), название, описание и источник.");
        var parents = categories.Select(c => c.Id).ToHashSet();
        var keys = new HashSet<string>();
        var ids = new HashSet<string>();
        foreach (var r in rules)
        {
            if (!ValidId(r.Id) || !ids.Add(r.Id) || string.IsNullOrWhiteSpace(r.Source) || !parents.Contains(r.CategoryId))
                throw new InvalidDataException("Проверьте ID правила, источник и выбранную категорию.");
            if (!keys.Add(SignatureAnalyzer.Key(r))) throw new InvalidDataException("В категории уже есть такое правило.");
        }
    }

    private static RuleSet Insert(SqliteConnection db, SqliteTransaction tx, long revision, Category[] categories,
        Signature[] rules, string source, string[]? retired = null)
    {
        Validate(categories, rules);
        var set = new RuleSet(revision, "", categories, rules) { RetiredIds = retired };
        var json = JsonSerializer.Serialize(set);
        var hash = StoragePaths.Digest(json);
        using var cmd = db.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "INSERT INTO Revisions VALUES($id,$time,$source,$hash,$catalog)";
        cmd.Parameters.AddWithValue("$id", revision);
        cmd.Parameters.AddWithValue("$time", DateTimeOffset.UtcNow);
        cmd.Parameters.AddWithValue("$source", source);
        cmd.Parameters.AddWithValue("$hash", hash);
        cmd.Parameters.AddWithValue("$catalog", json);
        cmd.ExecuteNonQuery();
        return set with { Hash = hash };
    }

    private RuleSet Change(long expectedRevision, string source, Func<RuleSet, RuleSet> change)
    {
        using var db = Open();
        using var tx = db.BeginTransaction();
        var old = Latest(db, tx);
        if (old.Revision != expectedRevision) throw new InvalidDataException("Справочник изменился. Откройте его заново.");
        var updated = change(old);
        var next = Insert(db, tx, expectedRevision + 1, updated.Categories, updated.Rules, source, updated.RetiredIds);
        tx.Commit();
        return next;
    }

    public RuleSet Save(long expectedRevision, Category? category, Signature? rule) =>
        Change(expectedRevision, rule?.Source ?? category?.Source ?? throw new InvalidDataException(), old =>
    {
        var categories = old.Categories.ToDictionary(x => x.Id);
        var rules = old.Rules.ToDictionary(x => x.Id);
        if (category != null && !categories.ContainsKey(category.Id) && old.RetiredIds?.Contains(category.Id) == true ||
            rule != null && !rules.ContainsKey(rule.Id) && old.RetiredIds?.Contains(rule.Id) == true)
            throw new InvalidDataException("Этот ID уже использовался в удалённой записи. Укажите другой ID.");
        if (category != null) categories[category.Id] = category with
        {
            Demo = category.Demo || categories.GetValueOrDefault(category.Id)?.Demo == true ||
                category.Id.StartsWith("demo.", StringComparison.Ordinal),
            Updated = DateTimeOffset.UtcNow
        };
        if (rule != null) rules[rule.Id] = rule with
        {
            Demo = rule.Demo || rules.GetValueOrDefault(rule.Id)?.Demo == true ||
                rule.Id.StartsWith("demo.", StringComparison.Ordinal),
            Updated = DateTimeOffset.UtcNow
        };
        return old with { Categories = [.. categories.Values], Rules = [.. rules.Values] };
    });

    public RuleSet DeleteRule(long expectedRevision, string ruleId) =>
        Change(expectedRevision, $"Удалено правило {ruleId}", old =>
        {
            if (!old.Rules.Any(r => r.Id == ruleId)) throw new InvalidDataException("Правило не найдено.");
            return old with
            {
                Rules = old.Rules.Where(r => r.Id != ruleId).ToArray(),
                RetiredIds = [.. old.RetiredIds ?? [], ruleId]
            };
        });

    public RuleSet DeleteCategory(long expectedRevision, string categoryId) =>
        Change(expectedRevision, $"Удалена категория {categoryId}", old =>
        {
            if (!old.Categories.Any(c => c.Id == categoryId)) throw new InvalidDataException("Категория не найдена.");
            CheckCategoryRemoval(categoryId);
            return old with
            {
                Categories = old.Categories.Where(c => c.Id != categoryId).ToArray(),
                Rules = old.Rules.Where(r => r.CategoryId != categoryId).ToArray(),
                RetiredIds = [.. old.RetiredIds ?? [], categoryId, .. old.Rules.Where(r => r.CategoryId == categoryId).Select(r => r.Id)]
            };
        });

    // Inspect manifests, including disabled categories and models that could not be loaded.
    // The sample set can become active again when the portable override is removed.
    public void CheckCategoryRemoval(string categoryId)
    {
        try
        {
            foreach (var root in new[] { StoragePaths.Resolve(StoragePaths.Root(data), "Models"),
                Path.Combine(AppContext.BaseDirectory, "ModelSamples") })
            foreach (var kind in new[] { "Text", "Images" })
            {
                var folder = StoragePaths.Resolve(StoragePaths.Root(root), kind);
                if (!Directory.Exists(folder)) continue;
                foreach (var path in Directory.EnumerateFiles(folder, "*.json"))
                {
                    using var stream = File.OpenRead(StoragePaths.Root(path));
                    if (stream.Length > 1024 * 1024) throw new JsonException();
                    var model = JsonSerializer.Deserialize<ModelInfo>(stream);
                    if (string.IsNullOrWhiteSpace(model?.CategoryId)) throw new JsonException();
                    if (model.CategoryId == categoryId)
                        throw new InvalidDataException($"Удаление невозможно. С категорией связана модель ML.NET «{AnalysisLabels.Caption(model.Name ?? Path.GetFileName(path))}». Категория и правила сохранены.");
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            throw new InvalidDataException("Не удалось проверить связи с моделями ML.NET. Удаление отменено.", ex);
        }
    }
}
