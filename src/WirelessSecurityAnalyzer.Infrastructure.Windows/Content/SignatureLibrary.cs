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
        var keys = new HashSet<string>();
        var ids = new HashSet<string>();
        foreach (var r in rules)
        {
            if (!ValidId(r.Id) || !ids.Add(r.Id) || string.IsNullOrWhiteSpace(r.Source) || !categories.Any(c => c.Id == r.CategoryId))
                throw new InvalidDataException("Проверьте ID правила, источник и выбранную категорию.");
            if (!keys.Add(SignatureAnalyzer.Key(r))) throw new InvalidDataException("В категории уже есть такое правило.");
        }
    }

    private static RuleSet Insert(SqliteConnection db, SqliteTransaction tx, long revision, Category[] categories,
        Signature[] rules, string source)
    {
        Validate(categories, rules);
        var set = new RuleSet(revision, "", categories, rules);
        var json = JsonSerializer.Serialize(set);
        using var cmd = db.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "INSERT INTO Revisions VALUES($id,$time,$source,$hash,$catalog)";
        cmd.Parameters.AddWithValue("$id", revision);
        cmd.Parameters.AddWithValue("$time", DateTimeOffset.UtcNow);
        cmd.Parameters.AddWithValue("$source", source);
        cmd.Parameters.AddWithValue("$hash", StoragePaths.Digest(json));
        cmd.Parameters.AddWithValue("$catalog", json);
        cmd.ExecuteNonQuery();
        return set with { Hash = StoragePaths.Digest(json) };
    }

    public RuleSet Save(long expectedRevision, Category? category, Signature? rule)
    {
        using var db = Open();
        using var tx = db.BeginTransaction();
        var old = Latest(db, tx);
        if (old.Revision != expectedRevision) throw new InvalidDataException("Справочник изменился. Откройте его заново.");
        var categories = old.Categories.ToDictionary(x => x.Id);
        var rules = old.Rules.ToDictionary(x => x.Id);
        if (category != null) categories[category.Id] = category with
        {
            Demo = category.Demo || category.Id.StartsWith("demo.", StringComparison.Ordinal),
            Updated = DateTimeOffset.UtcNow
        };
        if (rule != null) rules[rule.Id] = rule with
        {
            Demo = rule.Demo || rule.Id.StartsWith("demo.", StringComparison.Ordinal),
            Updated = DateTimeOffset.UtcNow
        };
        var next = Insert(db, tx, expectedRevision + 1, [.. categories.Values], [.. rules.Values],
            rule?.Source ?? category?.Source ?? throw new InvalidDataException());
        tx.Commit();
        return next;
    }
}
