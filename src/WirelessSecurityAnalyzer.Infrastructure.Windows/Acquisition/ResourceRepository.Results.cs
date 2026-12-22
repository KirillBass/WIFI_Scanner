using System.Text.Json;
using Microsoft.Data.Sqlite;
using WirelessSecurityAnalyzer.Core.Content;

namespace WirelessSecurityAnalyzer.Infrastructure.Windows.Acquisition;

internal sealed partial class ResourceRepository
{
    // ReviewDecisions already has a unique (ItemId, CategoryId) key. The separator
    // is outside the ID alphabet, so existing unqualified decisions stay unambiguous.
    private static CategoryKey ReadReviewKey(string value) => value.Split(':', 2) switch
    {
        ["Signatures", var id] => new(AnalysisMethod.Signatures, id),
        ["ML.NET", var id] => new(AnalysisMethod.Ml, id),
        [var id] => new(AnalysisMethod.Legacy, id),
        _ => throw new InvalidDataException("Неизвестный метод анализа.")
    };

    public ItemResult Details(long run, long item)
    {
        using var tx = _db.BeginTransaction(deferred: true);
        using var lookup = Command("""
            SELECT Snapshot,Integrity,Preparation,SignState,MlState,SignNote,MlNote FROM AnalysisRunItems
            WHERE RunId=$run AND Id=$item
            """, tx, ("run", run), ("item", item));
        using var row = lookup.ExecuteReader();
        if (!row.Read()) throw new InvalidDataException("Запись не найдена.");
        var input = JsonSerializer.Deserialize<InputStamp>(row.GetString(0))!;
        var sign = new List<Assessment>();
        var ml = new List<Assessment>();
        using var cmd = Command("""
            SELECT Id,Method,CategoryId,Positive,Score,Threshold,ScoreType,Model FROM AnalysisResults
            WHERE ItemId=$item ORDER BY Id
            """, tx, ("item", item));
        using (var r = cmd.ExecuteReader())
        while (r.Read())
        {
            var evidence = new List<Evidence>();
            bool isRule = r.GetString(1) == "Signatures";
            if (isRule && r.GetBoolean(3))
            {
                using var matches = Command("""
                    SELECT RuleId,Revision,Fragment,Offset,Length,Occurrences FROM SignatureMatches WHERE ResultId=$rid ORDER BY Id
                    """, tx, ("rid", r.GetInt64(0)));
                using var e = matches.ExecuteReader();
                while (e.Read()) evidence.Add(new(e.GetString(0), e.GetInt64(1), e.GetString(2),
                    e.GetInt32(3), e.GetInt32(4), e.GetInt32(5)));
            }
            (isRule ? sign : ml).Add(new(r.GetString(2), r.GetBoolean(3), [.. evidence],
                r.IsDBNull(4) ? null : r.GetDouble(4), r.IsDBNull(5) ? null : r.GetDouble(5), r.GetString(6), r.GetString(7)));
        }
        var decisions = new List<Decision>();
        using var reviews = Command("SELECT CategoryId,Verdict,Comment,Time FROM ReviewDecisions WHERE ItemId=$item",
            tx, ("item", item));
        using (var r = reviews.ExecuteReader())
            while (r.Read()) decisions.Add(new(ReadReviewKey(r.GetString(0)), Enum.Parse<Review>(r.GetString(1)),
                r.GetString(2), r.GetDateTimeOffset(3)));
        var result = new ItemResult(item, input, row.GetString(1), row.GetString(2),
            new(Enum.Parse<Coverage>(row.GetString(3)), row.GetString(5), [.. sign]),
            new(Enum.Parse<Coverage>(row.GetString(4)), row.GetString(6), [.. ml]), [.. decisions]);
        row.Close();
        tx.Commit();
        return result;
    }

    public IEnumerable<ItemResult> Items(long run, CancellationToken token)
    {
        long last = 0;
        while (true)
        {
            token.ThrowIfCancellationRequested();
            using var cmd = Command("SELECT Id FROM AnalysisRunItems WHERE RunId=$run AND Id>$id ORDER BY Id LIMIT 200",
                null, ("run", run), ("id", last));
            var ids = new List<long>();
            using (var r = cmd.ExecuteReader()) while (r.Read()) ids.Add(r.GetInt64(0));
            if (ids.Count == 0) yield break;
            foreach (var id in ids)
            {
                token.ThrowIfCancellationRequested();
                yield return Details(run, id);
                last = id;
            }
        }
    }

    public void Decide(long run, long item, Decision decision)
    {
        if (!Enum.IsDefined(decision.Verdict) || decision.Comment.Length > 2000) throw new InvalidDataException();
        var category = decision.Category;
        var method = category.Method switch
        {
            AnalysisMethod.Signatures => "Signatures",
            AnalysisMethod.Ml => "ML.NET",
            AnalysisMethod.Legacy => "",
            _ => throw new InvalidDataException()
        };
        if (GetRun(run).Setup.IndependentCategories != (method.Length != 0))
            throw new MaterialException("Метод не соответствует сохранённому запуску.");
        var key = method.Length == 0 ? category.Id : $"{method}:{category.Id}";
        if (Run("""
            INSERT INTO ReviewDecisions(ItemId,CategoryId,Verdict,Comment,Time)
            SELECT $item,$key,$decision,$comment,$now WHERE EXISTS(
              SELECT 1 FROM AnalysisRunItems i JOIN AnalysisResults r ON i.Id=r.ItemId
              WHERE i.Id=$item AND i.RunId=$run AND r.CategoryId=$cat AND r.Positive=1
                AND ($method='' OR r.Method=$method))
            ON CONFLICT(ItemId,CategoryId) DO UPDATE SET Verdict=excluded.Verdict,Comment=excluded.Comment,Time=excluded.Time
            """, null, ("item", item), ("key", key), ("cat", category.Id), ("method", method),
            ("run", run), ("decision", decision.Verdict.ToString()),
            ("comment", decision.Comment), ("now", DateTimeOffset.UtcNow)) != 1)
            throw new MaterialException("Выберите категорию с обнаруженными признаками.");
    }
}
