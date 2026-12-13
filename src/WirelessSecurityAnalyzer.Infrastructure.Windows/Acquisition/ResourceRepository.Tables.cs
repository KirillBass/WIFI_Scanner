using Microsoft.Data.Sqlite;
using WirelessSecurityAnalyzer.Core.Acquisition;

namespace WirelessSecurityAnalyzer.Infrastructure.Windows.Acquisition;

internal sealed partial class ResourceRepository
{
    internal void ConfigureBrowser()
    {
        _db.CreateFunction<string?, string, bool>("wsa_contains",
            (value, text) => value?.Contains(text, StringComparison.OrdinalIgnoreCase) == true, isDeterministic: true);
        _db.CreateCollation("wsa_nocase", StringComparer.OrdinalIgnoreCase.Compare);
    }

    internal long DataVersion => Scalar("PRAGMA data_version");

    internal CancellationTokenRegistration InterruptOnCancellation(CancellationToken token) =>
        token.Register(() => SQLitePCL.raw.sqlite3_interrupt(_db.Handle));

    // The table names, column names and primary keys all come from DatabaseTable.All.
    internal void CheckTables()
    {
        if (Scalar("PRAGMA application_id") != ApplicationId || Scalar("PRAGMA user_version") is not (Version or AnalysisVersion))
            throw new InvalidDataException();
        foreach (var table in HasAnalysis ? DatabaseTable.WithAnalysis : DatabaseTable.All)
        {
            if (Scalar("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name=$name AND rootpage>0",
                    ("name", table.Name)) != 1)
                throw new InvalidDataException();
            using var cmd = Command("SELECT name, pk FROM pragma_table_info($name)", null, ("name", table.Name));
            using var reader = cmd.ExecuteReader();
            var required = table.Fields.Select(f => f.Name).ToHashSet();
            while (reader.Read())
            {
                string field = reader.GetString(0);
                if (reader.GetInt32(1) != (field == table.Fields[0].Name ? 1 : 0)) throw new InvalidDataException();
                required.Remove(field);
            }
            if (required.Count != 0) throw new InvalidDataException();
        }
    }

    // Only the selected row can return an entire document.
    private static string Columns(DatabaseTable table, bool preview) =>
        string.Join(",", table.Fields.Select(f => preview ? $"substr([{f.Name}],1,129)" : $"[{f.Name}]"));

    private static DatabaseRecord Record(SqliteDataReader reader)
    {
        var fields = new string?[reader.FieldCount];
        for (int i = 0; i < fields.Length; i++)
            fields[i] = reader.IsDBNull(i) ? null : reader.GetString(i);
        return new(fields[0] ?? throw new InvalidDataException(), fields);
    }

    internal DatabaseRecord? Details(DatabaseTable table, string key, SqliteTransaction? tx = null)
    {
        using var cmd = Command($"SELECT {Columns(table, false)} FROM [{table.Name}] WHERE [{table.Fields[0].Name}]=$id",
            tx, ("id", key));
        using var reader = cmd.ExecuteReader();
        return reader.Read() ? Record(reader) : null;
    }

    internal DatabasePage ReadPage(DatabaseQuery query, CancellationToken token)
    {
        var table = query.Table;
        var source = $"[{table.Name}]";
        var id = $"[{table.Fields[0].Name}]";
        var column = table.Fields[query.SortIndex].Name;
        var where = query.Search.Length == 0 ? "" : " WHERE " + string.Join(" OR ",
            table.Fields.Select(f => $"wsa_contains([{f.Name}],$text)"));
        var direction = query.Descending ? "DESC" : "ASC";
        var order = query.SortIndex == 0 ? $"{id} {direction}" : $"[{column}] COLLATE wsa_nocase {direction}, {id}";
        const int size = DatabaseQuery.PageSize;

        // A deferred read transaction gives counts, the page and its details one committed snapshot.
        using var tx = _db.BeginTransaction(deferred: true);
        SqliteCommand Select(string sql, bool filtered = true)
        {
            token.ThrowIfCancellationRequested();
            var cmd = Command(sql, tx);
            if (filtered && where.Length > 0) cmd.Parameters.AddWithValue("$text", query.Search);
            return cmd;
        }
        long Count(bool filtered)
        {
            using var cmd = Select($"SELECT count(*) FROM {source}{(filtered ? where : "")}", filtered);
            return (long)cmd.ExecuteScalar()!;
        }
        List<DatabaseRecord> Rows(long index)
        {
            using var cmd = Select($"SELECT {Columns(table, true)} FROM {source}{where} ORDER BY {order} LIMIT $take OFFSET $skip");
            cmd.Parameters.AddWithValue("$take", size);
            cmd.Parameters.AddWithValue("$skip", index * size);
            using var r = cmd.ExecuteReader();
            var records = new List<DatabaseRecord>(size);
            while (r.Read())
            {
                token.ThrowIfCancellationRequested();
                records.Add(Record(r));
            }
            return records;
        }

        using var title = Select("SELECT substr(Name,1,180) FROM Investigations LIMIT 1", false);
        var name = title.ExecuteScalar() as string ?? "";
        var total = Count(false);
        var matches = where.Length == 0 ? total : Count(true);
        var page = Math.Clamp(query.Page, 0, Math.Max(0, matches - 1) / size);
        var rows = Rows(page);
        var selected = query.SelectedKey;
        if (selected != null && rows.Count != 0 && rows.All(r => r.Key != selected))
        {
            // A sort field can change, or an insertion can move the selection across a page boundary.
            using var find = Select($"""
                SELECT position FROM (
                  SELECT {id} AS pk, row_number() OVER (ORDER BY {order})-1 AS position FROM {source}{where}
                ) WHERE pk=$key
                """);
            find.Parameters.AddWithValue("$key", selected);
            if (find.ExecuteScalar() is long offset)
            {
                page = offset / size;
                rows = Rows(page);
            }
        }
        var active = rows.FirstOrDefault(x => x.Key == selected) ?? rows.FirstOrDefault();
        token.ThrowIfCancellationRequested();
        var details = active == null ? null : Details(table, active.Key, tx);
        tx.Commit();
        return new(name, total, matches, page, rows, details) { HasAnalysis = HasAnalysis };
    }
}
