using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using WirelessSecurityAnalyzer.Core.Acquisition;

namespace WirelessSecurityAnalyzer.Infrastructure.Windows.Acquisition;

// One connection per operation. SQLite and the file rename have separate commit points.
internal sealed partial class ResourceRepository : IDisposable
{
    private const int ApplicationId = 0x57534131;
    private const int Version = 1;
    private const string Schema = """
        CREATE TABLE Investigations(
          Id TEXT PRIMARY KEY, Name TEXT NOT NULL, Created TEXT NOT NULL, Completed TEXT,
          Network TEXT NOT NULL, SessionId TEXT NOT NULL, State TEXT NOT NULL);
        CREATE TABLE ResourceSources(
          Id INTEGER PRIMARY KEY, InvestigationId TEXT NOT NULL REFERENCES Investigations(Id),
          Address TEXT NOT NULL, Port INTEGER NOT NULL, Protocol TEXT NOT NULL,
          Server TEXT NOT NULL, Root TEXT NOT NULL, UNIQUE(InvestigationId, Address, Port, Protocol, Root));
        CREATE TABLE AcquiredResources(
          Id INTEGER PRIMARY KEY, SourceId INTEGER NOT NULL REFERENCES ResourceSources(Id),
          RemotePath TEXT NOT NULL, RemoteKey TEXT NOT NULL, Name TEXT NOT NULL, Kind TEXT NOT NULL,
          Extension TEXT NOT NULL, MediaType TEXT, Charset TEXT, Size INTEGER, Modified TEXT, Created TEXT,
          Acquired TEXT, RelativePath TEXT, Sha256 TEXT, Status TEXT NOT NULL, Error TEXT);
        CREATE INDEX ByOrigin ON AcquiredResources(SourceId, RemoteKey, Sha256, Status);
        CREATE INDEX ByStatus ON AcquiredResources(Status);
        CREATE UNIQUE INDEX ByPath ON AcquiredResources(RelativePath COLLATE NOCASE) WHERE RelativePath IS NOT NULL;
        CREATE TABLE ExtractedContents(
          ResourceId INTEGER PRIMARY KEY REFERENCES AcquiredResources(Id) ON DELETE CASCADE,
          Text TEXT, Format TEXT, Method TEXT, Processed TEXT, State TEXT NOT NULL, Message TEXT,
          HandlerVersion INTEGER NOT NULL DEFAULT 1);
        """;
    private readonly SqliteConnection _db;
    public string Folder { get; }

    internal static string DatabasePath(string folder)
    {
        foreach (var ext in new[] { "-journal", "-wal", "-shm" })
            StoragePaths.Resolve(folder, "investigation.db" + ext);
        return StoragePaths.Resolve(folder, "investigation.db");
    }

    public ResourceRepository(string folder, ResourceSelection? source = null) : this(folder, source, false) { }

    internal ResourceRepository(string folder, ResourceSelection? source, bool analysisWrite)
    {
        Folder = StoragePaths.Root(folder);
        var path = DatabasePath(Folder);
        var create = source != null && !File.Exists(path);
        if (create) Directory.CreateDirectory(Folder);
        _db = new(new SqliteConnectionStringBuilder
        {
            DataSource = path, Pooling = false, ForeignKeys = true, DefaultTimeout = 2,
            Mode = create ? SqliteOpenMode.ReadWriteCreate : source == null && !analysisWrite ? SqliteOpenMode.ReadOnly : SqliteOpenMode.ReadWrite
        }.ToString());
        try
        {
            _db.Open();
            Run("PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;");
            if (!create && (Scalar("PRAGMA application_id") != ApplicationId || Scalar("PRAGMA user_version") is not (Version or AnalysisVersion)))
                throw new MaterialException("Выберите папку исследования с поддерживаемой базой investigation.db.");
            if (source == null) return;
            Run("PRAGMA locking_mode=EXCLUSIVE; PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;");
            using var transaction = _db.BeginTransaction();
            if (create)
            {
                Run(Schema, transaction);
                Run($"PRAGMA application_id={ApplicationId}; PRAGMA user_version={Version};", transaction);
                Run("INSERT INTO Investigations VALUES($id,$name,$now,NULL,$net,$session,'Running')", transaction,
                    ("id", source.Endpoint.AuditId), ("name", $"Исследование от {DateTime.Now:dd.MM.yyyy HH:mm}"),
                    ("net", $"{source.Network.DisplayName} · {source.Network.NetworkAddress}/{source.Network.PrefixLength}"),
                    ("now", DateTimeOffset.UtcNow), ("session", source.Endpoint.SessionId));
            }
            else if (Run("UPDATE Investigations SET State='Running', Completed=NULL WHERE Id=$id AND SessionId=$session",
                         transaction, ("id", source.Endpoint.AuditId), ("session", source.Endpoint.SessionId)) != 1)
                throw new MaterialException("В этой папке уже находится другое исследование.");
            transaction.Commit();
        }
        catch { _db.Dispose(); throw; }
    }

    private SqliteCommand Command(string sql, SqliteTransaction? tx, params (string Key, object? Value)[] parameters)
    {
        var cmd = _db.CreateCommand();
        cmd.CommandText = sql;
        cmd.Transaction = tx;
        foreach (var (key, value) in parameters) cmd.Parameters.AddWithValue("$" + key, value ?? DBNull.Value);
        return cmd;
    }

    private int Run(string sql, SqliteTransaction? tx = null, params (string, object?)[] parameters)
    {
        using var cmd = Command(sql, tx, parameters);
        return cmd.ExecuteNonQuery();
    }

    private long Scalar(string sql, params (string, object?)[] parameters)
    {
        using var cmd = Command(sql, null, parameters);
        return Convert.ToInt64(cmd.ExecuteScalar());
    }

    public long Register(ResourceSelection selection)
    {
        var endpoint = selection.Endpoint;
        return Scalar("""
            INSERT INTO ResourceSources(InvestigationId, Address, Port, Protocol, Server, Root)
            VALUES($audit,$ip,$port,$protocol,$server,$root)
            ON CONFLICT(InvestigationId, Address, Port, Protocol, Root) DO UPDATE SET Server=excluded.Server RETURNING Id
            """, ("audit", endpoint.AuditId), ("ip", endpoint.Address), ("port", endpoint.Port),
            ("protocol", selection.Protocol), ("server", endpoint.Name), ("root", selection.Root));
    }

    public long Begin(long source, Material item) =>
        Scalar("""
            INSERT INTO AcquiredResources(SourceId,RemotePath,RemoteKey,Name,Kind,Extension,Size,Created,Modified,Status)
            VALUES($source,$path,$key,$name,$kind,$ext,$size,$created,$modified,'Receiving') RETURNING Id
            """, ("source", source), ("path", item.RemotePath),
            ("key", StoragePaths.Digest(item.Url?.AbsoluteUri ?? item.RemotePath)), ("name", item.Name),
            ("kind", item.Kind), ("ext", Path.GetExtension(item.Name)), ("size", item.Size),
            ("created", item.Created), ("modified", item.Modified));

    public void Fail(long id, string status, string error) =>
        Run("UPDATE AcquiredResources SET Status=$status,Error=$error WHERE Id=$id AND Status IN ('Receiving','Staged')",
            null, ("id", id), ("status", status), ("error", error));

    public long Duplicate(long id, string hash) => Scalar("""
        SELECT old.Id FROM AcquiredResources old JOIN AcquiredResources current
          ON old.SourceId=current.SourceId AND old.RemoteKey=current.RemoteKey
        WHERE current.Id=$id AND old.Sha256=$hash AND old.Status='Saved' ORDER BY old.Id DESC LIMIT 1
        """, ("hash", hash), ("id", id));

    public bool PathInUse(string relative) =>
        Scalar("SELECT 1 FROM AcquiredResources WHERE RelativePath=$path COLLATE NOCASE LIMIT 1", ("path", relative)) != 0;

    public void Reuse(long id) => Run("DELETE FROM AcquiredResources WHERE Id=$id AND Status='Receiving'", null, ("id", id));

    public void Stage(long id, string path, string name, TransferMetadata info, long size, string hash, bool prepare)
    {
        var kind = ContentExtractionService.Kind(name, info.MediaType);
        using var tx = _db.BeginTransaction();
        Run("""
            UPDATE AcquiredResources SET Status='Staged',RelativePath=$path,Name=$name,Extension=$ext,
              Size=$size,Sha256=$hash,Acquired=$now,MediaType=$type,Charset=$charset,Modified=COALESCE($modified,Modified),
              Kind=CASE WHEN $kind='Other' THEN Kind ELSE $kind END
            WHERE Id=$id
            """, tx, ("id", id), ("name", name), ("ext", Path.GetExtension(name)), ("path", path), ("size", size),
            ("hash", hash), ("kind", kind), ("now", DateTimeOffset.UtcNow), ("type", info.MediaType), ("charset", info.Charset),
            ("modified", info.Modified));
        Run("INSERT INTO ExtractedContents(ResourceId,State) VALUES($id,$state)", tx,
            ("id", id), ("state", prepare ? "Pending" : "Disabled"));
        tx.Commit();
    }

    public void MarkSaved(long id) =>
        Run("UPDATE AcquiredResources SET Status='Saved', Error=NULL WHERE Id=$id AND Status='Staged'", null, ("id", id));

    public void SetContent(long id, ExtractedContent result) =>
        Run("""
            UPDATE ExtractedContents SET Text=$text,Format=$format,Method=$method,Processed=$time,State=$state,Message=$message
            WHERE ResourceId=$id
            """, null, ("id", id), ("text", result.Text), ("format", result.Format), ("method", result.Method),
            ("time", DateTimeOffset.UtcNow), ("state", result.State.ToString()), ("message", result.Message));

    public void Finish(string state) =>
        Run("""
            UPDATE Investigations SET State=CASE WHEN $state='Completed' AND EXISTS (
                SELECT 1 FROM AcquiredResources a LEFT JOIN ExtractedContents e ON e.ResourceId=a.Id
                WHERE a.Status!='Saved' OR e.State NOT IN ('Ready','Image','Disabled'))
              THEN 'Partial' ELSE $state END, Completed=$now
            """, null, ("state", state), ("now", DateTimeOffset.UtcNow));

    public (string Name, string Network, string State) Header()
    {
        using var cmd = Command("SELECT Name,Network,State FROM Investigations", null);
        using var r = cmd.ExecuteReader();
        if (!r.Read()) throw new MaterialException("В базе отсутствует описание исследования.");
        return (r.GetString(0), r.GetString(1), r.GetString(2));
    }

    public List<StoredMaterial> List(long? id = null, bool interruptedOnly = false)
    {
        using var cmd = Command("""
            SELECT a.Id,a.Name,s.Protocol,s.Server,s.Address,s.Port,a.RemotePath,ifnull(a.RelativePath,''),a.Size,
                   ifnull(a.Sha256,''),COALESCE(NULLIF(a.MediaType,''),a.Kind),a.Status,ifnull(a.Error,''),
                   ifnull(e.State,'Disabled'),ifnull(e.Message,''),ifnull(a.Acquired,''),ifnull(a.Modified,'')
            FROM AcquiredResources a JOIN ResourceSources s ON s.Id=a.SourceId
              LEFT JOIN ExtractedContents e ON e.ResourceId=a.Id
            WHERE ($id IS NULL OR a.Id=$id) AND ($recover=0 OR a.Status IN ('Receiving','Staged'))
            ORDER BY a.Id DESC
            """, null, ("id", id), ("recover", interruptedOnly));
        using var r = cmd.ExecuteReader();
        var rows = new List<StoredMaterial>();
        while (r.Read())
        {
            rows.Add(new(r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetInt32(5),
                r.GetString(6), r.GetString(7), r.IsDBNull(8) ? null : r.GetInt64(8), r.GetString(9), r.GetString(10),
                r.GetString(11), r.GetString(12), Enum.Parse<PreparationState>(r.GetString(13)), r.GetString(14),
                r.GetString(15), r.GetString(16)));
        }
        return rows;
    }

    public AnalysisInput Input(StoredMaterial row)
    {
        using var cmd = Command("""
            SELECT substr(Text,1,2000000),Method,Format FROM ExtractedContents WHERE ResourceId=$id
            """, null, ("id", row.Id));
        using var reader = cmd.ExecuteReader();
        bool found = reader.Read();
        string Field(int n) => found && !reader.IsDBNull(n) ? reader.GetString(n) : "";
        var path = row.Available ? Original(row.RelativePath) : null;
        var image = row.Preparation == PreparationState.Image || row.MediaType == "Image" ||
            ContentExtractionService.Kind(row.Name, row.MediaType) == "Image";
        return new(row, path, image ? path : null, Field(0), Field(1), Field(2));
    }

    public string Original(string relative) => relative.StartsWith("Originals/", StringComparison.Ordinal)
        ? StoragePaths.Resolve(Folder, relative) : throw new MaterialException("Путь к оригиналу вне папки материалов.");

    public async Task<StoredMaterial> VerifyAsync(StoredMaterial file, CancellationToken token)
    {
        if (file.Status == "Receiving") return file with { Status = "Interrupted", Problem = "Запись не завершена." };
        if (file.Status is not ("Saved" or "Staged")) return file;
        try
        {
            await using var stream = File.OpenRead(Original(file.RelativePath));
            if (stream.Length != file.Size ||
                Convert.ToHexStringLower(await SHA256.HashDataAsync(stream, token)) != file.Hash)
                return file with { Status = "Changed", Problem = "Размер или SHA-256 отличается от сохранённого." };
            return file with { Status = "Saved" };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return file with { Status = "Missing", Problem = "Оригинал отсутствует или недоступен." };
        }
    }

    public async Task RecoverAsync(CancellationToken token)
    {
        foreach (var item in List(interruptedOnly: true))
        {
            var verified = await VerifyAsync(item, token);
            if (verified.Available) MarkSaved(item.Id);
            else Fail(item.Id, "Interrupted", verified.Problem);
        }
        Run("UPDATE ExtractedContents SET State='Cancelled',Message='Обработка прервана.' WHERE State='Pending'");
    }

    public void Dispose() => _db.Dispose();
}
