using Microsoft.Data.Sqlite;
using WirelessSecurityAnalyzer.Core.Acquisition;

namespace WirelessSecurityAnalyzer.Infrastructure.Windows.Acquisition;

public sealed class InvestigationDatabase : IInvestigationDatabase
{
    private ResourceRepository? _reader;
    private (string Path, DateTime Created, DateTime Written, long Length) _file;
    private long? _version;
    private DatabaseQuery? _query;

    public Task<IReadOnlyList<string>> ListAsync(string root, CancellationToken token) =>
        Task.Run<IReadOnlyList<string>>(() =>
        {
            var directory = StoragePaths.Root(root);
            var results = new List<string>();
            var options = new EnumerationOptions { AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = false };
            try
            {
                foreach (var folder in Directory.EnumerateDirectories(directory, "Investigation_*", options))
                {
                    token.ThrowIfCancellationRequested();
                    var db = new FileInfo(Path.Combine(folder, "investigation.db"));
                    if (db.Exists && !db.Attributes.HasFlag(FileAttributes.ReparsePoint)) results.Add(folder);
                }
            }
            catch (DirectoryNotFoundException) when (!Directory.Exists(directory)) { return []; }
            results.Sort(StringComparer.OrdinalIgnoreCase);
            return results;
        }, token);

    public Task<DatabasePage?> ReadAsync(string directory, DatabaseQuery query, bool checkOnly, CancellationToken token) =>
        RunAsync(directory, db =>
        {
            // data_version is meaningful only on the same connection. Sample it before taking
            // the snapshot so that a racing commit always causes another refresh.
            var version = db.DataVersion;
            if (checkOnly && version == _version && _query == query) return null;
            if (version != _version) db.CheckTables();
            var page = db.ReadPage(query, token);
            _version = version;
            _query = query with { Page = page.Page, SelectedKey = page.Details?.Key };
            return page;
        }, token);

    public Task<DatabaseRecord?> DetailsAsync(string directory, DatabaseTable table, string key, CancellationToken token) =>
        RunAsync(directory, db =>
        {
            // Do not mix a fresh value from a replaced database with an old grid.
            if (_version != db.DataVersion) return null;
            var row = db.Details(table, key);
            if (_version != db.DataVersion) return null;
            if (_query?.Table == table) _query = _query with { SelectedKey = key };
            return row;
        }, token);

    private Task<T?> RunAsync<T>(string directory, Func<ResourceRepository, T?> read, CancellationToken token)
        where T : class => Task.Run(() =>
    {
        try
        {
            var root = StoragePaths.Root(directory);
            var path = ResourceRepository.DatabasePath(root);
            var file = new FileInfo(path);
            if (!file.Exists) throw new FileNotFoundException();
            var stamp = (path, file.CreationTimeUtc, file.LastWriteTimeUtc, file.Length);
            if (_reader == null || _file != stamp)
            {
                Close();
                _reader = new ResourceRepository(root);
                _reader.ConfigureBrowser();
                _file = stamp;
            }
            using var interrupt = _reader.InterruptOnCancellation(token);
            token.ThrowIfCancellationRequested();
            return read(_reader);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            Close();
            token.ThrowIfCancellationRequested();
            throw new IOException(ex switch
            {
                SqliteException { SqliteErrorCode: 5 or 6 } => "База занята. Дождитесь окончания записи.",
                FileNotFoundException or DirectoryNotFoundException or DriveNotFoundException =>
                    "База недоступна. Проверьте путь и подключение накопителя.",
                SqliteException { SqliteErrorCode: 1 or 11 or 26 } or InvalidDataException =>
                    "Файл повреждён или схема базы не поддерживается.",
                MaterialException => ex.Message,
                UnauthorizedAccessException => "Нет прав для чтения базы.",
                _ => "Не удалось прочитать базу. Проверьте доступ к файлу и накопителю."
            });
        }
    }, token);

    public void Close()
    {
        _reader?.Dispose();
        _reader = null;
        _version = null;
        _query = null;
    }

    public void Dispose() => Close();
}
