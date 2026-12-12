using WirelessSecurityAnalyzer.Core.Acquisition;

namespace WirelessSecurityAnalyzer.Infrastructure.Windows.Acquisition;

// This reader has no dependencies on network, UI or credentials. Read-only media are supported.
public sealed class InvestigationReader : IInvestigationReader
{
    public Task<Investigation> OpenAsync(string directory, CancellationToken token) => Task.Run(async () =>
    {
        using var db = new ResourceRepository(directory);
        var header = db.Header();
        var rows = db.List();
        var accounted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var unfinished = 0;
        var untracked = 0;
        for (var i = 0; i < rows.Count; i++)
        {
            token.ThrowIfCancellationRequested();
            var row = rows[i] = await db.VerifyAsync(rows[i], token);
            if (row.Available || row.Status == "Changed") accounted.Add(db.Original(row.RelativePath));
        }
        var originals = StoragePaths.Resolve(db.Folder, "Originals");
        if (Directory.Exists(originals))
        {
            var options = new EnumerationOptions
            {
                RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = false
            };
            foreach (var path in Directory.EnumerateFiles(originals, "*", options))
            {
                token.ThrowIfCancellationRequested();
                if (accounted.Contains(path)) continue;
                if (path.EndsWith(".part", StringComparison.OrdinalIgnoreCase)) unfinished++;
                else untracked++;
            }
        }
        return new Investigation(db.Folder, header.Name, header.Network, header.State, rows, unfinished, untracked);
    }, token);

    public Task<AnalysisInput> ReadAsync(string directory, long id, CancellationToken token) => Task.Run(async () =>
    {
        using var db = new ResourceRepository(directory);
        var row = db.List(id).Single();
        return db.Input(await db.VerifyAsync(row, token));
    }, token);

    public string OriginalDirectory(string directory, StoredMaterial? resource)
    {
        var root = StoragePaths.Root(directory);
        if (!Directory.Exists(root)) throw new DirectoryNotFoundException();
        if (resource == null) return root;
        if (!resource.Available || !resource.RelativePath.StartsWith("Originals/", StringComparison.Ordinal))
            throw new InvalidDataException();
        var path = StoragePaths.Resolve(root, resource.RelativePath);
        if (!File.Exists(path)) throw new FileNotFoundException();
        return Path.GetDirectoryName(path)!;
    }
}
