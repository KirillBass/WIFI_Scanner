using System.Net;
using WirelessSecurityAnalyzer.Core.Models;
using WirelessSecurityAnalyzer.Core.NetworkAudit;

namespace WirelessSecurityAnalyzer.Core.Acquisition;

// This object lives only as long as the selection dialog. Credentials never enter the archive.
public sealed class ResourceSelection
{
    private ResourceSelection(LocalNetworkInfo network, AuditRow endpoint, string root, string[] folders,
        NetworkCredential? account, IReadOnlyList<Material> items)
    {
        Network = network;
        Endpoint = endpoint;
        Root = root;
        Folders = folders;
        Account = account;
        Items = items;
    }

    public LocalNetworkInfo Network { get; }
    public AuditRow Endpoint { get; }
    public string Protocol => TargetServiceMatcher.Family(Endpoint.Protocol)!;
    public string Root { get; }
    public IReadOnlyList<string> Folders { get; }
    public NetworkCredential? Account { get; }
    public IReadOnlyList<Material> Items { get; }

    public static ResourceSelection Directory(LocalNetworkInfo network, AuditRow endpoint, string root,
        string[] folders, NetworkCredential? account, bool allowPlaintext, IEnumerable<ResourceEntry> entries)
    {
        if (!endpoint.HasFileService || root.Length == 0 || folders.Any(f => !ResourcePath.IsSegment(f)) ||
            endpoint.Protocol == "FTP" && account != null && !allowPlaintext)
            throw new InvalidOperationException("Сначала откройте каталог с выбранной учётной записью.");
        var items = entries.Where(x => x.Kind == ResourceEntryKind.File && ResourcePath.IsSegment(x.Name))
            .Select(x => new Material(x.Name, x.RemotePath, x.SizeBytes, x.ModifiedAt, x.CreatedAt)).ToArray();
        return new(network, endpoint, root, [.. folders], account, items);
    }

    public static ResourceSelection Page(LocalNetworkInfo network, AuditRow endpoint, HttpSiteResult site, HttpPage page)
    {
        if (!endpoint.HasConfirmedHttp || !site.IsFound || site.SessionId != endpoint.SessionId ||
            site.AuditId != endpoint.AuditId || !site.Address.Equals(endpoint.Target.Address) || site.Port != endpoint.Port ||
            !endpoint.HttpSites.Contains(site) || !site.Pages.Contains(page))
            throw new InvalidOperationException("Выберите найденную страницу текущего сайта.");
        var items = new[] { new HttpMaterial(page.Url, "HTML", page.SizeBytes) }.Concat(page.Materials)
            .DistinctBy(x => x.Url.AbsoluteUri).Select(x =>
            {
                var name = Uri.UnescapeDataString(x.Url.Segments[^1]);
                if (name.EndsWith('/')) name = x.Kind == "HTML" ? "index.html" : "resource";
                return new Material(name, HttpSiteResult.RedactAddress(x.Url), x.SizeBytes, Kind: x.Kind, Url: x.Url);
            }).ToArray();
        return new(network, endpoint, site.Origin.AbsoluteUri, [], null, items);
    }
}

public sealed record Material(string Name, string RemotePath, long? Size = null, DateTimeOffset? Modified = null,
    DateTimeOffset? Created = null, string Kind = "Файл", Uri? Url = null);

public sealed record TransferMetadata(long? Length, string MediaType = "", string Charset = "",
    DateTimeOffset? Modified = null, string? FileName = null);

public delegate Task ReceiveStream(Stream stream, TransferMetadata metadata, CancellationToken token);

public interface IResourceTransfer
{
    string Protocol { get; }
    Task ReadFileAsync(ResourceSelection source, Material item, ReceiveStream receive, CancellationToken token);
}

public enum PreparationState { Disabled, Pending, Ready, Image, Unsupported, Empty, Protected, Partial, Failed, Cancelled }

public sealed record ExtractedContent(PreparationState State, string Method = "", string Text = "",
    string Format = "", string Message = "");

public sealed record TransferProgress(int Total, int Processed, int Saved, int Reused, int Errors,
    int PreparationIssues, long Bytes, string Status, string? Directory = null, bool Stopped = false);

public interface IResourceAcquisitionService
{
    string DefaultRoot { get; }
    event EventHandler<string>? InvestigationChanged;
    Task<TransferProgress> SaveAsync(ResourceSelection source, IReadOnlyList<Material> selected, string root,
        bool prepare, IProgress<TransferProgress> progress, CancellationToken token);
}

public sealed record StoredMaterial(long Id, string Name, string Protocol, string Server, string Address, int Port,
    string RemotePath, string RelativePath, long? Size, string Hash, string MediaType, string Status,
    string Problem, PreparationState Preparation, string PreparationMessage, string Acquired, string Modified)
{
    public bool Available => Status == "Saved";
}

public sealed record Investigation(string Directory, string Name, string Network, string State,
    IReadOnlyList<StoredMaterial> Materials, int Unfinished, int Untracked);

public sealed record AnalysisInput(StoredMaterial Resource, string? OriginalPath, string? ImagePath,
    string Text, string Method, string Format)
{
    public bool Ready => OriginalPath != null && Resource.Preparation is PreparationState.Ready or PreparationState.Image;
}

public interface IInvestigationReader
{
    Task<Investigation> OpenAsync(string directory, CancellationToken token);
    Task<AnalysisInput> ReadAsync(string directory, long id, CancellationToken token);
    string OriginalDirectory(string directory, StoredMaterial? resource);
}

public interface IContentPreparation
{
    Task<ExtractedContent> PrepareAsync(string path, string mediaType, string charset, CancellationToken token);
}
