using System.Net;
using AngleSharp.Dom;
using WirelessSecurityAnalyzer.Core.Acquisition;
using WirelessSecurityAnalyzer.Core.NetworkAudit;
using WirelessSecurityAnalyzer.Infrastructure.Windows.Acquisition;

namespace WirelessSecurityAnalyzer.Infrastructure.Windows.NetworkAudit;

public sealed partial class HttpSiteDiscovery : IResourceTransfer
{
    public string Protocol => "HTTP";

    private static IReadOnlyList<HttpMaterial> PageMaterials(IDocument document, Uri basis, Uri origin)
    {
        var links = new Dictionary<string, HttpMaterial>(StringComparer.Ordinal);
        foreach (var element in document.QuerySelectorAll("a[href],img[src],source[src],link[href],script[src],video[poster],object[data],img[srcset],source[srcset]"))
        {
            var field = element.LocalName switch { "a" or "link" => "href", "object" => "data", "video" => "poster", _ => "src" };
            Add(element.GetAttribute(field)?.Trim(), element.LocalName);
            if (element.GetAttribute("srcset") is { } variants && !variants.Contains("data:", StringComparison.OrdinalIgnoreCase))
                foreach (var variant in variants.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    Add(variant.Split((char[]?)null, 2)[0], "img");
        }
        return links.Values.ToArray();

        void Add(string? raw, string tag)
        {
            if (string.IsNullOrEmpty(raw) || raw.StartsWith('#')) return;
            try
            {
                var url = HttpSiteScope.Normalize(basis, raw);
                if (url == null || !HttpSiteScope.SameOrigin(origin, url) || !HttpSiteScope.IsReadOnly(url, allowDownload: true)) return;
                var type = Path.GetExtension(url.AbsolutePath).ToLowerInvariant() switch
                {
                    ".jpg" or ".jpeg" or ".png" or ".gif" or ".svg" or ".webp" or ".ico" or ".bmp" or ".avif" => "Изображение",
                    ".pdf" or ".docx" or ".doc" or ".odt" or ".rtf" or ".xlsx" or ".xls" or ".pptx" => "Документ",
                    ".txt" or ".csv" or ".md" => "Текст",
                    ".html" or ".htm" or ".aspx" or ".php" => "HTML",
                    ".js" or ".css" or ".woff" or ".woff2" or ".mjs" => "Технический",
                    _ when tag is "img" or "video" => "Изображение",
                    _ when tag is "script" or "link" => "Технический",
                    _ => "Ссылка"
                };
                links.TryAdd(url.AbsoluteUri, new(url, type));
            }
            catch (UriFormatException) { /* Ignore malformed references without changing page discovery. */ }
        }
    }

    public async Task ReadFileAsync(ResourceSelection source, Material item, ReceiveStream receive, CancellationToken token)
    {
        var endpoint = source.Endpoint;
        if (!endpoint.HasConfirmedHttp || item.Url is not { } url || !source.Items.Contains(item))
            throw new MaterialException("Выберите опубликованный материал найденной страницы.");
        var origin = new Uri(source.Root);
        var scope = new HttpSiteScope(source.Network, endpoint.Target.Address, endpoint.Port, _names, _localAddresses(), endpoint.Target.IsLocal);
        if (!HttpSiteScope.SameOrigin(origin, url) || !await scope.AllowAsync(origin, true, token))
            throw new MaterialException("HTTP-источник недоступен в выбранной сети.");
        using var client = _clients(scope);
        var (rules, problem) = await new SiteCrawler(scope, client, _options).ReadRobotsAsync(origin, token);
        if (problem.Length > 0) throw new MaterialException("Не удалось проверить ограничения robots.txt.");
        for (var hops = 0; hops <= _options.MaxRedirects; hops++)
        {
            if (!HttpSiteScope.SameOrigin(origin, url) || !await scope.AllowAsync(url, false, token) ||
                !HttpSiteScope.IsReadOnly(url, allowDownload: true) || !rules.Allows(url))
                throw new MaterialException("Адрес вне источника, содержит действие или запрещён robots.txt.");
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.UserAgent.ParseAdd("WirelessSecurityAnalyzer/" + typeof(HttpSiteDiscovery).Assembly.GetName().Version?.Major);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(_options.RequestTimeout);
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            deadline.CancelAfter(Timeout.InfiniteTimeSpan);
            if ((int)response.StatusCode is 301 or 302 or 303 or 307 or 308 &&
                HttpSiteScope.Normalize(url, response.Headers.Location?.OriginalString) is { } next)
            {
                url = next;
                continue;
            }
            if (response.StatusCode != HttpStatusCode.OK)
                throw new MaterialException($"HTTP {(int)response.StatusCode}. Полный ресурс не получен.");
            var headers = response.Content.Headers;
            if (headers.ContentRange != null || headers.ContentEncoding.Count > 0)
                throw new MaterialException("Ответ HTTP неполный или имеет неподдерживаемое сжатие.");
            var suggested = (headers.ContentDisposition?.FileNameStar ?? headers.ContentDisposition?.FileName)?.Trim('"');
            if (suggested == null || !ResourcePath.IsSegment(suggested)) suggested = null;
            var type = headers.ContentType?.MediaType?.ToLowerInvariant() ?? "";
            if (type is "text/html" or "application/xhtml+xml" && item.Kind is "Документ" or "Изображение")
                throw new MaterialException("Вместо выбранного файла получена HTML-страница. Проверьте права доступа.");
            if (suggested == null && type == "text/html" && Path.GetExtension(item.Name).Length == 0)
                suggested = item.Name + ".html";
            await using var stream = await response.Content.ReadAsStreamAsync(token);
            await receive(stream, new(headers.ContentLength, type, headers.ContentType?.CharSet ?? "", headers.LastModified, suggested), token);
            return;
        }
        throw new MaterialException("Превышено число перенаправлений HTTP.");
    }
}
