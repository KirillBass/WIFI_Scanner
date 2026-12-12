using System.Buffers.Binary;
using System.IO.Compression;
using System.Net.Http.Headers;
using System.Text;
using System.Xml;
using AngleSharp.Dom;
using AngleSharp.Html.Parser;
using UglyToad.PdfPig;
using UglyToad.PdfPig.DocumentLayoutAnalysis.TextExtractor;
using UglyToad.PdfPig.Exceptions;
using WirelessSecurityAnalyzer.Core.Acquisition;

namespace WirelessSecurityAnalyzer.Infrastructure.Windows.Acquisition;

public sealed class ContentExtractionService
{
    // These are parsing budgets, never limits on the transfer of an original.
    private const int MaxCharacters = 2_000_000;
    private const int MaxMarkupBytes = 16 * 1024 * 1024;
    private const int MaxXmlCharacters = 64 * 1024 * 1024;

    static ContentExtractionService() => Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);

    public static string Kind(string name, string mediaType)
    {
        var mime = mediaType.ToLowerInvariant();
        if (mime.StartsWith("image/")) return "Image";
        return mime switch
        {
            "text/html" or "application/xhtml+xml" => "HTML",
            "text/plain" => "TXT",
            "application/pdf" => "PDF",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document" => "DOCX",
            _ => Path.GetExtension(name).ToLowerInvariant() switch
            {
                ".html" or ".htm" or ".shtml" => "HTML", ".txt" => "TXT", ".pdf" => "PDF", ".docx" => "DOCX",
                ".png" or ".jpg" or ".jpeg" or ".gif" or ".bmp" or ".webp" or ".tiff" or ".tif" or ".svg" or ".ico" or ".avif" => "Image",
                _ => "Other"
            }
        };
    }

    public ExtractedContent Extract(string path, string mediaType, string charset, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var kind = Kind(path, mediaType);
        try
        {
            using var stream = File.OpenRead(path);
            if (stream.Length == 0) return new(PreparationState.Empty, kind, Message: "Пустой файл.");
            return kind switch
            {
                "TXT" or "HTML" => ReadText(stream, kind == "HTML", charset, token),
                "DOCX" => Docx(stream, token),
                "PDF" => Pdf(stream, token),
                "Image" => Image(stream, mediaType.Length > 0 ? mediaType : Path.GetExtension(path)),
                _ => new(PreparationState.Unsupported, Message: "Формат пока не поддерживается для автоматизированного анализа")
            };
        }
        catch (OperationCanceledException) { throw; }
        catch (PdfDocumentEncryptedException) { return Protected(); }
        catch (Exception ex) when (ex is DecoderFallbackException or InvalidTextException)
        { return new(PreparationState.Failed, kind, Message: "Кодировка неизвестна или текст повреждён."); }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { return new(PreparationState.Failed, kind, Message: "Не удалось прочитать документ. Проверьте формат и целостность оригинала."); }
    }

    private static ExtractedContent Protected() =>
        new(PreparationState.Protected, "PdfPig", Message: "PDF защищён. Текст не извлекался.");

    private static ExtractedContent Result(string method, string format, string text, string issue = "")
    {
        if (text.Length > MaxCharacters)
        {
            text = text[..(char.IsHighSurrogate(text[MaxCharacters - 1]) ? MaxCharacters - 1 : MaxCharacters)];
            issue = "Извлечена только часть текста из-за ограничения памяти.";
        }
        if (issue.Length > 0) return new(PreparationState.Partial, method, text, format, issue);
        return string.IsNullOrWhiteSpace(text)
            ? new(PreparationState.Empty, method, Format: format, Message: "Текстовый слой отсутствует или пуст.")
            : new(PreparationState.Ready, method, text.Trim(), format);
    }

    private sealed class InvalidTextException : Exception;

    private static ExtractedContent ReadText(Stream stream, bool html, string charset, CancellationToken token)
    {
        if (html && stream.Length > MaxMarkupBytes)
            return new(PreparationState.Partial, "AngleSharp", Message: "HTML превышает бюджет разбора. Сохранён полный оригинал.");
        var bytes = new byte[Math.Min(stream.Length, MaxMarkupBytes)];
        stream.ReadExactly(bytes);
        token.ThrowIfCancellationRequested();
        var enc = EncodingFor(bytes, html, charset);
        var complete = false;
        string Decode(Encoding encoding)
        {
            var decoder = Encoding.GetEncoding(encoding.CodePage, EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback)
                .GetDecoder();
            var capacity = encoding.GetMaxCharCount(bytes.Length);
            var buffer = new char[html ? capacity : Math.Min(capacity, MaxCharacters + 1)];
            decoder.Convert(bytes, buffer, stream.Length == bytes.Length, out _, out var count, out complete);
            return new string(buffer, 0, count).TrimStart('\uFEFF');
        }

        string text;
        try { text = Decode(enc ?? Encoding.UTF8); }
        catch (DecoderFallbackException) when (enc == null)
        {
            text = Decode(Encoding.GetEncoding(1251));
            // Do not turn broken UTF-8 or arbitrary bytes into a successful legacy decoding.
            if (text.Count(c => c is >= 'А' and <= 'я' or 'Ё' or 'ё') < 2 || LooksLikeDamagedUtf8(bytes))
                throw new InvalidTextException();
            enc = Encoding.GetEncoding(1251);
        }
        if (text.Any(c => c == '\uFFFD' || char.IsControl(c) && c is not ('\t' or '\r' or '\n' or '\f')))
            throw new InvalidTextException();
        var format = (enc ?? Encoding.UTF8).WebName;
        if (!html) return Result("TXT", format, text, !complete || bytes.Length < stream.Length ? "Прочитана только часть текста." : "");
        using var document = new HtmlParser().ParseDocument(text);
        var output = new StringBuilder();
        if (!string.IsNullOrWhiteSpace(document.Title)) output.AppendLine(document.Title);
        foreach (var tag in document.QuerySelectorAll("meta[name][content]"))
        {
            if (tag.GetAttribute("name")?.ToLowerInvariant() is "description" or "keywords" or "author")
                output.AppendLine(tag.GetAttribute("content"));
            if (output.Length > MaxCharacters) break;
        }
        // Depth-first walk without recursion. Each text node belongs to the result only once.
        var body = document.Body;
        INode? node = body?.FirstChild;
        while (node != null && node != body && output.Length <= MaxCharacters)
        {
            token.ThrowIfCancellationRequested();
            var tag = (node as IElement)?.LocalName;
            if (node is IText data) output.Append(data.Data);
            if (tag is "br" or "p" or "div" or "li" or "tr" or "h1" or "h2" or "h3" or "h4" or "h5" or "h6")
                output.AppendLine();
            if (tag is "td" or "th") output.Append('\t');
            if (tag is not ("script" or "style" or "noscript" or "template") && node.FirstChild != null)
            { node = node.FirstChild; continue; }
            while (node != null && node != body && node.NextSibling == null) node = node.Parent;
            if (node == body) break;
            node = node?.NextSibling;
        }
        return Result("AngleSharp", format, output.ToString());
    }

    private static bool LooksLikeDamagedUtf8(ReadOnlySpan<byte> bytes)
    {
        int validPairs = 0;
        for (var i = 0; i + 1 < bytes.Length; i++)
        {
            if (bytes[i] is 0xd0 or 0xd1 && (bytes[i + 1] & 0xc0) == 0x80)
            {
                if (++validPairs >= 2) return true;
                i++;
            }
            else validPairs = 0;
        }
        return false;
    }

    private static Encoding? EncodingFor(byte[] bytes, bool html, string charset)
    {
        foreach (var encoding in new Encoding[] { Encoding.UTF32, new UTF32Encoding(true, true),
                     Encoding.UTF8, Encoding.Unicode, Encoding.BigEndianUnicode })
            if (bytes.AsSpan().StartsWith(encoding.Preamble)) return encoding;
        if (html && string.IsNullOrWhiteSpace(charset))
        {
            using var head = new HtmlParser().ParseDocument(Encoding.Latin1.GetString(bytes, 0, Math.Min(bytes.Length, 4096)));
            charset = head.QuerySelector("meta[charset]")?.GetAttribute("charset") ?? "";
            if (charset.Length == 0 && MediaTypeHeaderValue.TryParse(
                head.QuerySelector("meta[http-equiv='content-type' i]")?.GetAttribute("content"), out var meta))
                charset = meta.CharSet ?? "";
        }
        if (string.IsNullOrWhiteSpace(charset)) return null;
        try { return Encoding.GetEncoding(charset.Trim(' ', '"', '\'')); }
        catch (ArgumentException) { throw new InvalidTextException(); }
    }

    private static ExtractedContent Docx(Stream stream, CancellationToken token)
    {
        using var archive = new ZipArchive(stream, ZipArchiveMode.Read);
        var main = archive.GetEntry("word/document.xml") ?? throw new InvalidDataException();
        if (main.Length > MaxXmlCharacters * 2)
            return new(PreparationState.Partial, "Open XML", Message: "Основная часть DOCX превышает бюджет разбора.");
        using var data = main.Open();
        using var xml = XmlReader.Create(data, new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = MaxXmlCharacters
        });
        var result = new StringBuilder();
        var valid = false;
        while (xml.Read() && result.Length <= MaxCharacters)
        {
            token.ThrowIfCancellationRequested();
            if (xml.NamespaceURI is not ("http://schemas.openxmlformats.org/wordprocessingml/2006/main" or
                "http://purl.oclc.org/ooxml/wordprocessingml/main")) continue;
            if (xml.NodeType == XmlNodeType.Element)
            {
                if (xml.Depth == 0 && xml.LocalName == "document") valid = true;
                switch (xml.LocalName)
                {
                    case "t" when !xml.IsEmptyElement: result.Append(xml.ReadString()); break;
                    case "br": case "cr": result.AppendLine(); break;
                    case "tab": result.Append('\t'); break;
                }
            }
            if (xml.NodeType == XmlNodeType.EndElement && xml.LocalName is "p" or "tr") result.AppendLine();
            if (xml.NodeType == XmlNodeType.EndElement && xml.LocalName == "tc") result.Append('\t');
        }
        if (!valid) throw new InvalidDataException();
        return Result("Open XML", "DOCX", result.ToString());
    }

    private static ExtractedContent Pdf(Stream stream, CancellationToken token)
    {
        using var pdf = PdfDocument.Open(stream);
        if (pdf.IsEncrypted) return Protected();
        var text = new StringBuilder();
        var emptyPages = 0;
        for (var i = 1; i <= pdf.NumberOfPages && text.Length <= MaxCharacters; i++)
        {
            token.ThrowIfCancellationRequested();
            var page = ContentOrderTextExtractor.GetText(pdf.GetPage(i));
            if (string.IsNullOrWhiteSpace(page)) emptyPages++;
            else text.AppendLine(page);
        }
        return Result("PdfPig", $"PDF · страниц {pdf.NumberOfPages}", text.ToString(),
            emptyPages > 0 && text.Length > 0 ? $"Страниц без текстового слоя {emptyPages}." : "");
    }

    private static ExtractedContent Image(Stream stream, string format)
    {
        Span<byte> h = stackalloc byte[26];
        var n = stream.ReadAtLeast(h, h.Length, throwOnEndOfStream: false);
        if (n >= 24 && h[..8].SequenceEqual(new byte[] { 137,80,78,71,13,10,26,10 }))
            format = $"PNG · {BinaryPrimitives.ReadUInt32BigEndian(h[16..])} × {BinaryPrimitives.ReadUInt32BigEndian(h[20..])}";
        else if (n >= 10 && h[..3].SequenceEqual("GIF"u8))
            format = $"GIF · {BinaryPrimitives.ReadUInt16LittleEndian(h[6..])} × {BinaryPrimitives.ReadUInt16LittleEndian(h[8..])}";
        else if (n >= 26 && h[..2].SequenceEqual("BM"u8))
            format = $"BMP · {BinaryPrimitives.ReadInt32LittleEndian(h[18..])} × {BinaryPrimitives.ReadInt32LittleEndian(h[22..])}";
        return new(PreparationState.Image, "Метаданные", Format: format, Message: "Изображение сохранено без OCR.");
    }
}
