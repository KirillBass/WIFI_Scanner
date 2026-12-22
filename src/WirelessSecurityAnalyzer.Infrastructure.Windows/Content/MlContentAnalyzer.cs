using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.ML;
using WirelessSecurityAnalyzer.Core.Content;
using WirelessSecurityAnalyzer.Infrastructure.Windows.Acquisition;

namespace WirelessSecurityAnalyzer.Infrastructure.Windows.Content;

public sealed class MlContentAnalyzer : IDisposable
{
    private readonly Dictionary<ModelInfo, PredictionEngine<ModelInput, ModelOutput>> _engines = [];
    public ModelInfo[] Models { get; }
    public string[] ModelIssues { get; }
    public string ModelVersion { get; }

    public static string ModelDirectory
    {
        get
        {
            var custom = StoragePaths.Resolve(StoragePaths.Root(PortableData.DirectoryPath), "Models");
            return Directory.Exists(custom) ? custom : Path.Combine(AppContext.BaseDirectory, "ModelSamples");
        }
    }

    public static bool ValidCategoryId(string? id) =>
        id != null && Regex.IsMatch(id, @"\A[A-Za-z0-9._-]{1,80}\z");

    public MlContentAnalyzer(string directory)
    {
        var issues = new List<string>();
        var context = new MLContext(seed: 1701);
        long remaining = 128L * 1024 * 1024;
        foreach (var kind in new[] { "Text", "Images" })
        {
            var title = kind == "Text" ? "Текст" : "Изображения";
            try
            {
                var folder = StoragePaths.Resolve(StoragePaths.Root(directory), kind);
                if (Directory.Exists(folder))
                foreach (var manifest in Directory.EnumerateFiles(folder, "*.json").Order(StringComparer.Ordinal))
                {
                    try
                    {
                        StoragePaths.Root(manifest);
                        if (new FileInfo(manifest).Length > 1024 * 1024) throw new InvalidDataException();
                        var model = JsonSerializer.Deserialize<ModelInfo>(File.ReadAllText(manifest)) ?? throw new InvalidDataException();
                        if (!ValidCategoryId(model.CategoryId)) throw new InvalidDataException();
                        if (string.IsNullOrWhiteSpace(model.Name)) model = model with { Name = model.CategoryId };
                        if (model.Input != kind || model.Library != ModelInput.Library || model.ScoreType != "Probability" ||
                            model.Schema != (kind == "Text" ? ModelInput.TextSchema : ModelInput.ImageSchema) ||
                            string.IsNullOrWhiteSpace(model.Source) || string.IsNullOrWhiteSpace(model.Version) ||
                            string.IsNullOrWhiteSpace(model.Training) || string.IsNullOrWhiteSpace(model.Metrics) ||
                            !double.IsFinite(model.Threshold) || model.Threshold is < 0 or > 1 ||
                            _engines.Keys.Any(x => x.CategoryId == model.CategoryId &&
                                (x.Input == kind || x.CategoryTitle != model.CategoryTitle)))
                            throw new InvalidDataException();
                        var path = StoragePaths.Root(Path.ChangeExtension(manifest, ".zip"));
                        using var stream = File.OpenRead(path);
                        if (stream.Length > remaining || !Convert.ToHexStringLower(SHA256.HashData(stream)).Equals(model.Hash,
                            StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException();
                        stream.Position = 0;
                        using (var zip = new ZipArchive(stream, ZipArchiveMode.Read, true))
                        {
                            var size = zip.Entries.Sum(e => e.Length);
                            if (size > remaining) throw new InvalidDataException();
                            remaining -= size;
                        }
                        stream.Position = 0;
                        var transformer = context.Model.Load(stream, out var schema);
                        if (!schema.Any(c => c.Name == (kind == "Text" ? "Text" : "Pixels")))
                            throw new InvalidDataException();
                        var engine = context.Model.CreatePredictionEngine<ModelInput, ModelOutput>(transformer, ignoreMissingColumns: false);
                        try { Check(engine.Predict(new ModelInput { Text = "пример" }).Probability); }
                        catch { engine.Dispose(); throw; }
                        _engines.Add(model, engine);
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        issues.Add($"{title} · {Path.GetFileName(manifest)} · " +
                            (ex is FileNotFoundException ? "отсутствует" : "несовместима или нарушена целостность"));
                    }
                }
            }
            catch (IOException) { issues.Add($"{title} · каталог недоступен"); }
            catch (UnauthorizedAccessException) { issues.Add($"{title} · нет доступа"); }
            if (!_engines.Keys.Any(x => x.Input == kind)) issues.Add($"{title} · модель отсутствует");
        }
        Models = _engines.Keys.ToArray();
        ModelIssues = [.. issues];
        ModelVersion = StoragePaths.Digest(JsonSerializer.Serialize(new { models = Models, issues }));
    }

    private static double Check(float p) => float.IsFinite(p) && p is >= 0 and <= 1 ? p : throw new InvalidDataException();

    public MethodResult Analyze(string? image, string text, bool partial, CancellationToken token, ModelInput? picture = null)
    {
        var kind = image == null ? "Text" : "Images";
        var engines = _engines.Where(x => x.Key.Input == kind).ToArray();
        if (engines.Length == 0) return MethodResult.Empty(Coverage.Skipped, "Нет совместимой модели этого типа.");
        if (image == null && string.IsNullOrWhiteSpace(text)) return MethodResult.Empty(Coverage.Skipped, "Нет текста.");
        if (image != null && picture == null)
        {
            try { picture = ModelInput.Image(image, token); }
            catch (NotSupportedException) { return MethodResult.Empty(Coverage.Skipped, "Поддерживаются только JPEG и PNG."); }
            catch (InvalidDataException) { return MethodResult.Empty(Coverage.Error, "Повреждённое или слишком большое изображение."); }
        }
        var results = new List<Assessment>();
        int errors = 0;
        foreach (var (model, engine) in engines)
        {
            try
            {
                double probability = 0;
                foreach (var chunk in picture != null ? [picture] : ModelInput.Chunks(text))
                {
                    token.ThrowIfCancellationRequested();
                    probability = Math.Max(probability, Check(engine.Predict(chunk).Probability));
                }
                results.Add(new(model.CategoryId, probability >= model.Threshold, [], probability, model.Threshold,
                    model.ScoreType, $"{model.Name} · {model.Version}" + (model.Demo ? " · тестовая" : "")));
            }
            catch (Exception ex) when (ex is not (OperationCanceledException or OutOfMemoryException)) { errors++; }
        }
        if (results.Count == 0) return MethodResult.Empty(Coverage.Error, "Ошибка вычисления модели.");
        var limited = ModelIssues.Any(issue => issue.StartsWith(image == null ? "Текст" : "Изображения", StringComparison.Ordinal));
        return new(partial || limited || errors > 0 ? Coverage.Partial : Coverage.Complete,
            (partial ? "Извлечена часть текста. " : "") + (limited || errors > 0 ? "Охвачена часть моделей." : ""), [.. results]);
    }

    public void Dispose()
    {
        foreach (var engine in _engines.Values) engine.Dispose();
    }
}
