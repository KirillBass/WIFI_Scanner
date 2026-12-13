using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.ML;
using Microsoft.ML.Trainers;
using WirelessSecurityAnalyzer.Core.Content;
using WirelessSecurityAnalyzer.Infrastructure.Windows.Content;

CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
if (args.Length != 3)
{
    Console.WriteLine("Training <demo|dataset.json> <output> <local catalog Data directory>");
    return 2;
}
var output = Path.GetFullPath(args[1]);
if (Directory.Exists(output) && Directory.EnumerateFileSystemEntries(output).Any())
    throw new InvalidDataException("Для обучения нужна пустая выходная папка.");
Directory.CreateDirectory(output);
var demo = args[0] == "demo";
var folder = demo ? Directory.CreateDirectory(Path.Combine(output, "samples")).FullName :
    Path.GetDirectoryName(Path.GetFullPath(args[0]))!;
var set = demo ? Demo.Create(folder) : JsonSerializer.Deserialize<Dataset>(File.ReadAllText(args[0]))!;
var settings = new JsonSerializerOptions { WriteIndented = true };
if (demo) File.WriteAllText(Path.Combine(folder, "dataset.json"), JsonSerializer.Serialize(set, settings));
if (string.IsNullOrWhiteSpace(set.Source) || string.IsNullOrWhiteSpace(set.Version) || set.Rows.Length == 0)
    throw new InvalidDataException("Укажите основание использования данных и версию.");
var catalog = new SignatureLibrary(Path.GetFullPath(args[2])).Read();
var signatures = new SignatureAnalyzer(catalog);
var rows = new List<Prepared>();
foreach (var s in set.Rows)
{
    if (s.Kind is not ("Text" or "Images") || s.Split is not ("train" or "validation" or "test") ||
        string.IsNullOrWhiteSpace(s.Group) || string.IsNullOrWhiteSpace(s.Value) ||
        s.Labels.Any(id => !catalog.Categories.Any(c => c.Id == id && c.Enabled && (set.Demo || !c.Demo))))
        throw new InvalidDataException("Проверьте тип, группу, выборку и активные категории.");
    var image = s.Kind == "Images";
    if (image && (s.Value != Path.GetFileName(s.Value) || s.Value.Contains('\\') || s.Value.Contains(':')))
        throw new InvalidDataException("Для изображения указывается локальное имя файла.");
    string path = image ? Path.Combine(folder, s.Value) : "";
    if (image && File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint)) throw new InvalidDataException();
    var hash = Convert.ToHexStringLower(SHA256.HashData(image ? File.ReadAllBytes(path) : Encoding.UTF8.GetBytes(s.Value)));
    ModelInput[] inputs = image ? [ModelInput.Image(path, default)] : [.. ModelInput.Chunks(s.Value)];
    string norm = image ? "" : Regex.Replace(s.Value.Normalize().ToLowerInvariant(), @"[^\p{L}\d]", "");
    var grams = Enumerable.Range(0, Math.Max(1, norm.Length - 3)).Select(i => norm.Substring(i, Math.Min(norm.Length, 4))).ToHashSet();
    foreach (var prev in rows)
    {
        if (hash == prev.Hash) throw new InvalidDataException("Дублирование материала.");
        if (prev.Sample.Split == s.Split) continue;
        if (prev.Sample.Group == s.Group) throw new InvalidDataException("Группа попала в разные выборки.");
        if (prev.Sample.Kind != s.Kind) continue;
        bool similar = image ? inputs[0].Pixels.Zip(prev.Inputs[0].Pixels, (x, y) => (x - y) * (x - y)).Average() < .0036
            : grams.Intersect(prev.Grams).Count() >= .80 * grams.Union(prev.Grams).Count();
        if (similar) throw new InvalidDataException("Близкие примеры в разных выборках. Проверьте разбиение.");
    }
    rows.Add(new(s, inputs, hash, grams));
}
var digest = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(
    rows.Select(r => new { r.Sample.Split, r.Sample.Group, r.Sample.Labels, r.Hash })))));
foreach (var group in rows.GroupBy(r => r.Sample.Kind))
{
    var kind = group.Key;
    bool image = kind == "Images";
    string dir = Directory.CreateDirectory(Path.Combine(output, "Models", kind)).FullName;
    var train = group.Where(r => r.Sample.Split == "train").ToArray();
    var validation = group.Where(r => r.Sample.Split == "validation").ToArray();
    var test = group.Where(r => r.Sample.Split == "test").ToArray();
    var totals = new List<(string Method, Matrix Matrix)>();
    var sw = Stopwatch.StartNew();
    var hits = test.Select(r => signatures.Analyze(r.Hash, image ? "" : r.Sample.Value, false, default).Results
        .Where(x => x.Positive).Select(x => x.CategoryId).ToHashSet()).ToArray();
    Console.WriteLine($"{kind} n={train.Length}/{validation.Length}/{test.Length} signatures={sw.Elapsed.TotalMilliseconds:F2}ms");
    int index = 0;
    foreach (string id in group.SelectMany(r => r.Sample.Labels).Distinct().Order(StringComparer.Ordinal))
    {
        bool Positive(Prepared x) => x.Sample.Labels.Contains(id);
        foreach (var split in new[] { train, validation, test })
            if (!split.Any(Positive) || split.All(Positive)) throw new InvalidDataException($"Для {id} нужны оба класса в каждой выборке.");
        var ml = new MLContext(seed: 1701);
        foreach (var x in train) foreach (var part in x.Inputs) part.Label = Positive(x);
        var data = ml.Data.LoadFromEnumerable(train.SelectMany(x => x.Inputs));
        var learner = ml.BinaryClassification.Trainers.SdcaLogisticRegression(new SdcaLogisticRegressionBinaryTrainer.Options
        {
            FeatureColumnName = image ? "Pixels" : "Features", NumberOfThreads = 1, MaximumNumberOfIterations = 80
        });
        ITransformer transformer = image ? learner.Fit(data) :
            ml.Transforms.Text.FeaturizeText("Features", "Text").Append(learner).Fit(data);
        using var engine = ml.Model.CreatePredictionEngine<ModelInput, ModelOutput>(transformer);
        double Score(Prepared doc) => doc.Inputs.Max(part => (double)engine.Predict(part).Probability);
        var v = validation.Select(Score).ToArray();
        // Search only validation cut points, with preference for precision on equal F1.
        var cuts = v.Distinct().Order().ToArray();
        var best = cuts.Select((t, i) => i == 0 ? t : (t + cuts[i - 1]) / 2)
            .Select(t => (t, m: Matrix.Count(validation.Select(Positive), v.Select(x => x >= t))))
            .OrderByDescending(x => x.m.F1).ThenByDescending(x => x.m.Precision).First();
        sw.Restart();
        var scores = test.Select(Score).ToArray();
        sw.Stop();
        var predicted = scores.Select(x => x >= best.t).ToArray();
        var rule = hits.Select(set => set.Contains(id)).ToArray();
        Matrix Evaluate(string method, IEnumerable<bool> labels)
        {
            var m = Matrix.Count(test.Select(Positive), labels);
            totals.Add((method, m));
            Console.WriteLine($"{kind} {id} {method} {m}");
            return m;
        }
        var stats = Evaluate("ML", predicted);
        bool hasRules = catalog.Active.Any(r => r.CategoryId == id && (r.Kind == RuleKind.Sha256 || !image));
        if (hasRules)
        {
            Evaluate("Rules", rule);
            Evaluate("OR", predicted.Zip(rule, (x, y) => x || y));
        }
        var file = Path.Combine(dir, $"model-{++index:D2}");
        ml.Model.Save(transformer, data.Schema, file + ".zip");
        using var stream = File.OpenRead(file + ".zip");
        string hash = Convert.ToHexStringLower(SHA256.HashData(stream));
        var manifest = new ModelInfo("SDCA · " + id, set.Version, kind, id, hash, best.t, "Probability",
            image ? ModelInput.ImageSchema : ModelInput.TextSchema, ModelInput.Library, set.Source,
            $"ML.NET 5.0.1 · SdcaLogisticRegression · seed=1701 · threads=1 · iterations≤80 · F1 validation · data={digest}",
            $"n={train.Length}/{validation.Length}/{test.Length} · validation {best.m} · test {stats}", set.Demo);
        File.WriteAllText(file + ".json", JsonSerializer.Serialize(manifest, settings));
        Console.WriteLine($"{id} validation {best.m} threshold={best.t:F6} CPU={sw.Elapsed.TotalMilliseconds:F2}ms");
    }
    if (index == 0) throw new InvalidDataException("Отсутствуют метки.");
    foreach (var m in totals.GroupBy(x => x.Method))
    {
        var all = new Matrix(m.Sum(x => x.Matrix.Tp), m.Sum(x => x.Matrix.Fp), m.Sum(x => x.Matrix.Tn), m.Sum(x => x.Matrix.Fn));
        Console.WriteLine($"{kind} {m.Key} micro {all} macro F1={m.Average(x => x.Matrix.F1):F3}");
    }
}
return 0;

internal record Sample(string Kind, string Split, string Group, string Value, string[] Labels);
internal record Dataset(string Version, string Source, bool Demo, Sample[] Rows);
internal record Prepared(Sample Sample, ModelInput[] Inputs, string Hash, HashSet<string> Grams);
internal record Matrix(int Tp, int Fp, int Tn, int Fn)
{
    private static double Ratio(int a, int b) => b == 0 ? 0 : (double)a / b;
    public double Precision => Ratio(Tp, Tp + Fp);
    public double Recall => Ratio(Tp, Tp + Fn);
    public double F1 => Ratio(2 * Tp, 2 * Tp + Fp + Fn);
    public override string ToString() => $"TP/FP/TN/FN={Tp}/{Fp}/{Tn}/{Fn} P={Precision:F3} R={Recall:F3} F1={F1:F3}";
    public static Matrix Count(IEnumerable<bool> truth, IEnumerable<bool> predicted)
    {
        var pairs = truth.Zip(predicted).ToArray();
        return new(pairs.Count(p => p is (true,true)), pairs.Count(p => p is (false,true)),
            pairs.Count(p => p is (false,false)), pairs.Count(p => p is (true,false)));
    }
}
