using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using DocumentFormat.OpenXml;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Wordprocessing;
using WirelessSecurityAnalyzer.Core.Content;
using WirelessSecurityAnalyzer.Core.NetworkAudit;
using WirelessSecurityAnalyzer.Infrastructure.Windows.Acquisition;

namespace WirelessSecurityAnalyzer.Infrastructure.Windows.Content;

internal static class AnalysisReport
{
    private static readonly Regex Secrets = new(
        @"(?i)(пароль|password|token|secret|authorization|api[_-]?key)\s*[:=]\s*[^;\r\n]+|(?:https?|ftp)://\S+@\S+",
        RegexOptions.NonBacktracking, TimeSpan.FromMilliseconds(200));

    private static string Clean(string value)
    {
        var sb = new StringBuilder();
        int column = 0;
        foreach (var rune in Secrets.Replace(value, "[скрыто]").EnumerateRunes())
        {
            if (rune.IsBmp && !XmlConvert.IsXmlChar((char)rune.Value)) continue;
            if (Rune.IsWhiteSpace(rune)) { sb.Append(' '); column = 0; continue; }
            if (column++ >= 72) { sb.Append('\u200B'); column = 1; }
            sb.Append(rune);
        }
        return sb.ToString();
    }

    private static Run RunText(string value, bool bold, int size, string color)
    {
        var style = new RunProperties(new RunFonts { Ascii = "Calibri", HighAnsi = "Calibri", ComplexScript = "Calibri" });
        if (bold) style.Append(new Bold());
        style.Append(new Color { Val = color }, new FontSize { Val = size.ToString() });
        return new Run(style, new Text(Clean(value)) { Space = SpaceProcessingModeValues.Preserve });
    }

    private static Paragraph Line(string value, int level = 0)
    {
        var p = new ParagraphProperties();
        if (level != 0) p.Append(new KeepNext());
        p.Append(new SpacingBetweenLines { Before = level == 0 ? "0" : "160", After = "85" });
        if (level != 0) p.Append(new OutlineLevel { Val = level - 1 });
        return new(p, RunText(value, level != 0, level switch { 1 => 34, 2 => 28, 3 => 24, _ => 22 },
            level == 0 ? "202830" : "254E76"));
    }

    private static Table Grid(string[] header, IEnumerable<string[]> lines)
    {
        var table = new Table(new TableProperties(new TableWidth { Width = "5000", Type = TableWidthUnitValues.Pct }),
            new TableGrid(header.Select((_, i) => new GridColumn { Width = (i == 0 ? 3400 : 6100 / (header.Length - 1)).ToString() })));
        void Add(string[] row, bool head, bool even)
        {
            var tr = new TableRow(new TableRowProperties(new CantSplit()));
            if (head) tr.TableRowProperties!.Append(new TableHeader());
            foreach (var value in row)
                tr.Append(new TableCell(new TableCellProperties(new Shading
                    { Val = ShadingPatternValues.Clear, Fill = head ? "305D87" : even ? "E4EDF5" : "F4F7FA" }),
                    new Paragraph(new ParagraphProperties(new SpacingBetweenLines { Before = "70", After = "70" }),
                        RunText(" " + value, head, 20, head ? "FFFFFF" : "202830"))));
            table.Append(tr);
        }
        Add(header, true, false);
        int n = 0;
        foreach (var row in lines) Add(row, false, ++n % 2 == 0);
        return table;
    }

    public static string Write(ResourceRepository db, long id, string? destination, CancellationToken token)
    {
        var run = db.GetRun(id);
        if (run.State == RunState.Running) throw new MaterialException("Дождитесь окончания анализа или остановите его.");
        var folder = destination == null ? StoragePaths.Resolve(db.Folder, "Reports") : StoragePaths.Root(destination);
        if (destination == null) Directory.CreateDirectory(folder);
        if (!Directory.Exists(folder)) throw new DirectoryNotFoundException();
        StoragePaths.CheckCapacity(folder, 0);
        var temp = StoragePaths.Resolve(folder, $"report-{Guid.NewGuid():N}.part");
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            {
                using var document = WordprocessingDocument.Create(stream, WordprocessingDocumentType.Document);
                var part = document.AddMainDocumentPart();
                var footer = part.AddNewPart<FooterPart>();
                footer.Footer = new Footer(new Paragraph(new ParagraphProperties(new Justification { Val = JustificationValues.Right }),
                    RunText("Wireless Security Analyzer   /   ", false, 18, "48647A"), new SimpleField { Instruction = "PAGE" }));
                footer.Footer.Save();
                using var writer = OpenXmlWriter.Create(part);
                writer.WriteStartElement(new Document());
                writer.WriteStartElement(new Body());
                Generate(writer, db, run, token);
                writer.WriteElement(new SectionProperties(new FooterReference
                    { Type = HeaderFooterValues.Default, Id = part.GetIdOfPart(footer) },
                    new PageSize { Width = 11906, Height = 16838 },
                    new PageMargin { Top = 1134, Bottom = 1134, Left = 1360, Right = 1020, Header = 567, Footer = 567, Gutter = 0 }));
                writer.WriteEndElement();
                writer.WriteEndElement();
            }
            token.ThrowIfCancellationRequested();
            using (var check = WordprocessingDocument.Open(temp, false))
                if (check.MainDocumentPart == null) throw new InvalidDataException();
            for (int n = 0; ; n++)
            {
                var path = StoragePaths.Resolve(folder, $"Analysis_Report_{id}" + (n == 0 ? "" : $"_{n}") + ".docx");
                try { File.Move(temp, path); return path; }
                catch (IOException) when (File.Exists(path)) { token.ThrowIfCancellationRequested(); }
            }
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }

    private sealed class Counts
    {
        public int Total, Flagged, Sign, Ml, Both;
        public void Add(bool s, bool m)
        {
            Total++;
            if (s || m) Flagged++;
            if (s) Sign++;
            if (m) Ml++;
            if (s && m) Both++;
        }
    }

    private static void Generate(OpenXmlWriter writer, ResourceRepository db, RunHeader run, CancellationToken token)
    {
        void P(string value, int level = 0) => writer.WriteElement(Line(value, level));
        var setup = run.Setup;
        var selection = run.Selection;
        var total = new Counts();
        var sources = new Dictionary<string, Counts>();
        var cats = new Dictionary<CategoryKey, Counts>();
        var states = new Dictionary<Coverage, int>();
        var handlers = new HashSet<int>();
        DateTimeOffset? first = null, last = null;
        int rules = 0, agreed = 0, diverged = 0;
        long occurrences = 0;
        CategoryKey SignatureKey(string category) => setup.Key(AnalysisMethod.Signatures, category);
        CategoryKey ModelKey(string category) => setup.Key(AnalysisMethod.Ml, category);

        // Only old runs used a common taxonomy. Do not compare IDs across methods in new runs.
        (string[] Common, bool Different) LegacyComparison(ItemResult item)
        {
            if (setup.IndependentCategories || !item.Signatures.Positive || !item.Ml.Positive) return ([], false);
            var sig = item.Signatures.Results.Where(a => a.Positive).Select(a => a.CategoryId).ToHashSet();
            var ml = item.Ml.Results.Where(a => a.Positive).Select(a => a.CategoryId).ToHashSet();
            return (sig.Intersect(ml).ToArray(), !sig.SetEquals(ml));
        }
        foreach (var item in db.Items(run.Id, token))
        {
            var file = item.Input.File;
            if (DateTimeOffset.TryParse(file.Acquired, out var time))
            {
                if (first == null || time < first) first = time;
                if (last == null || time > last) last = time;
            }
            handlers.Add(item.Input.Handler);
            states[item.State] = states.GetValueOrDefault(item.State) + 1;
            if (!sources.TryGetValue(file.Protocol, out var source)) sources[file.Protocol] = source = new();
            var sign = item.Signatures;
            var ml = item.Ml;
            total.Add(sign.Positive, ml.Positive);
            source.Add(sign.Positive, ml.Positive);
            var comparison = LegacyComparison(item);
            if (comparison.Common.Length > 0) agreed++;
            if (comparison.Different) diverged++;
            var signatures = sign.Results.ToDictionary(r => SignatureKey(r.CategoryId), r => r.Positive);
            var models = ml.Results.ToDictionary(r => ModelKey(r.CategoryId), r => r.Positive);
            foreach (var key in signatures.Keys.Union(models.Keys))
            {
                if (!cats.TryGetValue(key, out var count)) cats[key] = count = new();
                count.Add(signatures.GetValueOrDefault(key), models.GetValueOrDefault(key));
            }
            var matches = sign.Results.SelectMany(r => r.Evidence);
            rules += matches.DistinctBy(x => x.RuleId).Count();
            occurrences += matches.Sum(x => (long)x.Count);
        }
        P("Отчёт о выявленных признаках потенциально запрещённого контента", 1);
        P($"Wireless Security Analyzer   /   Сформирован {DateTimeOffset.Now:dd.MM.yyyy HH:mm zzz}");
        P($"Запуск № {run.Id}, {AnalysisLabels.State(run.State)}", 2);
        P($"{run.Name}, ID {run.InvestigationId}");
        P($"Сеть исследования {AnalysisLabels.Fields(run.Network)}");
        P($"Начало {run.Started.ToLocalTime():dd.MM.yyyy HH:mm:ss zzz}, окончание {run.Ended?.ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss zzz") ?? "не зафиксировано"}");
        if (first.HasValue) P($"Материалы получены с {first?.ToLocalTime():dd.MM.yyyy HH:mm:ss zzz} по {last?.ToLocalTime():dd.MM.yyyy HH:mm:ss zzz}");
        P($"Источники {string.Join(", ", selection.Sources)}. Выбор материалов «{AnalysisLabels.ScopeName(selection.Scope)}».");
        P("Методы и условия", 2);
        P($"Версии обработки архива {string.Join(", ", handlers.Order())}. Смещения указаны от начала текста в единицах UTF-16.");
        var enabled = setup.Rules.Categories.Where(c => c.Enabled).Select(c => c.Id).ToHashSet();
        var active = setup.Rules.Rules.Where(s => s.Enabled && enabled.Contains(s.CategoryId) &&
            (!setup.IndependentCategories || s.Kind != RuleKind.Sha256)).ToDictionary(s => s.Id);
        if (selection.Signatures)
        {
            P($"Сигнатуры, редакция {setup.Rules.Revision}, SHA-256 {setup.Rules.Hash}");
            if (active.Values.Any(x => x.Demo)) P("Использованы демонстрационные правила.");
        }
        if (selection.Ml)
        {
            P("В ML.NET использованы независимые бинарные модели. Для текста берётся максимальная оценка по фрагментам.");
            foreach (var model in setup.Models)
                P($"{model.Input}, {AnalysisLabels.Caption(model.Name)}, {model.Version}, {setup.DisplayNameOf(ModelKey(model.CategoryId))} ({model.CategoryId}), " +
                    $"{model.ScoreType} ≥ {model.Threshold:G8}. {(model.Demo ? "Тестовая модель. " : "")}{AnalysisLabels.Caption(model.Source)}, SHA-256 {model.Hash}");
            foreach (var issue in setup.ModelIssues) P(AnalysisLabels.Fields(issue));
        }
        var ruleCategories = active.Values.Select(s => s.CategoryId).ToHashSet();
        foreach (var c in setup.Rules.Categories.Where(c => c.Enabled &&
            ((selection.Signatures && ruleCategories.Contains(c.Id)) ||
             (!setup.IndependentCategories && selection.Ml && setup.Models.Any(m => m.CategoryId == c.Id)))))
            P($"{setup.DisplayNameOf(SignatureKey(c.Id))} ({c.Id}), {c.Description}" +
                (string.IsNullOrWhiteSpace(c.Source) ? "" : $", примечание «{c.Source}»") + $", {c.Updated:dd.MM.yyyy}");
        P("Сводные результаты", 2);
        P($"Выбрано материалов {total.Total}. С признаками {total.Flagged}. Срабатываний правил по материалам {rules}, вхождений {occurrences}.");
        writer.WriteElement(Grid(["Состояние", "Материалов"], new[] { Coverage.Complete, Coverage.Partial, Coverage.Skipped,
            Coverage.Error, Coverage.Cancelled, Coverage.Pending }.Select(x => new[] { AnalysisLabels.Status(x), states.GetValueOrDefault(x).ToString() })));
        P($"Признаки по сигнатурам у {total.Sign}, по ML.NET у {total.Ml}, обоими методами у {total.Both}.");
        if (!setup.IndependentCategories)
            P($"Совпадение хотя бы одной категории у {agreed}, различие наборов категорий у {diverged}.");
        static string[] Stats(string name, Counts c) => [name, $"{c.Total}", $"{c.Sign}", $"{c.Ml}", $"{c.Both}", $"{c.Flagged}"];
        writer.WriteElement(Grid(["Источник", "Всего", "Правила", "ML.NET", "Оба", "Отмечено"], sources.Select(x => Stats(x.Key, x.Value))));
        if (cats.Count > 0)
        {
            P("В строке категории каждый материал учитывается один раз. Один файл может иметь несколько категорий.");
            if (setup.IndependentCategories)
                writer.WriteElement(Grid(["Метод и категория", "Охват", "Отмечено"], cats.Select(x =>
                    new[] { $"{setup.DisplayNameOf(x.Key)} ({x.Key.Id})", $"{x.Value.Total}", $"{x.Value.Flagged}" })));
            else
                writer.WriteElement(Grid(["Категория", "Охват", "Правила", "ML.NET", "Оба", "Отмечено"],
                    cats.Select(x => Stats(setup.DisplayNameOf(x.Key), x.Value))));
        }
        P("Результаты по материалам", 2);
        if (total.Flagged == 0) P("Материалов с зарегистрированными срабатываниями нет.");
        foreach (var item in db.Items(run.Id, token))
        {
            var f = item.Input.File;
            var comparison = LegacyComparison(item);
            P($"№ {f.Id}, {f.Name}, {AnalysisLabels.Outcome(item, comparison.Different)}", 3);
            var remote = Uri.TryCreate(f.RemotePath, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "ftp" or "https"
                ? HttpSiteResult.RedactAddress(uri) : f.RemotePath;
            P($"{f.Protocol}, {f.Address}:{f.Port}, {remote}");
            P($"Локальная копия {f.RelativePath}, SHA-256 {f.Hash}");
            if (item.Integrity.Length > 0) P($"Целостность ({item.Integrity}). Подготовка ({AnalysisLabels.Fields(item.Preparation)}).");
            else P("Обработка материала не завершена.");
            P($"Сигнатуры ({AnalysisLabels.Status(item.Signatures.State)}) {item.Signatures.Note}  " +
              $"ML.NET ({AnalysisLabels.Status(item.Ml.State)}) {item.Ml.Note}");
            foreach (var a in item.Signatures.Results.Where(x => x.Positive))
            foreach (var e in a.Evidence)
                P($"{setup.DisplayNameOf(SignatureKey(a.CategoryId))}, {e.RuleId} (ред. {e.Revision}), " +
                    (active.TryGetValue(e.RuleId, out var rule) && !string.IsNullOrWhiteSpace(rule.Source)
                        ? $"примечание «{rule.Source}», " : "") +
                    $"вхождений {e.Count}" +
                    (e.Offset < 0 ? ", совпадение SHA-256" : $", первое с позиции {e.Offset}, длина {e.Length}, «{e.Fragment}»"));
            foreach (var a in item.Ml.Results)
                P($"{setup.DisplayNameOf(ModelKey(a.CategoryId))}, {AnalysisLabels.Fields(a.Model)}, {a.ScoreType} {a.Score:G8}, порог {a.Threshold:G8}, " +
                    (a.Positive ? "порог достигнут" : "ниже порога"));
            if (comparison.Different) P("Наборы отмеченных категорий у двух методов различаются.");
            foreach (string id in comparison.Common)
                P($"Оба метода отметили категорию «{setup.DisplayNameOf(SignatureKey(id))}».");
            foreach (var key in item.PositiveCategories(setup))
            {
                var review = item.Reviews.FirstOrDefault(x => x.Category == key);
                P($"Решение специалиста по категории «{setup.DisplayNameOf(key)}», {AnalysisLabels.Verdict(review?.Verdict ?? Review.Pending)}" +
                    (review == null ? "" : $", {review.Time.ToLocalTime():dd.MM.yyyy HH:mm zzz}. {review.Comment}"));
            }
        }
        P("Ограничения и заключение", 2);
        P($"Полностью обработано {states.GetValueOrDefault(Coverage.Complete)} из {total.Total}. " +
          "Выводы ограничены доступными входами, указанными категориями и фактически выполненными методами. " +
          "Неполные проверки и отсутствие совпадений не подтверждают безопасность материала.");
        P("Срабатывания требуют содержательной проверки специалистом. Они не устанавливают правовой статус материалов.");
    }
}
