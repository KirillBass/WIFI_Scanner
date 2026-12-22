using System.Diagnostics;
using Microsoft.Data.Sqlite;
using WirelessSecurityAnalyzer.Core.Acquisition;
using WirelessSecurityAnalyzer.Core.Content;
using WirelessSecurityAnalyzer.Infrastructure.Windows.Acquisition;

namespace WirelessSecurityAnalyzer.Infrastructure.Windows.Content;

public sealed class ContentAnalysisService(IInvestigationReader reader, IContentPreparation extraction,
    ISignatureLibrary library, string? models = null) : IContentAnalysis
{
    private static readonly RuleSet NoRules = new(0, "", [], []);
    private MlContentAnalyzer LoadModels() => new(models ?? MlContentAnalyzer.ModelDirectory);

    private static AnalysisSetup Snapshot(RuleSet rules, MlContentAnalyzer? pack) =>
        new(rules, pack?.Models ?? [], pack?.ModelIssues ?? [], pack?.ModelVersion ?? "")
        { IndependentCategories = true };

    public AnalysisSetup Inspect()
    {
        // A broken catalog must not disable the other method or access to saved runs.
        RuleSet rules;
        try { rules = library.Read(); }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException
            or SqliteException or System.Text.Json.JsonException) { rules = NoRules; }
        try
        {
            using var pack = LoadModels();
            return Snapshot(rules, pack);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            return Snapshot(rules, null) with { ModelIssues = ["Не удалось открыть каталог моделей."] };
        }
    }

    public Workspace Read(string directory, long run, string rules, string version, CancellationToken token)
    {
        using var db = new ResourceRepository(directory);
        using var stop = db.InterruptOnCancellation(token);
        db.CheckTables();
        return db.Workspace(run, rules, version, token);
    }

    public ItemResult Details(string directory, long run, long item)
    {
        using var db = new ResourceRepository(directory);
        return db.Details(run, item);
    }

    public void Review(string directory, string investigationId, long run, long item, Decision decision)
    {
        using var db = new ResourceRepository(directory, null, true);
        db.CheckStudy(investigationId);
        db.Decide(run, item, decision);
    }

    public string Export(string directory, string investigationId, long run, string? destination, CancellationToken token)
    {
        using var db = new ResourceRepository(directory);
        db.CheckStudy(investigationId);
        return AnalysisReport.Write(db, run, destination, token);
    }

    public Task<long> RunAsync(Selection selection, string investigationId, IProgress<AnalysisProgress> progress,
        CancellationToken token) => Task.Run(async () =>
    {
        try
        {
            using var pack = selection.Ml ? LoadModels() : null;
            var setup = Snapshot(selection.Signatures ? library.Read() : NoRules, pack);
            if ((!selection.Signatures && !selection.Ml) ||
                selection.Signatures && (!setup.CanSign || selection.RuleVersion != setup.RuleVersion) ||
                selection.Ml && (!setup.CanPredict || selection.ModelVersion != setup.ModelVersion))
                throw new MaterialException("Метод недоступен или версия изменилась. Обновите список и проверьте выбор.");
            var rules = selection.Signatures ? new SignatureAnalyzer(setup.Rules) : null;
            token.ThrowIfCancellationRequested();
            using var db = new ResourceRepository(selection.Directory, null, true);
            db.CheckStudy(investigationId);
            using var lease = db.Lease();
            db.PrepareHistory();
            var (run, items) = db.Start(selection, setup, token);
            int done = 0, errors = 0, hits = 0;
            var state = RunState.Complete;
            var clock = Stopwatch.StartNew();
            try
            {
                progress.Report(new(run, items.Count, 0, 0, 0));
                foreach (var job in items)
                {
                    token.ThrowIfCancellationRequested();
                    var result = await Process(db, job, rules, pack, token);
                    token.ThrowIfCancellationRequested();
                    db.Store(result, setup);
                    done++;
                    if (result.Flagged) hits++;
                    if (result.State != Coverage.Complete) state = RunState.Partial;
                    if (result.State == Coverage.Error) errors++;
                    if (clock.ElapsedMilliseconds >= 100 || done == items.Count)
                    {
                        progress.Report(new(run, items.Count, done, hits, errors));
                        clock.Restart();
                    }
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { state = RunState.Cancelled; }
            catch { state = RunState.Interrupted; throw; }
            finally { db.FinishRun(run, state); }
            return run;
        }
        catch (SqliteException ex)
        {
            throw new MaterialException(ex.SqliteErrorCode switch
            {
                5 or 6 => "База занята. Дождитесь окончания записи и повторите анализ.",
                8 or 3 => "Нет прав на запись в базу исследования.",
                13 => "Недостаточно места на накопителе.",
                _ => "Не удалось записать результат. Проверьте базу и доступность накопителя."
            });
        }
    }, token);

    private async Task<ItemResult> Process(ResourceRepository db, ResourceRepository.Work job,
        SignatureAnalyzer? rules, MlContentAnalyzer? pack, CancellationToken token)
    {
        var stamp = job.Stamp;
        var file = stamp.File;
        ItemResult Failure(string reason)
        {
            MethodResult Fail(Coverage state) => state == Coverage.Pending
                ? MethodResult.Empty(Coverage.Error, reason) : MethodResult.Empty(state);
            return new(job.Id, stamp, reason, "Не выполнена", Fail(job.Sign), Fail(job.Ml), []);
        }
        try
        {
            var input = await reader.ReadAsync(db.Folder, file.Id, token);
            if (input.OriginalPath == null) return Failure(input.Resource.Status == "Changed"
                ? "Оригинал изменён. SHA-256 или размер не совпадает." : "Оригинал недоступен.");
            if (!db.Unchanged(stamp, input)) return Failure("Данные изменились после выбора материалов.");
            var kind = ContentExtractionService.Kind(file.Name, file.MediaType);
            var image = input.ImagePath != null;
            var supported = kind is "HTML" or "TXT" or "PDF" or "DOCX" || stamp.Format is "HTML" or "TXT" or "PDF" or "DOCX";
            var content = new ExtractedContent(file.Preparation, input.Method, input.Text, input.Format);
            bool prepared = !image && supported && (string.IsNullOrWhiteSpace(content.Text) ||
                content.State is not (PreparationState.Ready or PreparationState.Partial));
            if (prepared)
            {
                try { content = await extraction.PrepareAsync(input.OriginalPath, file.MediaType, stamp.Charset, token); }
                catch (Exception ex) when (ex is not (OperationCanceledException or OutOfMemoryException))
                { content = new(PreparationState.Failed); }
            }
            string text = supported && !image && content.State is PreparationState.Ready or PreparationState.Partial
                ? content.Text : "";
            bool partial = supported && !image && (content.State != PreparationState.Ready || string.IsNullOrWhiteSpace(text));
            string preparedState = content.State switch
            {
                PreparationState.Ready => "текст готов", PreparationState.Partial => "текст извлечён частично",
                PreparationState.Protected => "документ защищён", PreparationState.Empty => "нет текста",
                PreparationState.Unsupported => "формат не поддерживается", PreparationState.Failed => "ошибка извлечения",
                PreparationState.Cancelled => "отменено", _ => "нет подготовленного текста"
            };
            string prep = image ? "Изображение" : !supported ? "Формат без обработчика" :
                (prepared ? "Локальное извлечение · " : "") + $"{content.Format} {content.Method} · {preparedState}";
            MethodResult Execute(Coverage state, Func<CancellationToken, MethodResult> evaluate)
            {
                if (state != Coverage.Pending) return MethodResult.Empty(state);
                using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
                limit.CancelAfter(TimeSpan.FromMinutes(2));
                try
                {
                    var value = evaluate(limit.Token);
                    limit.Token.ThrowIfCancellationRequested();
                    if (content.State == PreparationState.Failed && value.State == Coverage.Skipped)
                        return MethodResult.Empty(Coverage.Error, "Ошибка извлечения текста.");
                    return value;
                }
                catch (OperationCanceledException) when (!token.IsCancellationRequested)
                { return MethodResult.Empty(Coverage.Error, "Истекло время проверки."); }
                catch (Exception ex) when (ex is not (OperationCanceledException or OutOfMemoryException))
                { return MethodResult.Empty(Coverage.Error, "Ошибка обработки материала."); }
            }
            var sign = Execute(job.Sign, ct => rules!.Analyze(text, partial, ct));
            ModelInput? decoded = null;
            bool failedDecode = false;
            bool unsupportedImage = image && Path.GetExtension(file.Name).ToLowerInvariant() is
                ".gif" or ".webp" or ".tiff" or ".tif" or ".svg" or ".ico" or ".avif" or ".bmp";
            if (!unsupportedImage && image && job.Ml == Coverage.Pending && extraction is LocalDocumentWorker worker &&
                pack!.Models.Any(m => m.Input == "Images"))
            {
                try { decoded = await worker.DecodeAsync(input.ImagePath!, token); }
                catch (Exception ex) when (ex is not OutOfMemoryException && !token.IsCancellationRequested) { }
                failedDecode = decoded == null;
            }
            var ml = Execute(job.Ml, ct => unsupportedImage
                ? MethodResult.Empty(Coverage.Skipped, "Модель поддерживает только JPEG и PNG.")
                : failedDecode
                ? MethodResult.Empty(Coverage.Error, "Не удалось декодировать JPEG/PNG за отведённое время и память.")
                : !image && !supported
                ? MethodResult.Empty(Coverage.Skipped, "Формат не поддерживается.")
                : pack!.Analyze(input.ImagePath, text, partial, ct, decoded));
            if ((prepared || image) && !(await db.VerifyAsync(file, token)).Available)
                return Failure("Файл изменился в ходе обработки.");
            return new(job.Id, stamp, "SHA-256 совпадает", prep, sign, ml, []);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        { return Failure("Не удалось прочитать или проверить материал."); }
    }
}
