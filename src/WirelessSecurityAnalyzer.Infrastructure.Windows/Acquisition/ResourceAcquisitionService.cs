using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using Serilog;
using WirelessSecurityAnalyzer.Core.Acquisition;
using WirelessSecurityAnalyzer.Core.Interfaces;
using WirelessSecurityAnalyzer.Core.Models;
using WirelessSecurityAnalyzer.Core.NetworkAudit;

namespace WirelessSecurityAnalyzer.Infrastructure.Windows.Acquisition;

public sealed class ResourceAcquisitionService(INetworkSessionService sessions, ILocalNetworkService networks,
    IEnumerable<IResourceTransfer> transfers, IContentPreparation extraction, ILogger logger) : IResourceAcquisitionService
{
    private readonly SemaphoreSlim _singleWriter = new(1, 1);
    public string DefaultRoot => Path.Combine(PortableData.DirectoryPath, "Investigations");
    public event EventHandler<string>? InvestigationChanged;

    public Task<TransferProgress> SaveAsync(ResourceSelection source, IReadOnlyList<Material> selected, string root,
        bool prepare, IProgress<TransferProgress> progress, CancellationToken token)
    {
        var items = selected.Distinct().ToArray();
        if (items.Length == 0 || items.Except(source.Items).Any())
            throw new ArgumentException("Выберите материалы текущего источника.");
        return Task.Run(() => RunAsync(source, items, root, prepare, progress, token), token);
    }

    private async Task<TransferProgress> RunAsync(ResourceSelection source, Material[] items, string root,
        bool prepare, IProgress<TransferProgress> progress, CancellationToken token)
    {
        var row = source.Endpoint;
        var network = source.Network;
        var transfer = transfers.Single(t => t.Protocol == source.Protocol);
        bool IsCurrent(NetworkSession s) => s.IsReadyForAudit && s.SessionId == row.SessionId &&
            s.Network?.HasSameContext(network) == true;
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(token);
        var ct = lifetime.Token;
        void Observe(object? _, NetworkSession s)
        {
            if (!IsCurrent(s)) lifetime.Cancel();
        }

        if (!await _singleWriter.WaitAsync(0, token))
            throw new InvalidOperationException("Другая выгрузка ещё выполняется.");
        var state = new TransferProgress(items.Length, 0, 0, 0, 0, 0, 0, "Подготовка хранилища");
        sessions.Updated += Observe;
        try
        {
            if (!IsCurrent(sessions.Current) || !TargetServiceMatcher.Matches(row, sessions.Current.SessionId, row.AuditId) ||
                !network.Subnet.ContainsHost(row.Target.Address) || !await networks.IsCurrentAsync(network, ct))
                return state with { Stopped = true, Status = "Выбранная сеть изменилась. Обновите результаты аудита." };
            var parent = StoragePaths.Root(root);
            var name = $"Investigation_{row.AuditId:N}";
            var directory = Path.GetFileName(parent).Equals(name, StringComparison.OrdinalIgnoreCase)
                ? parent : StoragePaths.Resolve(parent, name);
            if (directory != parent && File.Exists(Path.Combine(parent, "investigation.db")))
                throw new MaterialException("Выберите общую папку хранения вне другого исследования.");
            using var db = new ResourceRepository(directory, source);
            state = state with { Directory = db.Folder };
            progress.Report(state);
            await db.RecoverAsync(ct);
            var sourceId = db.Register(source);
            var watch = Stopwatch.StartNew();
            void Count(int n)
            {
                state = state with { Bytes = state.Bytes + n };
                if (watch.ElapsedMilliseconds < 150) return;
                progress.Report(state);
                watch.Restart();
            }

            foreach (var item in items)
            {
                if (ct.IsCancellationRequested || !IsCurrent(sessions.Current) || !await networks.IsCurrentAsync(network, ct))
                { lifetime.Cancel(); break; }
                state = state with { Status = $"Получение файла {item.Name}" };
                progress.Report(state);
                var id = db.Begin(sourceId, item);
                var committed = false;
                try
                {
                    var copy = await CopyAsync(db, id, sourceId, source, item, transfer, prepare, Count, ct);
                    committed = true;
                    if (copy.Reused) state = state with { Reused = state.Reused + 1 };
                    else state = state with { Saved = state.Saved + 1 };
                    if (prepare && (!copy.Reused || db.List(copy.Id).Single().Preparation is not
                        (PreparationState.Ready or PreparationState.Image)))
                    {
                        progress.Report(state with { Status = $"Подготовка файла {item.Name}" });
                        ExtractedContent result;
                        try { result = await extraction.PrepareAsync(copy.Path, copy.Info.MediaType, copy.Info.Charset, ct); }
                        catch (OperationCanceledException) when (ct.IsCancellationRequested)
                        {
                            db.SetContent(copy.Id, new(PreparationState.Cancelled, Message: "Подготовка остановлена."));
                            throw;
                        }
                        catch (Exception ex) when (ex is not OutOfMemoryException)
                        {
                            logger.Warning("Extraction failed for resource {Id}: {Type}", copy.Id, ex.GetType().Name);
                            result = new(PreparationState.Failed, Message: "Не удалось завершить подготовку.");
                        }
                        db.SetContent(copy.Id, result);
                        if (result.State is not (PreparationState.Ready or PreparationState.Image))
                            state = state with { PreparationIssues = state.PreparationIssues + 1 };
                    }
                }
                // On an unavailable database keep the last durable state for crash recovery.
                catch (SqliteException) { throw; }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    if (ct.IsCancellationRequested)
                    {
                        if (!committed) db.Fail(id, "Cancelled", "Получение остановлено.");
                        break;
                    }
                    var message = Problem(ex);
                    logger.Warning("Resource {Id} ({Protocol}): {Type}", id, source.Protocol, ex.GetType().Name);
                    if (!committed) db.Fail(id, "Failed", message);
                    state = state with { Errors = state.Errors + 1, Status = message };
                }
                state = state with { Processed = state.Processed + 1 };
                progress.Report(state);
            }

            var stopped = ct.IsCancellationRequested;
            db.Finish(stopped ? "Cancelled" : state.Errors + state.PreparationIssues > 0 ? "Partial" : "Completed");
            logger.Information("Acquisition {Protocol}: saved {Count}, reused {Reused}, errors {Errors}, stopped {Stopped}",
                source.Protocol, state.Saved, state.Reused, state.Errors, stopped);
            return state with { Stopped = stopped, Status = stopped
                ? token.IsCancellationRequested ? "Выгрузка остановлена." : "Сеть изменилась. Выгрузка остановлена."
                : state.Errors > 0 ? "Выгрузка завершена с ошибками." : "Выгрузка завершена." };
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return state with { Stopped = true, Status = token.IsCancellationRequested ? "Выгрузка остановлена." : "Сеть изменилась." };
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            logger.Warning("Acquisition interrupted: {Type}", ex.GetType().Name);
            return state with { Stopped = true, Errors = state.Errors + 1, Status = "Выгрузка прервана. " + Problem(ex) };
        }
        finally
        {
            sessions.Updated -= Observe;
            _singleWriter.Release();
            // EXCLUSIVE holds the lock across commits until the writer has been disposed.
            // Interrupted exports may also have committed rows.
            if (state.Directory is { } folder)
            {
                try { InvestigationChanged?.Invoke(this, folder); }
                catch (Exception ex) { logger.Warning("Investigation notification failed: {Type}", ex.GetType().Name); }
            }
        }
    }

    private sealed record Copy(long Id, string Path, TransferMetadata Info, bool Reused);

    private static async Task<Copy> CopyAsync(ResourceRepository db, long id, long sourceId, ResourceSelection source,
        Material item, IResourceTransfer transfer, bool prepare, Action<int> count, CancellationToken token)
    {
        var container = StoragePaths.Container(db.Folder, source, item, sourceId);
        Directory.CreateDirectory(StoragePaths.Resolve(db.Folder, container));
        var partial = $"{container}/.wsa-{Guid.NewGuid():N}.part";
        var temp = StoragePaths.Resolve(db.Folder, partial);
        StoragePaths.CheckCapacity(db.Folder, item.Size ?? 0);
        TransferMetadata? metadata = null;
        long bytes = 0;
        var created = false;
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        try
        {
            async Task Receive(Stream input, TransferMetadata info, CancellationToken ct)
            {
                if (created) throw new InvalidDataException();
                metadata = info;
                StoragePaths.CheckCapacity(db.Folder, info.Length ?? 0);
                await using var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                    65536, FileOptions.Asynchronous | FileOptions.SequentialScan);
                created = true;
                var buffer = new byte[128 * 1024];
                long checkAt = 0;
                using var idle = CancellationTokenSource.CreateLinkedTokenSource(ct);
                while (true)
                {
                    idle.CancelAfter(TimeSpan.FromSeconds(30));
                    int n = await input.ReadAsync(buffer, idle.Token);
                    if (n == 0) break;
                    bytes += n;
                    if (info.Length < bytes) throw new MaterialException("Файл больше заявленного размера.");
                    if (info.Length == null && bytes >= checkAt)
                    {
                        StoragePaths.CheckCapacity(db.Folder, n);
                        checkAt = bytes + 1024 * 1024;
                    }
                    await output.WriteAsync(buffer.AsMemory(0, n), idle.Token);
                    hash.AppendData(buffer, 0, n);
                    count(n);
                }
                if (info.Length is { } expected && bytes != expected)
                    throw new MaterialException("Передача прервалась до получения полного файла.");
                await output.FlushAsync(ct);
                output.Flush(flushToDisk: true);
                if (output.Length != bytes) throw new MaterialException("Запись на накопитель не завершена.");
            }

            // Protocol confirmation (notably the final FTP reply) must precede publication.
            await transfer.ReadFileAsync(source, item, Receive, token);
            token.ThrowIfCancellationRequested();
            if (!created || metadata == null) throw new InvalidDataException();
            var digest = Convert.ToHexStringLower(hash.GetHashAndReset());
            var existing = db.Duplicate(id, digest);
            if (existing != 0 && await db.VerifyAsync(db.List(existing).Single(), token) is { Available: true } duplicate)
            {
                db.Reuse(id);
                return new(existing, db.Original(duplicate.RelativePath), metadata, true);
            }
            var name = metadata.FileName ?? item.Name;
            var relative = StoragePaths.Allocate(db.Folder, container, name, id, db.PathInUse);
            var finalPath = db.Original(relative);
            db.Stage(id, relative, name, metadata, bytes, digest, prepare);
            token.ThrowIfCancellationRequested();
            File.Move(db.Original(partial), finalPath, overwrite: false);
            created = false;
            db.MarkSaved(id);
            return new(id, finalPath, metadata, false);
        }
        finally
        {
            if (created)
            {
                try { File.Delete(db.Original(partial)); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* Detected on reopen. */ }
            }
        }
    }

    private static string Problem(Exception error) => error switch
    {
        MaterialException => error.Message,
        TimeoutException or OperationCanceledException => "Время ожидания ответа истекло.",
        UnauthorizedAccessException or Win32Exception { NativeErrorCode: 5 } => "Отказано в доступе к файлу или каталогу.",
        SqliteException { SqliteErrorCode: 13 } => "На накопителе недостаточно места.",
        SqliteException => "База исследования недоступна, занята или повреждена.",
        PathTooLongException => "Путь слишком длинный. Выберите папку ближе к корню диска.",
        IOException io when (io.HResult & 0xffff) is 28 or 39 or 112 => "Недостаточно места на накопителе.",
        HttpRequestException or System.Net.Sockets.SocketException or FluentFTP.Exceptions.FtpException =>
            "Соединение с источником прервано.",
        _ => "Проверьте доступность источника, накопителя и права на запись."
    };
}
