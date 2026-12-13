using WirelessSecurityAnalyzer.Infrastructure.Windows.Content;
using System.Diagnostics;
using System.Text.Json;
using WirelessSecurityAnalyzer.Core.Acquisition;

namespace WirelessSecurityAnalyzer.Infrastructure.Windows.Acquisition;

// Parsing a damaged PDF or XML can exhaust the parser's memory before it returns control.
// Reuse this application's host with a bounded managed heap and a cancellable lifetime.
public sealed class LocalDocumentWorker(string executable, string? assembly = null) : IContentPreparation
{
    public const string Switch = "--prepare-local-document";
    private sealed record Job(string Path, string MediaType, string Charset, bool Pixels = false);

    public static int Run()
    {
        try
        {
            var job = JsonSerializer.Deserialize<Job>(Console.ReadLine() ?? "");
            if (job == null) return 1;
            var path = StoragePaths.Root(job.Path);
            if (job.Pixels)
            {
                JsonSerializer.Serialize(Console.OpenStandardOutput(), ModelInput.Image(path, CancellationToken.None));
                return 0;
            }
            var result = new ContentExtractionService().Extract(path, job.MediaType, job.Charset, CancellationToken.None);
            JsonSerializer.Serialize(Console.OpenStandardOutput(), result);
            return 0;
        }
        catch { return 1; }
    }

    public async Task<ExtractedContent> PrepareAsync(string path, string mediaType, string charset, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (ContentExtractionService.Kind(path, mediaType) is "Image" or "Other")
            return new ContentExtractionService().Extract(path, mediaType, charset, token);
        try
        {
            var result = await Execute<ExtractedContent>(new(path, mediaType, charset), token);
            if (result != null) return result;
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        { return new(PreparationState.Partial, Message: "Истекло время подготовки документа."); }
        return new(PreparationState.Failed, Message: "Обработчик не смог прочитать документ в пределах доступной памяти.");
    }

    internal Task<ModelInput?> DecodeAsync(string path, CancellationToken token) =>
        Execute<ModelInput>(new(path, "", "", true), token);

    private async Task<T?> Execute<T>(Job job, CancellationToken token) where T : class
    {
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        if (assembly != null) start.ArgumentList.Add(assembly);
        start.ArgumentList.Add(Switch);
        start.Environment["DOTNET_GCHeapHardLimit"] = "18000000"; // 384 MiB
        start.Environment["DOTNET_EnableDiagnostics"] = "0";
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
        limit.CancelAfter(TimeSpan.FromMinutes(2));
        using var process = Process.Start(start) ?? throw new InvalidOperationException();
        try
        {
            var discard = process.StandardError.BaseStream.CopyToAsync(Stream.Null, limit.Token);
            await process.StandardInput.WriteLineAsync(JsonSerializer.Serialize(job).AsMemory(), limit.Token);
            process.StandardInput.Close();
            var content = await JsonSerializer.DeserializeAsync<T>(process.StandardOutput.BaseStream,
                cancellationToken: limit.Token);
            await process.WaitForExitAsync(limit.Token);
            await discard;
            if (process.ExitCode == 0 && content != null) return content;
        }
        catch (Exception ex) when (ex is IOException or JsonException) { token.ThrowIfCancellationRequested(); }
        finally
        {
            if (!process.HasExited)
            {
                try { process.Kill(); } catch (InvalidOperationException) { }
                await process.WaitForExitAsync(CancellationToken.None);
            }
        }
        return null;
    }
}
