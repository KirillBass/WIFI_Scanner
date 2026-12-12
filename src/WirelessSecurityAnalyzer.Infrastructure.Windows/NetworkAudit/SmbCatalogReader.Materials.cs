using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using WirelessSecurityAnalyzer.Core.Acquisition;
using WirelessSecurityAnalyzer.Core.NetworkAudit;
using WirelessSecurityAnalyzer.Infrastructure.Windows.Acquisition;

namespace WirelessSecurityAnalyzer.Infrastructure.Windows.NetworkAudit;

public sealed partial class SmbCatalogReader : IResourceTransfer
{
    public async Task ReadFileAsync(ResourceSelection source, Material item, ReceiveStream receive, CancellationToken token)
    {
        var endpoint = source.Endpoint;
        var share = ResourcePath.SmbShare(endpoint.Address, source.Root);
        if (!OperatingSystem.IsWindows() || EndpointProblem(source.Network, endpoint) != null ||
            !source.Items.Contains(item) || share.Length == 0 || !ResourcePath.IsWindowsSegment(item.Name) ||
            source.Folders.Any(f => !ResourcePath.IsWindowsSegment(f)))
            throw new MaterialException("Выберите файл открытого общего ресурса SMB в Windows.");
        await _call.WaitAsync(token);
        try
        {
            // The account is used only to open the remote file. Local writes use the application account.
            var open = Task.Run(() =>
            {
                if (!UsesSelectedInterface(source.Network, endpoint.Target.Address))
                    throw new MaterialException("Маршрут SMB проходит через другой интерфейс.");
                return WithAccount(source.Account, () => OpenSelected(source, share, item, token));
            }, token);
            FileStream stream;
            try { stream = await open.WaitAsync(TimeSpan.FromSeconds(45), token); }
            catch
            {
                // A synchronous Windows call can outlive the timeout. Never leave a late handle open.
                _ = open.ContinueWith(t =>
                {
                    if (t.IsCompletedSuccessfully) t.Result.Dispose();
                    else _ = t.Exception;
                }, TaskScheduler.Default);
                throw;
            }
            await using (stream)
            {
                if (item.Size != null && item.Size != stream.Length)
                    throw new MaterialException("Размер файла изменился. Обновите каталог SMB.");
                await receive(stream, new(stream.Length), token);
            }
        }
        finally { _call.Release(); }
    }

    private static FileStream OpenSelected(ResourceSelection source, string share, Material item, CancellationToken token)
    {
        EnsureDirectShare(@"\\" + source.Endpoint.Address, share);
        var path = source.Root;
        VerifyDirectory(path);
        foreach (var segment in source.Folders)
        {
            token.ThrowIfCancellationRequested();
            path = Path.Combine(path, segment);
            VerifyDirectory(path);
        }
        path = Path.Combine(path, item.Name);
        if (!path.Equals(item.RemotePath, StringComparison.OrdinalIgnoreCase) ||
            (File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
            throw new MaterialException("Ссылки и перенаправления SMB не поддерживаются.");
        token.ThrowIfCancellationRequested();
        const uint genericRead = 0x80000000, openExisting = 3, openReparsePoint = 0x00200000, overlapped = 0x40000000;
        var handle = CreateFileW(path, genericRead, FileShare.Read, IntPtr.Zero, openExisting,
            openReparsePoint | overlapped, IntPtr.Zero);
        try
        {
            if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastPInvokeError());
            var finalPath = new StringBuilder(32768);
            var length = GetFinalPathNameByHandleW(handle, finalPath, (uint)finalPath.Capacity, 0);
            if (length == 0 || length >= finalPath.Capacity ||
                !finalPath.ToString().Equals(@"\\?\UNC\" + path[2..], StringComparison.OrdinalIgnoreCase) ||
                !GetFileInformationByHandleEx(handle, 9, out var info, 8) ||
                (info.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
                throw new MaterialException("Не удалось подтвердить прямой путь к файлу SMB.");
            return new FileStream(handle, FileAccess.Read, 65536, isAsync: true);
        }
        catch { handle.Dispose(); throw; }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AttributeTagInfo { public FileAttributes Attributes; public uint ReparseTag; }

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string fileName, uint access, FileShare share,
        IntPtr attributes, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint length, uint flags);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int infoClass, out AttributeTagInfo info, uint size);
}
