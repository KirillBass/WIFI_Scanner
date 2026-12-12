using System.Security.Cryptography;
using System.Text;
using WirelessSecurityAnalyzer.Core.Acquisition;
using WirelessSecurityAnalyzer.Core.NetworkAudit;

namespace WirelessSecurityAnalyzer.Infrastructure.Windows.Acquisition;

public static class PortableData
{
    // Organized publish puts managed assemblies under runtime, one level below the launcher.
    public static string DirectoryPath { get; } = Path.Combine(ApplicationRoot(), "Data");

    private static string ApplicationRoot()
    {
        var binaries = new DirectoryInfo(AppContext.BaseDirectory);
        return binaries.Name.Equals("runtime", StringComparison.OrdinalIgnoreCase) && binaries.Parent != null
            ? binaries.Parent.FullName : binaries.FullName;
    }
}

internal static class StoragePaths
{
    public static string Digest(string value) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    public static string Root(string directory)
    {
        if (!Path.IsPathFullyQualified(directory) || directory.StartsWith(@"\\") || directory.StartsWith("//"))
            throw new MaterialException("Выберите локальный каталог на компьютере или USB-накопителе.");
        var path = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory));
        if (OperatingSystem.IsWindows() && (path.StartsWith(@"\\") || path.AsSpan(2).Contains(':') ||
            new DriveInfo(Path.GetPathRoot(path)!).DriveType is not (DriveType.Fixed or DriveType.Removable or DriveType.Ram)))
            throw new MaterialException("Для исследования нужен локальный диск или USB-накопитель.");
        CheckLinks(path);
        return path;
    }

    private static void CheckLinks(string path)
    {
        // Check ancestors first. Do not follow a junction, even if its target appears to be local.
        var parents = new Stack<string>();
        for (string? p = path; p != null; p = Path.GetDirectoryName(p)) parents.Push(p);
        foreach (var p in parents)
        {
            try
            {
                if (File.GetAttributes(p).HasFlag(FileAttributes.ReparsePoint))
                    throw new MaterialException("Путь содержит ссылку или точку перенаправления.");
            }
            catch (FileNotFoundException) { }
            catch (DirectoryNotFoundException) { }
        }
    }

    public static string Resolve(string directory, string relative)
    {
        var parts = relative.Split('/');
        if (parts.Any(p => !ResourcePath.IsWindowsSegment(p) || IsReserved(p)))
            throw new MaterialException("Недопустимый путь внутри исследования.");
        var path = Path.GetFullPath(Path.Combine(directory, Path.Combine(parts)));
        if (!path.StartsWith(Path.EndsInDirectorySeparator(directory) ? directory : directory + Path.DirectorySeparatorChar,
                OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
            throw new MaterialException("Путь за пределами исследования.");
        CheckLinks(path);
        return path;
    }

    private static bool IsReserved(string part)
    {
        var stem = part.Split('.')[0].TrimEnd().ToUpperInvariant();
        return stem is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$" or "CLOCK$" ||
            stem.Length == 4 && (stem.StartsWith("COM") || stem.StartsWith("LPT")) && "0123456789¹²³".Contains(stem[3]);
    }

    private static string SafeName(string original)
    {
        var safe = new string(original.Select(c => char.IsControl(c) || "<>:\"/\\|?*".Contains(c) ||
            char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format ? '_' : c).ToArray()).TrimEnd(' ', '.');
        if (safe.Length == 0) safe = "file";
        if (IsReserved(safe)) safe = "_" + safe;
        if (safe == original && safe.Length <= 140 && Encoding.UTF8.GetByteCount(safe) <= 235) return safe;
        var ext = Path.GetExtension(safe);
        if (ext.Length > 16) ext = "";
        var stem = safe[..^ext.Length];
        if (stem.Length > 56) stem = stem[..56];
        if (stem.Length > 0 && char.IsHighSurrogate(stem[^1])) stem = stem[..^1];
        return stem + "_" + Digest(original)[..12] + ext;
    }

    public static string Container(string directory, ResourceSelection source, Material material, long sourceId)
    {
        var prefix = $"Originals/{source.Protocol}/{source.Endpoint.Address}_{source.Endpoint.Port}_{sourceId}";
        IEnumerable<string> folders = source.Folders;
        if (material.Url is { } url)
            folders = url.Segments.Skip(1).Where(p => p.EndsWith('/')).Select(p => Uri.UnescapeDataString(p.TrimEnd('/')));
        else if (source.Protocol == "SMB")
            folders = folders.Prepend(ResourcePath.SmbShare(source.Endpoint.Address, source.Root));
        foreach (var segment in folders)
        {
            var next = prefix + "/" + SafeName(segment);
            if (File.Exists(Resolve(directory, next))) next += "_folder_" + Digest(segment)[..12];
            prefix = next;
        }
        return prefix;
    }

    public static string Allocate(string directory, string container, string name, long id, Func<string, bool> used)
    {
        var file = SafeName(name);
        var ext = Path.GetExtension(file);
        for (int attempt = 0; ; attempt++)
        {
            var relative = container + "/" + (attempt == 0 ? file : $"{file[..^ext.Length]}_{id}_{attempt}{ext}");
            var path = Resolve(directory, relative);
            if (!File.Exists(path) && !Directory.Exists(path) && !used(relative)) return relative;
        }
    }

    public static void CheckCapacity(string directory, long size)
    {
        var disk = new DriveInfo(Path.GetPathRoot(directory)!);
        if (disk.DriveFormat is "FAT32" or "FAT" && size > uint.MaxValue)
            throw new MaterialException("Размер файла превышает возможности FAT32. Выберите другой диск.");
        // Leave room for the rollback journal and the final resource status, including for unknown lengths.
        const long journalReserve = 1024 * 1024;
        if (disk.AvailableFreeSpace - journalReserve < size)
            throw new MaterialException("Недостаточно свободного места для сохранения файла.");
    }
}

internal sealed class MaterialException(string message) : IOException(message);
