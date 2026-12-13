using System.Reflection;
using Microsoft.ML;
using Microsoft.ML.Data;
using SkiaSharp;

namespace WirelessSecurityAnalyzer.Infrastructure.Windows.Content;

// The trainer and the desktop client must agree on every feature and on document aggregation.
public sealed class ModelInput
{
    public const string TextSchema = "words+chars/nfc/max4096/v1";
    public const string ImageSchema = "rgb/8x8/mean/255/v1";
    public static string Library => typeof(MLContext).Assembly
        .GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion.Split('+')[0];
    public bool Label { get; set; }
    public string Text { get; set; } = "";
    [VectorType(192)] public float[] Pixels { get; set; } = new float[192];

    public static IEnumerable<ModelInput> Chunks(string text)
    {
        for (int start = 0; start < text.Length;)
        {
            int end = Math.Min(text.Length, start + 4096);
            if (end < text.Length)
            {
                int space = text.LastIndexOfAny([' ', '\n', '\t'], end - 1, 512);
                if (space >= 0) end = space + 1;
                if (char.IsHighSurrogate(text[end - 1])) end--;
            }
            var part = text[start..end].Trim();
            if (part.Length > 0) yield return new() { Text = part.Normalize() };
            start = end;
        }
    }

    public static ModelInput Image(string path, CancellationToken token)
    {
        using var file = File.OpenRead(path);
        if (file.Length > 64L * 1024 * 1024) throw new InvalidDataException("Сжатый файл превышает 64 МиБ.");
        using var codec = SKCodec.Create(file) ?? throw new InvalidDataException("Неверный формат изображения.");
        if (codec.EncodedFormat is not (SKEncodedImageFormat.Jpeg or SKEncodedImageFormat.Png))
            throw new NotSupportedException("Модель поддерживает JPEG и PNG.");
        int w = codec.Info.Width, h = codec.Info.Height;
        // Bound native RGBA allocation by 128 MiB before requesting pixels.
        if (w <= 0 || h <= 0 || (long)w * h > 32L * 1024 * 1024 || w > 32768 || h > 32768)
            throw new InvalidDataException("Превышен бюджет декодирования (128 МиБ).");
        using var bitmap = new SKBitmap(new SKImageInfo(w, h, SKColorType.Rgba8888, SKAlphaType.Premul));
        if (codec.GetPixels(bitmap.Info, bitmap.GetPixels()) != SKCodecResult.Success)
            throw new InvalidDataException("Изображение повреждено.");
        var pixels = bitmap.GetPixelSpan();
        var input = new ModelInput();
        for (int y = 0; y < 8; y++)
        {
            token.ThrowIfCancellationRequested();
            for (int x = 0; x < 8; x++)
            {
                var off = (y * 8 + x) * 3;
                int left = w * x / 8, right = Math.Max(left + 1, w * (x + 1) / 8);
                int top = h * y / 8, bottom = Math.Max(top + 1, h * (y + 1) / 8);
                long r = 0, g = 0, b = 0;
                for (int row = top; row < bottom; row++)
                {
                    if ((row & 255) == 0) token.ThrowIfCancellationRequested();
                    for (int col = left; col < right; col++)
                    {
                        int i = row * bitmap.RowBytes + col * 4;
                        r += pixels[i]; g += pixels[i + 1]; b += pixels[i + 2];
                    }
                }
                float scale = 255f * (bottom - top) * (right - left);
                input.Pixels[off] = r / scale;
                input.Pixels[off + 1] = g / scale;
                input.Pixels[off + 2] = b / scale;
            }
        }
        return input;
    }
}

public sealed class ModelOutput
{
    public float Probability { get; set; }
}
