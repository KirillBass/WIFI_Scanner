using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using WirelessSecurityAnalyzer.Core.Content;

namespace WirelessSecurityAnalyzer.Infrastructure.Windows.Content;

public sealed class SignatureAnalyzer
{
    private sealed record Compiled(Signature Rule, Regex[] Expressions);
    private readonly Compiled[] _patterns;
    private readonly long _version;
    private const string Word = @"[\p{L}\p{M}\p{Nd}_]+";
    private static readonly TimeSpan Timeout = TimeSpan.FromMilliseconds(200);

    public SignatureAnalyzer(RuleSet set)
    {
        _version = set.Revision;
        _patterns = set.Active.Select(r => new Compiled(r, Compile(r))).ToArray();
    }

    private static string[] Terms(string pattern) => Regex.Matches(pattern.Normalize(), Word)
        .Select(m => m.Value).ToArray();

    // Lookahead keeps overlapping phrases. Separators may be punctuation or whitespace.
    private static string Phrase(string pattern)
    {
        var terms = Terms(pattern);
        if (terms.Length == 0) throw new InvalidDataException("Выражение должно содержать слова.");
        return @"(?<![\p{L}\p{M}\p{Nd}_])(?=(?<hit>" +
            string.Join(@"[\p{P}\s]+", terms.Select(Regex.Escape)) + @")(?![\p{L}\p{M}\p{Nd}_]))";
    }

    public static string Key(Signature rule)
    {
        var expressions = Compile(rule).Select(x => x.ToString()).Order(StringComparer.Ordinal);
        string value = rule.Kind switch
        {
            RuleKind.Sha256 => rule.Pattern.ToUpperInvariant(),
            RuleKind.Regex => rule.Pattern,
            _ => string.Join("\n", expressions)
        };
        if (!rule.MatchCase && rule.Kind != RuleKind.Regex) value = value.ToUpperInvariant();
        return $"{rule.CategoryId}|{rule.Kind}|{rule.MatchCase}|{rule.Minimum}|{value}";
    }

    private static Regex[] Compile(Signature r)
    {
        if (string.IsNullOrWhiteSpace(r.Pattern) || r.Pattern.Length > 4096 || !Enum.IsDefined(r.Kind))
            throw new InvalidDataException("Укажите выражение до 4096 символов.");
        if (r.Kind != RuleKind.Combination && r.Minimum != 1)
            throw new InvalidDataException("Минимум признаков применяется только к комбинации.");
        if (r.Kind == RuleKind.Sha256)
        {
            if (!Regex.IsMatch(r.Pattern, @"\A[0-9a-fA-F]{64}\z") || r.MatchCase)
                throw new InvalidDataException("SHA-256 содержит 64 шестнадцатеричных символа. Отключите учёт регистра.");
            return [];
        }
        var flags = RegexOptions.CultureInvariant | (r.MatchCase ? RegexOptions.None : RegexOptions.IgnoreCase);
        if (r.Kind == RuleKind.Regex)
        {
            try
            {
                var regex = new Regex(r.Pattern.Normalize(), flags, Timeout);
                if (regex.IsMatch("")) throw new InvalidDataException("Выражение совпадает с пустым текстом.");
                return [regex];
            }
            catch (ArgumentException) { throw new InvalidDataException("Некорректное регулярное выражение."); }
            catch (RegexMatchTimeoutException) { throw new InvalidDataException("Превышено время проверки выражения."); }
        }
        if (r.Kind == RuleKind.Word && !Regex.IsMatch(r.Pattern.Normalize(), @"\A" + Word + @"\z"))
            throw new InvalidDataException("Для этого типа допустимо одно целое слово.");
        var patterns = r.Kind == RuleKind.Combination
            ? r.Pattern.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            : [r.Pattern];
        var phrases = patterns.Select(Phrase).ToArray();
        if (r.Kind == RuleKind.Combination && (phrases.Length < 2 || r.Minimum < 1 || r.Minimum > phrases.Length ||
            phrases.Distinct(r.MatchCase ? StringComparer.Ordinal : StringComparer.OrdinalIgnoreCase).Count() != phrases.Length))
            throw new InvalidDataException("Нужны разные признаки по одному в строке и допустимый минимум.");
        return phrases.Select(p => new Regex(p, flags, TimeSpan.FromSeconds(3))).ToArray();
    }

    // Only decomposed Unicode needs an index map. No case folding or whitespace edits in the source.
    private sealed class Normalized
    {
        public readonly string Text;
        private readonly int[]? _map;
        public Normalized(string raw)
        {
            if (raw.IsNormalized()) { Text = raw; return; }
            var buffer = new StringBuilder(raw.Length);
            var positions = new List<int>(raw.Length + 1);
            for (int i = 0; i < raw.Length;)
            {
                int n = StringInfo.GetNextTextElementLength(raw, i);
                string piece = raw.Substring(i, n).Normalize();
                buffer.Append(piece);
                for (int j = 0; j < piece.Length; j++) positions.Add(i + Math.Min(j, n - 1));
                i += n;
            }
            positions.Add(raw.Length);
            _map = positions.ToArray();
            Text = buffer.ToString();
        }
        public int Original(int index) => _map?[index] ?? index;
    }

    public MethodResult Analyze(string hash, string text, bool partial, CancellationToken token)
    {
        var input = new Normalized(text);
        var results = new List<Assessment>();
        int failed = 0;
        foreach (var group in _patterns.Where(p => p.Rule.Kind == RuleKind.Sha256 || text.Length > 0)
                     .GroupBy(p => p.Rule.CategoryId))
        {
            var evidence = new List<Evidence>();
            int completed = 0;
            foreach (var (rule, expressions) in group)
            {
                token.ThrowIfCancellationRequested();
                if (rule.Kind == RuleKind.Sha256)
                {
                    if (hash.Length == 64 && hash.Equals(rule.Pattern, StringComparison.OrdinalIgnoreCase))
                        evidence.Add(new(rule.Id, _version, hash, -1, 0, 1));
                    completed++;
                    continue;
                }
                var found = new List<Evidence>();
                try
                {
                    foreach (var pattern in expressions)
                    {
                        token.ThrowIfCancellationRequested();
                        int count = 0, first = -1, length = 0;
                        for (var m = pattern.Match(input.Text); m.Success; m = m.NextMatch())
                        {
                            if ((count & 255) == 0) token.ThrowIfCancellationRequested();
                            Group g = rule.Kind == RuleKind.Regex ? m : m.Groups["hit"];
                            if (g.Length == 0) continue;
                            if (count++ > 0) continue;
                            first = input.Original(g.Index);
                            length = input.Original(g.Index + g.Length) - first;
                        }
                        if (count == 0) continue;
                        int start = Math.Max(0, first - 32), end = Math.Min(text.Length, first + Math.Min(length, 128) + 32);
                        if (char.IsLowSurrogate(text[start])) start--;
                        if (end < text.Length && char.IsLowSurrogate(text[end])) end--;
                        found.Add(new(rule.Id, _version, text[start..end], first, length, count));
                    }
                    if (found.Count >= rule.Minimum) evidence.AddRange(found);
                    completed++;
                }
                catch (RegexMatchTimeoutException) { failed++; }
            }
            if (completed > 0) results.Add(new(group.Key, evidence.Count != 0, [.. evidence]));
        }
        if (results.Count == 0)
            return failed > 0 ? MethodResult.Empty(Coverage.Error, "Истекло время проверки выражений.") :
                MethodResult.Empty(Coverage.Skipped, "Нет подходящего текста или эталонов SHA-256.");
        bool limited = partial && _patterns.Any(x => x.Rule.Kind != RuleKind.Sha256);
        return new(limited || failed > 0 ? Coverage.Partial : Coverage.Complete,
            (limited ? "Текст доступен не полностью. " : "") +
            (failed > 0 ? $"Превышено время для правил ({failed})." : ""), [.. results]);
    }
}
