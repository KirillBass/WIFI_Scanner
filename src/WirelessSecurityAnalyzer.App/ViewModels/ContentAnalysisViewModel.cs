using System.Collections.ObjectModel;
using System.Text;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using WirelessSecurityAnalyzer.App.Services;
using WirelessSecurityAnalyzer.Core.Acquisition;
using WirelessSecurityAnalyzer.Core.Content;

namespace WirelessSecurityAnalyzer.App.ViewModels;

public sealed partial class ContentRow(MaterialSummary value, bool marked, Action<ContentRow> changed) : ViewModelBase
{
    public MaterialSummary Value { get; } = value;
    public string Name => Value.Name;
    public string Source => Value.Source == "HTTP" ? "WEB" : Value.Source;
    public string Signatures => CanMark ? Value.NeedsSign ? "Нет результата" : "Проверено" : Value.Signatures;
    public string Ml => CanMark ? Value.NeedsMl ? "Нет результата" : "Проверено" : Value.Ml;
    public string Categories => Value.Categories;
    public string Status => Value.Status;
    public bool CanMark => Value.ItemId == 0;
    [ObservableProperty] private bool _chosen = marked;
    partial void OnChosenChanged(bool value) => changed(this);
}

public sealed partial class ContentAnalysisViewModel : ViewModelBase, IDisposable
{
    private readonly IContentAnalysis _analysis;
    private readonly IInvestigationDatabase _watch;
    private readonly IResourceAcquisitionService _archives;
    private readonly IInvestigationReader _reader;
    private readonly IUserFolderService _folders;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(3) };
    private readonly HashSet<long> _marked = [];
    private readonly CancellationTokenSource _stop = new();
    private CancellationTokenSource? _work, _load;
    private DatabaseQuery _probe = new(DatabaseTable.Materials);
    private Task _worker = Task.CompletedTask;
    private Workspace? _data;
    private AnalysisSetup? _setup;
    private ItemResult? _detail;
    private string? _suggested;
    private bool _active, _updating, _queued, _reloadMethods, _disposed;
    private long _run;
    private int _selection;
    public ISignatureLibrary Library { get; }
    public AnalysisSetup? Setup => _setup;
    public ObservableCollection<DatabaseLocation> Locations { get; } = [];
    public ObservableCollection<ContentRow> Rows { get; } = [];
    public ObservableCollection<RunChoice> History { get; } = [];
    public string[] Areas { get; } = Enum.GetValues<Scope>().Select(AnalysisLabels.ScopeName).ToArray();
    public string[] Sorts { get; } = ["Материал", "Источник", "Сигнатуры", "ML.NET", "Категории", "Состояние"];
    public string[] Decisions { get; } = Enum.GetValues<Review>().Select(AnalysisLabels.Verdict).ToArray();

    [ObservableProperty] private DatabaseLocation? _location;
    [ObservableProperty] private RunChoice? _historyItem;
    [ObservableProperty] private ContentRow? _selected;
    [ObservableProperty] private string _search = "", _methodStatus = "Проверка методов…", _message = "";
    [ObservableProperty] private string _webTitle = "WEB", _smbTitle = "SMB", _ftpTitle = "FTP", _info = "";
    [ObservableProperty] private bool _web = true, _smb = true, _ftp = true, _sign = true, _ml = true;
    [ObservableProperty] private int _area, _sort, _total, _processed, _flagged, _errors;
    [ObservableProperty] private bool _descending, _running, _saving, _busy, _ready;
    [ObservableProperty] private string _detailText = "", _detailsTitle = "Подробности", _decisionTime = "", _comment = "";
    [ObservableProperty] private Category[] _categories = [];
    [ObservableProperty] private Category? _category;
    [ObservableProperty] private int _verdict;
    [ObservableProperty] private bool _customDestination;
    public bool CanChange => !Running && !Saving;
    public bool Choosing => _run == 0;
    public bool CanConfigure => CanChange && Choosing;
    public string RunOptions
    {
        get
        {
            if (_data?.Parameters is not { } p || _data.Snapshot is not { } setup) return "";
            var parts = new List<string> { string.Join(" / ", p.Sources), AnalysisLabels.ScopeName(p.Scope) };
            if (p.Signatures) parts.Add($"Сигнатуры, ред. {setup.Rules.Revision}");
            if (p.Ml) parts.Add("ML.NET " + string.Join(", ", setup.Models.Select(x => x.Version).Distinct()));
            return string.Join("   ·   ", parts);
        }
    }
    public string HeaderInfo => Choosing ? MethodStatus : (Running ? "Идёт анализ" : "Сохранённый запуск") +
        (_data?.Parameters is { } p && _data.Snapshot is { } s &&
        (p.Ml && s.Models.Any(m => m.Demo) || p.Signatures && s.Rules.Active.Any(r => r.Demo))
        ? " · демонстрационные методы" : "");
    public bool CanStart => CanConfigure && Ready && Total > 0 && (Sign || Ml) && _setup != null &&
        (!Sign || _setup.CanSign) && (!Ml || _setup.CanPredict);
    public bool CanSave => CanChange && Ready && !Choosing && _data?.State is not (null or RunState.Running);
    public bool CanReview => CanSave && Category != null && _detail != null;
    public string Direction => Descending ? "↓" : "↑";
    public string Empty => Rows.Count != 0 ? "" : Busy ? "Чтение исследования…" : Location == null
        ? "Выберите папку исследования." : "Нет материалов для отображения.";
    public double Percent => Total > 0 ? 100.0 * Processed / Total : 0;

    public ContentAnalysisViewModel(IContentAnalysis analysis, IInvestigationDatabase watch, IResourceAcquisitionService archives,
        IInvestigationReader reader, ISignatureLibrary library, IUserFolderService folders)
    {
        _analysis = analysis;
        _watch = watch;
        _archives = archives;
        _reader = reader;
        Library = library;
        _folders = folders;
        _timer.Tick += Tick;
        archives.InvestigationChanged += ArchiveChanged;
    }

    private void Notify()
    {
        foreach (var name in new[] { nameof(RunOptions), nameof(HeaderInfo), nameof(CanChange), nameof(Choosing), nameof(CanConfigure), nameof(CanStart),
            nameof(CanSave), nameof(CanReview), nameof(Empty), nameof(Direction), nameof(Percent) })
            OnPropertyChanged(name);
    }

    public void SetActive(bool active, DatabaseLocation? suggestion = null)
    {
        _active = active && !_disposed;
        if (!_active)
        {
            _timer.Stop();
            _load?.Cancel();
            if (!Busy) _watch.Close();
            return;
        }
        if (CanChange && suggestion != null && _suggested != suggestion.Directory)
        {
            _suggested = suggestion.Directory;
            SelectLocation(suggestion);
        }
        _timer.Start();
        Refresh();
    }

    private void ArchiveChanged(object? sender, string path) => Dispatcher.UIThread.Post(() =>
    {
        if (_active && !Running) Queue();
    });
    private void Tick(object? sender, EventArgs e)
    {
        if (!Busy && !Saving) Queue(true);
    }

    [RelayCommand] public void Refresh()
    {
        _reloadMethods = true;
        Queue();
    }
    private void Queue(bool check = false)
    {
        if (!_active || _disposed) return;
        if (Busy)
        {
            if (!check) { _queued = true; _load?.Cancel(); }
            return;
        }
        _worker = Pump(check);
    }

    private async Task Pump(bool check)
    {
        Busy = true;
        do
        {
            _queued = false;
            using var request = new CancellationTokenSource();
            _load = request;
            var ct = request.Token;
            try
            {
                if (_reloadMethods && !Running)
                {
                    try
                    {
                        _setup = await Task.Run(_analysis.Inspect, ct);
                        ct.ThrowIfCancellationRequested();
                        MethodStatus = $"Правила · {_setup.Rules.Active.Count()} (ред. {_setup.Rules.Revision})" +
                            (_setup.Rules.Active.Any(x => x.Demo) ? " · демо" : "") +
                            $"     ML.NET · {_setup.Models.Length}" + (_setup.Models.Any(x => x.Demo) ? " · тестовые модели" : "") +
                            (_setup.ModelIssues.Length > 0 ? " · неполный набор" : "");
                        _reloadMethods = false;
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        _setup = null;
                        MethodStatus = "Не удалось открыть правила или модели. Доступна история.";
                    }
                }
                var dirs = await _watch.ListAsync(_archives.DefaultRoot, ct);
                ct.ThrowIfCancellationRequested();
                foreach (string dir in dirs)
                    if (Locations.All(x => x.Directory != dir)) Locations.Add(new(dir));
                if (Location == null && Locations.Count == 1) SelectLocation(Locations[0]);
                ct.ThrowIfCancellationRequested();
                if (Location == null) { Info = "Откройте сохранённое исследование."; continue; }
                var folder = Location.Directory;
                var run = _run;
                var probe = await _watch.ReadAsync(folder, _probe, check && Ready, ct);
                ct.ThrowIfCancellationRequested();
                if (probe == null && _data?.State != RunState.Running) continue;
                if (probe != null) _probe = _probe with { SelectedKey = probe.Details?.Key };
                var data = await Task.Run(() => _analysis.Read(folder, run, _setup?.RuleVersion ?? "",
                    _setup?.ModelVersion ?? "", ct), ct);
                ct.ThrowIfCancellationRequested();
                if (_data != null && _data.InvestigationId != data.InvestigationId)
                {
                    _marked.Clear();
                    _run = 0;
                    Clear();
                    _queued = true;
                    continue;
                }
                _data = data;
                Ready = true;
                _updating = true;
                SynchronizeRows(History, data.History);
                HistoryItem = History.FirstOrDefault(x => x.Id == run) ?? History.First();
                _run = HistoryItem.Id;
                _updating = false;
                WebTitle = $"WEB / HTTP ({data.Files.Count(x => x.Source == "HTTP")})";
                SmbTitle = $"SMB ({data.Files.Count(x => x.Source == "SMB")})";
                FtpTitle = $"FTP ({data.Files.Count(x => x.Source == "FTP")})";
                Render();
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                if (!ct.IsCancellationRequested)
                {
                    Ready = false;
                    Info = "Снимок недоступен или устарел. " + Explain(ex);
                }
            }
            finally
            {
                _updating = false;
                _load = null;
                check = false;
            }
        } while (_queued && _active);
        Busy = false;
        if (!_active) _watch.Close();
        Notify();
    }

    private static string Explain(Exception ex) => ex switch
    {
        DirectoryNotFoundException or FileNotFoundException => "Проверьте папку исследования.",
        UnauthorizedAccessException => "Недостаточно прав доступа.",
        IOException => ex.Message,
        InvalidDataException => "Несовместимые данные или схема исследования.",
        _ => "Операция недоступна. Проверьте путь, место на диске и блокировку базы."
    };

    private void SelectLocation(DatabaseLocation choice)
    {
        if (!Locations.Contains(choice)) Locations.Add(choice);
        Location = Locations.First(x => x == choice);
    }
    partial void OnLocationChanged(DatabaseLocation? value)
    {
        _run = 0;
        WebTitle = "WEB / HTTP";
        SmbTitle = "SMB";
        FtpTitle = "FTP";
        _probe = new(DatabaseTable.Materials);
        _marked.Clear();
        Message = "";
        Clear();
        History.Clear();
        Queue();
    }
    private void Clear()
    {
        _selection++;
        _data = null;
        Ready = false;
        Selected = null;
        Rows.Clear();
        Total = Processed = Errors = Flagged = 0;
        Notify();
    }

    [RelayCommand] private async Task Browse()
    {
        try
        {
            var dir = await _folders.PickAsync(Location?.Directory ?? _archives.DefaultRoot, "Открыть папку с investigation.db");
            if (dir != null && CanChange) SelectLocation(new(Path.TrimEndingDirectorySeparator(dir)));
        }
        catch (Exception e) { Message = Explain(e); }
    }

    partial void OnHistoryItemChanged(RunChoice? value)
    {
        if (_updating || value == null || value.Id == _run) return;
        _run = value.Id;
        Clear();
        Message = "";
        Queue();
    }
    [RelayCommand] private void Materials() => HistoryItem = History.FirstOrDefault();
    partial void OnWebChanged(bool value) => Render();
    partial void OnSmbChanged(bool value) => Render();
    partial void OnFtpChanged(bool value) => Render();
    partial void OnAreaChanged(int value) => Render();
    partial void OnSignChanged(bool value) => Render();
    partial void OnMlChanged(bool value) => Render();
    partial void OnSortChanged(int value) => Render();
    partial void OnSearchChanged(string value) => Render();
    [RelayCommand] private void Reverse() { Descending = !Descending; Render(); }
    private bool SelectedSource(string source) => source switch
    {
        "HTTP" => Web, "SMB" => Smb, "FTP" => Ftp, _ => false
    };
    private bool Include(MaterialSummary m) => SelectedSource(m.Source) &&
        (Area != (int)Scope.New || Sign && m.NeedsSign || Ml && m.NeedsMl);
    private bool InScope(MaterialSummary m) => Area != (int)Scope.Marked || _marked.Contains(m.ResourceId);

    private void Mark(ContentRow row)
    {
        if (!CanConfigure) return;
        if (row.Chosen) _marked.Add(row.Value.ResourceId);
        else _marked.Remove(row.Value.ResourceId);
        if (Area != (int)Scope.Marked) Area = (int)Scope.Marked;
        else
        {
            Total = _data?.Files.Count(x => Include(x) && InScope(x)) ?? 0;
            Info = $"Отмечено {Total}. Выбор сохраняется при поиске.";
            Notify();
        }
    }
    private void Render()
    {
        if (_data == null || _updating) return;
        var rows = Choosing ? _data.Files.Where(Include).ToArray() : _data.Results;
        if (!Running)
        {
            Total = Choosing ? rows.Count(InScope) : rows.Length;
            Processed = rows.Count(x => x.State is not (Coverage.Pending or Coverage.Cancelled));
            Errors = rows.Count(x => x.State == Coverage.Error);
            Flagged = rows.Count(x => x.Flagged);
        }
        string Field(MaterialSummary x) => Sort switch
        { 1 => x.Source, 2 when Choosing => x.NeedsSign.ToString(), 3 when Choosing => x.NeedsMl.ToString(),
          2 => x.Signatures, 3 => x.Ml, 4 => x.Categories, 5 => x.Status, _ => x.Name };
        var order = rows.Where(x => string.IsNullOrWhiteSpace(Search) ||
            $"{x.Name} {(x.Source == "HTTP" ? "WEB HTTP" : x.Source)} {x.Categories} {x.Status} {x.Signatures} {x.Ml}".Contains(Search.Trim(), StringComparison.OrdinalIgnoreCase));
        var sorted = Descending ? order.OrderByDescending(Field, StringComparer.CurrentCultureIgnoreCase)
            : order.OrderBy(Field, StringComparer.CurrentCultureIgnoreCase);
        var known = Rows.ToDictionary(r => r.Value);
        var target = sorted.Select(x => known.GetValueOrDefault(x) ??
            new ContentRow(x, Choosing && _marked.Contains(x.ResourceId), Mark)).ToArray();
        long? keep = Selected?.Value.ResourceId;
        SynchronizeRows(Rows, target);
        Selected = Rows.FirstOrDefault(x => x.Value.ResourceId == keep) ?? Rows.FirstOrDefault();
        if (!Running && Ready)
        {
            Info = !Choosing ? $"{AnalysisLabels.State(_data.State ?? RunState.Interrupted)} · строк {Rows.Count} · " +
                    $"неполных {rows.Count(x => x.State == Coverage.Partial)}, пропущено {rows.Count(x => x.State == Coverage.Skipped)}, " +
                    $"не завершено {rows.Count(x => x.State is Coverage.Pending or Coverage.Cancelled)}" :
                !Sign && !Ml ? "Выберите метод." :
                Sign && _setup?.CanSign != true ? "Включите правила или снимите флажок сигнатур." :
                Ml && _setup?.CanPredict != true ? "Подготовьте модели или снимите флажок ML.NET." :
                Area == (int)Scope.Marked ? $"Отмечено {Total}. Выбор сохраняется при поиске." :
                $"Показано {Rows.Count}. Поиск меняет только видимые строки. Для выбора используйте флажки.";
        }
        Notify();
    }

    [RelayCommand] private async Task Start()
    {
        if (!CanStart || _data == null || Location == null) return;
        var sources = new[] { "HTTP", "SMB", "FTP" }.Where(SelectedSource).ToArray();
        var choice = new Selection(Location.Directory, sources, (Scope)Area, [.. _marked],
            Sign, Ml, _setup!.RuleVersion, _setup.ModelVersion)
        {
            FixedIds = _data.Files.Where(x => Include(x) && InScope(x)).Select(x => x.ResourceId).ToArray()
        };
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
        _work = cts;
        Running = true;
        Message = "";
        Info = "Проверка входных данных и версий…";
        Notify();
        try
        {
            var progress = new Progress<AnalysisProgress>(p =>
            {
                if (_work != cts) return;
                Total = p.Total; Processed = p.Processed; Flagged = p.Flagged; Errors = p.Errors;
                Info = $"Запуск № {p.Run} · обработано {Processed} из {Total}";
                if (_run != p.Run) { _run = p.Run; Queue(); }
                Notify();
            });
            _run = await _analysis.RunAsync(choice, _data.InvestigationId, progress, cts.Token);
        }
        catch (OperationCanceledException) { Message = "Запуск отменён."; }
        catch (Exception ex) { Message = Explain(ex); }
        finally
        {
            _work = null;
            Running = false;
            Ready = false;
            Notify();
            Refresh();
        }
    }

    [RelayCommand] private void Stop() => _work?.Cancel();

    partial void OnSelectedChanged(ContentRow? value)
    {
        _detail = null;
        Categories = [];
        Category = null;
        DetailsTitle = value?.Name ?? "Подробности";
        DetailText = value == null ? "" : Choosing ? $"{value.Source} · {value.Status}\n" +
            $"Сигнатуры · {(value.Value.NeedsSign ? "требуется проверка" : "проверено")}\n" +
            $"ML.NET · {(value.Value.NeedsMl ? "требуется проверка" : "проверено")}" : "";
        Notify();
        _ = LoadDetail(++_selection);
    }

    private async Task LoadDetail(int request)
    {
        if (_run == 0 || Location == null || Selected == null || Selected.Value.ItemId == 0 || _data?.Snapshot == null) return;
        long run = _run, item = Selected.Value.ItemId;
        string folder = Location.Directory;
        var setup = _data.Snapshot;
        try
        {
            var detail = await Task.Run(() => _analysis.Details(folder, run, item), _stop.Token);
            if (request != _selection || _disposed) return;
            _detail = detail;
            var f = detail.Input.File;
            var lines = new StringBuilder().AppendLine($"{f.Protocol} · {f.Address}:{f.Port}").AppendLine(f.RemotePath)
                .AppendLine(f.RelativePath).AppendLine($"SHA-256 · {f.Hash}").AppendLine($"{detail.Integrity} · {detail.Preparation}");
            foreach (var (name, method) in new[] { ("Сигнатуры", detail.Signatures), ("ML.NET", detail.Ml) })
            {
                lines.AppendLine().AppendLine($"{name} · {AnalysisLabels.Status(method.State)} {method.Note}");
                foreach (var a in method.Results)
                {
                    lines.Append($"{setup.NameOf(a.CategoryId)} · {(a.Positive ? "есть признаки" : "не выявлено")}");
                    if (a.Score != null) lines.Append($" · P (вероятность) {a.Score:0.000} / порог {a.Threshold:0.000} · {a.Model}");
                    lines.AppendLine();
                    foreach (var e in a.Evidence)
                        lines.AppendLine($"{e.RuleId} · ред. {e.Revision} · вхождений {e.Count}" +
                            (e.Offset < 0 ? " · SHA-256" : $" · позиция {e.Offset}\n«{e.Fragment}»"));
                }
            }
            if (detail.Diverges) lines.AppendLine("Методы указали разные категории.");
            foreach (string id in detail.PositiveIds.Where(detail.Agrees)) lines.AppendLine($"Согласие методов · {setup.NameOf(id)}");
            DetailText = lines.ToString().Trim();
            var previous = Category?.Id;
            Categories = setup.Rules.Categories.Where(c => detail.PositiveIds.Contains(c.Id)).ToArray();
            Category = Categories.FirstOrDefault(c => c.Id == previous) ?? Categories.FirstOrDefault();
            ShowDecision();
            Notify();
        }
        catch (Exception ex) { if (request == _selection && !_disposed) DetailText = Explain(ex); }
    }

    partial void OnCategoryChanged(Category? value) => ShowDecision();
    private void ShowDecision()
    {
        var record = _detail?.Reviews.FirstOrDefault(x => x.CategoryId == Category?.Id);
        Verdict = (int)(record?.Verdict ?? Review.Pending);
        Comment = record?.Comment ?? "";
        DecisionTime = record == null ? "" : $"Сохранено {record.Time.ToLocalTime():dd.MM.yyyy HH:mm:ss}";
        Notify();
    }

    [RelayCommand] private async Task Decide()
    {
        if (!CanReview) return;
        var folder = Location!.Directory;
        var study = _data!.InvestigationId;
        long run = _run, item = _detail!.ItemId;
        var decision = new Decision(Category!.Id, (Review)Verdict, Comment.Trim(), DateTimeOffset.UtcNow);
        Saving = true; Notify();
        try
        {
            await Task.Run(() => _analysis.Review(folder, study, run, item, decision));
            await LoadDetail(++_selection);
            Message = "Решение специалиста сохранено.";
        }
        catch (Exception ex) { Message = Explain(ex); }
        finally { Saving = false; Notify(); }
    }

    [RelayCommand] private void OpenOriginal()
    {
        try
        {
            if (_detail != null && Location != null) _folders.Open(_reader.OriginalDirectory(Location.Directory, _detail.Input.File));
        }
        catch { Message = "Папка оригинала недоступна."; }
    }

    [RelayCommand] private async Task Export()
    {
        if (!CanSave || Location == null) return;
        string folder = Location.Directory, study = _data!.InvestigationId;
        long run = _run;
        Saving = true; Notify();
        try
        {
            string? destination = null;
            if (CustomDestination)
            {
                destination = await _folders.PickAsync(folder, "Папка отчёта Word");
                if (destination == null) return;
            }
            var ct = _stop.Token;
            Message = "Формирование отчёта…";
            var file = await Task.Run(() => _analysis.Export(folder, study, run, destination, ct), ct);
            Message = $"Отчёт сохранён · {file}";
        }
        catch (Exception ex) { Message = Explain(ex); }
        finally { Saving = false; Notify(); }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _archives.InvestigationChanged -= ArchiveChanged;
        _timer.Tick -= Tick;
        SetActive(false);
        _stop.Cancel();
    }

    public Task StopAsync()
    {
        Dispose();
        return Task.WhenAll(_worker, StartCommand.ExecutionTask ?? Task.CompletedTask,
            DecideCommand.ExecutionTask ?? Task.CompletedTask, ExportCommand.ExecutionTask ?? Task.CompletedTask);
    }
}
