using System.Collections.ObjectModel;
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
    public string Signatures => CanMark ? Value.NeedsSign ? "Нет результата" : "Проверено" : AnalysisLabels.Fields(Value.Signatures);
    public string Ml => CanMark ? Value.NeedsMl ? "Нет результата" : "Проверено" : AnalysisLabels.Fields(Value.Ml);
    public string Categories => AnalysisLabels.Caption(Value.Categories);
    public string Status => AnalysisLabels.Fields(Value.Status);
    public bool CanMark => Value.ItemId == 0;
    [ObservableProperty] private bool _chosen = marked;
    partial void OnChosenChanged(bool value) => changed(this);
}

public sealed partial class ContentAnalysisViewModel : ViewModelBase, IDisposable
{
    private readonly IContentAnalysis _analysis;
    private readonly IInvestigationDatabase _watch;
    private readonly IResourceAcquisitionService _archives;
    private readonly IUserFolderService _folders;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(3) };
    private readonly HashSet<long> _marked = [];
    private readonly CancellationTokenSource _stop = new();
    private CancellationTokenSource? _work, _load;
    private DatabaseQuery _probe = new(DatabaseTable.Materials);
    private Task _worker = Task.CompletedTask, _reviewWrite = Task.CompletedTask;
    private Workspace? _data;
    private AnalysisSetup? _setup;
    private bool _batch;
    private string? _suggested;
    private bool _active, _updating, _queued, _reloadMethods, _disposed;
    private long _run;

    public ISignatureLibrary Library { get; }
    public AnalysisSetup? Setup => _setup;
    public ObservableCollection<DatabaseLocation> Locations { get; } = [];
    public ObservableCollection<ContentRow> Rows { get; } = [];
    public ObservableCollection<RunChoice> History { get; } = [];
    [ObservableProperty] private DatabaseLocation? _location;
    [ObservableProperty] private RunChoice? _historyItem;
    [ObservableProperty] private ContentRow? _selected;
    [ObservableProperty] private string _search = "", _methodStatus = "Проверка методов…", _message = "";
    [ObservableProperty] private string _webTitle = "WEB", _smbTitle = "SMB", _ftpTitle = "FTP", _info = "";
    [ObservableProperty] private bool _web = true, _smb = true, _ftp = true, _sign = true, _ml = true;
    [ObservableProperty] private int _total, _processed, _flagged, _errors;
    [ObservableProperty] private bool _running, _saving, _busy, _ready;
    [ObservableProperty] private bool _customDestination;
    public bool CanChange => !Running && !Saving;
    public bool Choosing => _run == 0;
    public bool CanConfigure => CanChange && Choosing;
    public bool CanFilter => CanConfigure && Ready && Location != null;
    public bool CanSelect => CanFilter && Rows.Count != 0;
    public bool? AllVisible => Rows.Count == 0 || !Rows.Any(x => x.Chosen) ? false :
        Rows.All(x => x.Chosen) ? true : null;
    public bool? AllSources => Web && Smb && Ftp ? true : !Web && !Smb && !Ftp ? false : null;
    public string SourcesTitle => AllSources switch
    {
        true => "Все источники",
        false => "Выберите источники",
        _ => string.Join(", ", new[] { "HTTP", "SMB", "FTP" }.Where(SelectedSource)
            .Select(x => x == "HTTP" ? "WEB" : x))
    };
    public string RunOptions
    {
        get
        {
            if (_data?.Parameters is not { } p || _data.Snapshot is not { } setup) return "";
            var parts = new List<string> { string.Join(" / ", p.Sources), p.Scope == Scope.Marked ?
                "отмеченные материалы" : AnalysisLabels.ScopeName(p.Scope) };
            if (p.Signatures) parts.Add($"сигнатуры (ред. {setup.Rules.Revision})");
            if (p.Ml) parts.Add("ML.NET " + string.Join(", ", setup.Models.Select(x => x.Version).Distinct()));
            return string.Join(", ", parts);
        }
    }
    public string HeaderInfo => Choosing ? MethodStatus : (Running ? "Идёт анализ" : "Сохранённый запуск") +
        (_data?.Parameters is { } p && _data.Snapshot is { } s &&
        (p.Ml && s.Models.Any(m => m.Demo) || p.Signatures && s.Rules.Active.Any(r => r.Demo))
        ? ", демонстрационные методы" : "");
    public bool CanStart => CanFilter && !_reloadMethods && Total > 0 && (Sign || Ml) && _setup != null &&
        (!Sign || _setup.CanSign) && (!Ml || _setup.CanPredict);
    public bool CanSave => CanChange && Ready && !Choosing && _data?.State is not (null or RunState.Running);
    public string Empty => Rows.Count != 0 ? "" : Busy ? "Чтение исследования…" : Location == null
        ? "Выберите папку исследования." : "Нет материалов для отображения.";
    public double Percent => Total > 0 ? 100.0 * Processed / Total : 0;

    public ContentAnalysisViewModel(IContentAnalysis analysis, IInvestigationDatabase watch, IResourceAcquisitionService archives,
        ISignatureLibrary library, IUserFolderService folders)
    {
        _analysis = analysis;
        _watch = watch;
        _archives = archives;
        Library = library;
        _folders = folders;
        _timer.Tick += Tick;
        archives.InvestigationChanged += ArchiveChanged;
    }

    private void Notify()
    {
        foreach (var name in new[] { nameof(RunOptions), nameof(HeaderInfo), nameof(CanChange), nameof(Choosing), nameof(CanConfigure), nameof(CanStart),
            nameof(CanSave), nameof(CanFilter), nameof(CanSelect), nameof(AllVisible), nameof(AllSources),
            nameof(SourcesTitle), nameof(Empty), nameof(Percent) })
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
        OnPropertyChanged(nameof(CanStart));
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
                        MethodStatus = $"Активных правил {_setup.Rules.Active.Count()} (ред. {_setup.Rules.Revision}" +
                            (_setup.Rules.Active.Any(x => x.Demo) ? ", есть демо)" : ")") +
                            $"     Моделей ML.NET {_setup.Models.Length}" + (_setup.Models.Any(x => x.Demo) ? " (есть учебные)" : "") +
                            (_setup.ModelIssues.Length > 0 ? ", неполный набор" : "");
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
    partial void OnWebChanged(bool value) { if (!_batch) Render(); }
    partial void OnSmbChanged(bool value) { if (!_batch) Render(); }
    partial void OnFtpChanged(bool value) { if (!_batch) Render(); }
    partial void OnSignChanged(bool value) => UpdateSelection();
    partial void OnMlChanged(bool value) => UpdateSelection();
    partial void OnSearchChanged(string value) => Render();

    [RelayCommand] private void ToggleSources()
    {
        if (!CanFilter) return;
        _batch = true;
        try { Web = Smb = Ftp = AllSources != true; }
        finally { _batch = false; }
        Render();
    }

    [RelayCommand] private void ToggleVisible()
    {
        if (!CanSelect) return;
        bool select = AllVisible != true;
        _batch = true;
        try { foreach (var row in Rows) row.Chosen = select; }
        finally { _batch = false; }
        UpdateSelection();
    }

    private bool SelectedSource(string source) => source switch
    {
        "HTTP" => Web, "SMB" => Smb, "FTP" => Ftp, _ => false
    };
    // Search only affects the visible rows. Source filters also constrain the frozen input.
    private IEnumerable<MaterialSummary> MarkedFiles() =>
        _data!.Files.Where(x => SelectedSource(x.Source) && _marked.Contains(x.ResourceId));

    private void Mark(ContentRow row)
    {
        if (!CanFilter || !row.CanMark) return;
        if (row.Chosen) _marked.Add(row.Value.ResourceId);
        else _marked.Remove(row.Value.ResourceId);
        if (!_batch) UpdateSelection();
    }

    private void UpdateSelection()
    {
        if (!Choosing || !Ready || Running || _data == null) return;
        Total = MarkedFiles().Count();
        int hidden = Total - Rows.Count(x => x.Chosen);
        var hint = AllSources == false ? "Выберите хотя бы один источник." :
            !Sign && !Ml ? "Выберите метод." :
            Sign && _setup?.CanSign != true ? "Включите правила или снимите флажок сигнатур." :
            Ml && _setup?.CanPredict != true ? "Подготовьте модели или снимите флажок ML.NET." :
            Total == 0 ? "Отметьте материалы для анализа." : "";
        Info = $"Показано {Rows.Count}. Выбрано для запуска {Total}" +
            (hidden > 0 ? $", из них скрыто поиском {hidden}" : "") + ". " + hint;
        Notify();
    }

    private void Render()
    {
        if (_data == null || _updating) return;
        var rows = Choosing ? _data.Files.Where(x => SelectedSource(x.Source)).ToArray() : _data.Results;
        if (!Running && !Choosing)
        {
            Total = rows.Length;
            Processed = rows.Count(x => x.State is not (Coverage.Pending or Coverage.Cancelled));
            Errors = rows.Count(x => x.State == Coverage.Error);
            Flagged = rows.Count(x => x.Flagged);
        }
        var known = Rows.ToDictionary(r => r.Value);
        var search = Search.Trim();
        var target = rows.OrderBy(x => x.Name, StringComparer.CurrentCultureIgnoreCase).ThenBy(x => x.ResourceId)
            .Select(x => known.GetValueOrDefault(x) ?? new ContentRow(x, Choosing && _marked.Contains(x.ResourceId), Mark))
            .Where(x => search.Length == 0 ||
                $"{x.Name} {x.Source} {x.Value.Source} {x.Categories} {x.Status} {x.Signatures} {x.Ml}"
                    .Contains(search, StringComparison.OrdinalIgnoreCase)).ToArray();
        long? keep = Selected?.Value.ResourceId;
        SynchronizeRows(Rows, target);
        Selected = Rows.FirstOrDefault(x => x.Value.ResourceId == keep) ?? Rows.FirstOrDefault();
        if (!Running && Ready)
        {
            if (Choosing) { UpdateSelection(); return; }
            Info = $"{AnalysisLabels.State(_data.State ?? RunState.Interrupted)}, показано {Rows.Count} из {Total}, " +
                $"неполных {rows.Count(x => x.State == Coverage.Partial)}, пропущено {rows.Count(x => x.State == Coverage.Skipped)}, " +
                $"не завершено {rows.Count(x => x.State is Coverage.Pending or Coverage.Cancelled)}.";
        }
        Notify();
    }

    [RelayCommand] private async Task Start()
    {
        if (!CanStart || _data == null || Location == null) return;
        var sources = new[] { "HTTP", "SMB", "FTP" }.Where(SelectedSource).ToArray();
        var ids = MarkedFiles().Select(x => x.ResourceId).ToArray();
        var choice = new Selection(Location.Directory, sources, Scope.Marked, ids,
            Sign, Ml, _setup!.RuleVersion, _setup.ModelVersion) { FixedIds = ids };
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
                Info = $"Запуск № {p.Run}, обработано {Processed} из {Total}";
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

    public async Task<ReviewViewModel?> OpenReviewAsync(ContentRow row)
    {
        if (!CanSave || !row.Value.Flagged || !Rows.Contains(row) ||
            _data?.Snapshot is not { } setup || Location == null) return null;
        var folder = Location.Directory;
        var study = _data.InvestigationId;
        long run = _run, item = row.Value.ItemId;
        try
        {
            var detail = await Task.Run(() => _analysis.Details(folder, run, item), _stop.Token);
            if (_disposed || !CanSave || run != _run || folder != Location?.Directory || study != _data?.InvestigationId)
                return null;
            var ids = detail.PositiveIds.ToHashSet();
            var categories = setup.Rules.Categories.Where(c => ids.Contains(c.Id)).ToArray();
            if (categories.Length == 0) return null;
            return new(categories, detail.Reviews, async decision =>
            {
                Saving = true;
                Notify();
                try
                {
                    _reviewWrite = Task.Run(() => _analysis.Review(folder, study, run, item, decision));
                    await _reviewWrite;
                    Message = "Решение специалиста сохранено.";
                }
                finally { _reviewWrite = Task.CompletedTask; Saving = false; Notify(); }
            });
        }
        catch (Exception ex) { if (!_disposed) Message = Explain(ex); return null; }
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
            Message = $"Отчёт сохранён в {file}";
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
        return Task.WhenAll(_worker, _reviewWrite, StartCommand.ExecutionTask ?? Task.CompletedTask,
            ExportCommand.ExecutionTask ?? Task.CompletedTask);
    }
}
