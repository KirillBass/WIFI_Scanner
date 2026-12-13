using System.Collections.ObjectModel;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using WirelessSecurityAnalyzer.App.Services;
using WirelessSecurityAnalyzer.Core.Acquisition;

namespace WirelessSecurityAnalyzer.App.ViewModels;

public sealed record DatabaseLocation(string Directory)
{
    public string Name => Path.GetFileName(Directory);
    public string PathToFile => Path.Combine(Directory, "investigation.db");
}

public sealed record DatabaseValue(DatabaseField Field, string Value);

public sealed class DatabaseRow(string key) : ViewModelBase
{
    public string Key { get; } = key;
    public string[] Cells { get; private set; } = [];

    public void Update(DatabaseRecord record)
    {
        static string Preview(string? text)
        {
            if (text == null) return "NULL";
            if (text.Length > 128) text = text[..(char.IsHighSurrogate(text[127]) ? 127 : 128)] + "…";
            return text.ReplaceLineEndings(" ").Replace('\t', ' ');
        }
        var values = record.Values.Select(Preview).ToArray();
        if (Cells.SequenceEqual(values)) return;
        Cells = values;
        OnPropertyChanged(nameof(Cells));
    }
}

public sealed partial class DatabaseViewModel : ViewModelBase, IDisposable
{
    private enum Request { None, Check, Details, Page, Reload }
    private readonly IInvestigationDatabase _database;
    private readonly IResourceAcquisitionService _acquisition;
    private readonly IUserFolderService _folders;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(3) };
    private static readonly StringComparer Paths = OperatingSystem.IsWindows()
        ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
    private CancellationTokenSource? _reading;
    private Request _pending, _current;
    private Task _worker = Task.CompletedTask;
    private bool _visible, _disposed, _applying;
    private long _page;
    private int _textOffset;
    private const int Chunk = 12000;
    private string? _text;
    private DatabaseRecord? _details;

    public DatabaseViewModel(IInvestigationDatabase database, IResourceAcquisitionService acquisition,
        IUserFolderService folders)
    {
        _database = database;
        _acquisition = acquisition;
        _folders = folders;
        _timer.Tick += Tick;
    }

    public ObservableCollection<DatabaseLocation> Locations { get; } = [];
    public ObservableCollection<DatabaseRow> Rows { get; } = [];
    [ObservableProperty] private IReadOnlyList<DatabaseTable> _tables = DatabaseTable.All;
    public IReadOnlyList<DatabaseField> SortFields => Table.Fields;
    [ObservableProperty] private DatabaseLocation? _location;
    [ObservableProperty] private DatabaseTable _table = DatabaseTable.Materials;
    [ObservableProperty] private string _investigationName = "";
    [ObservableProperty] private DatabaseRow? _selected;
    [ObservableProperty] private string _search = "";
    [ObservableProperty] private int _sortIndex;
    [ObservableProperty] private bool _descending = true;
    [ObservableProperty] private bool _autoRefresh = true;
    [ObservableProperty] private bool _busy;
    [ObservableProperty] private string _status = "";
    [ObservableProperty] private bool _warning;
    [ObservableProperty] private string _summary = "";
    [ObservableProperty] private string _lastUpdate = "";
    [ObservableProperty] private string _emptyText = "";
    [ObservableProperty] private bool _hasPrevious;
    [ObservableProperty] private bool _hasNext;
    [ObservableProperty] private IReadOnlyList<DatabaseValue> _fields = [];
    [ObservableProperty] private string _textPage = "";
    public string Direction => Descending ? "↓ По убыванию" : "↑ По возрастанию";
    public bool HasText => _text != null;
    public bool PreviousText => _textOffset > 0;
    public bool NextText => _textOffset + Chunk < (_text?.Length ?? 0);
    public bool MultipleParts => PreviousText || NextText;

    public void SetActive(bool visible)
    {
        if (_disposed || _visible == visible) return;
        _visible = visible;
        SetWatching();
        if (visible) Schedule(Request.Reload);
        else Cancel();
    }

    private void SetWatching()
    {
        _timer.Stop();
        _acquisition.InvestigationChanged -= OnWritten;
        if (!_visible || !AutoRefresh) return;
        _acquisition.InvestigationChanged += OnWritten;
        _timer.Start();
    }

    private void OnWritten(object? sender, string directory) => Dispatcher.UIThread.Post(() =>
    {
        if (_visible && AutoRefresh && (Location == null || Paths.Equals(directory, Location.Directory) ||
            Paths.Equals(Path.GetDirectoryName(directory), _acquisition.DefaultRoot)))
            Schedule(Request.Reload);
    });

    private void Tick(object? sender, EventArgs e)
    {
        if (!Busy && AutoRefresh) Schedule(Request.Check);
    }

    partial void OnAutoRefreshChanged(bool value)
    {
        SetWatching();
        if (value) Schedule(Request.Reload);
        else
        {
            if (_current == Request.Check) _reading?.Cancel();
            if (!Busy) _database.Close();
            if (!Warning && LastUpdate.Length > 0) Status = "Автообновление выключено";
        }
    }

    partial void OnLocationChanged(DatabaseLocation? value)
    {
        InvestigationName = "";
        if (!DatabaseTable.All.Contains(Table)) Table = DatabaseTable.Materials;
        Tables = DatabaseTable.All;
        ResetSnapshot();
        if (!_applying) Schedule(Request.Page);
    }

    partial void OnTableChanged(DatabaseTable value)
    {
        _applying = true;
        OnPropertyChanged(nameof(SortFields));
        SortIndex = 0;
        Descending = true;
        Search = "";
        ResetSnapshot();
        _applying = false;
        Schedule(Request.Page);
    }

    private void ResetSnapshot()
    {
        _page = 0;
        Selected = null;
        ShowDetails(null);
        Rows.Clear();
        LastUpdate = Summary = EmptyText = "";
        HasPrevious = HasNext = Warning = false;
        Status = "Чтение базы…";
    }

    partial void OnSelectedChanged(DatabaseRow? value)
    {
        if (_applying) return;
        ShowDetails(null);
        if (value != null) Schedule(Request.Details);
    }

    partial void OnSearchChanged(string value)
    {
        if (_applying) return;
        _page = 0;
        Schedule(Request.Page);
    }

    partial void OnSortIndexChanged(int value)
    {
        if (!_applying && value >= 0) Schedule(Request.Page);
    }

    partial void OnDescendingChanged(bool value)
    {
        OnPropertyChanged(nameof(Direction));
        if (!_applying) Schedule(Request.Page);
    }

    [RelayCommand] private void ReverseSort() => Descending = !Descending;
    [RelayCommand] private void Refresh() => Schedule(Request.Reload);
    [RelayCommand] private void PreviousPage() { if (HasPrevious) MovePage(-1); }
    [RelayCommand] private void NextPage() { if (HasNext) MovePage(1); }

    private void MovePage(int direction)
    {
        _page += direction;
        Selected = null;
        Schedule(Request.Page);
    }

    [RelayCommand]
    private async Task ChooseFolderAsync()
    {
        try
        {
            var picked = await _folders.PickAsync(_acquisition.DefaultRoot, "Выберите папку исследования с investigation.db");
            if (picked == null || !_visible) return;
            var folder = Path.TrimEndingDirectorySeparator(picked);
            var choice = Locations.FirstOrDefault(x => Paths.Equals(x.Directory, folder));
            if (choice == null) Locations.Add(choice = new(folder));
            if (Location == choice) Schedule(Request.Reload);
            else Location = choice;
        }
        catch (Exception) { Warn("Не удалось открыть окно выбора папки."); }
    }

    // One worker and one pending request. A newer selection invalidates an in-flight result,
    // even if the underlying file operation finishes after cancellation.
    private void Schedule(Request request)
    {
        if (!_visible || _disposed) return;
        if (request == Request.Details && (Busy || Warning || !AutoRefresh)) request = Request.Page;
        if (request > _pending) _pending = request;
        if (Busy) _reading?.Cancel();
        else _worker = ProcessAsync();
    }

    private void Cancel()
    {
        _pending = Request.None;
        _reading?.Cancel();
        if (!Busy) _database.Close();
    }

    private async Task ProcessAsync()
    {
        Busy = true;
        try
        {
            while (_pending != Request.None && _visible)
            {
                _current = _pending;
                _pending = Request.None;
                using var operation = new CancellationTokenSource();
                _reading = operation;
                try { await LoadAsync(_current, operation.Token); }
                catch (OperationCanceledException) when (operation.IsCancellationRequested) { }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    if (!operation.IsCancellationRequested)
                        Warn(ex is IOException ? ex.Message : "Не удалось получить записи из базы.");
                }
                finally
                {
                    _reading = null;
                    _current = Request.None;
                    if (!_visible || !AutoRefresh) _database.Close();
                }
            }
        }
        finally { Busy = false; }
    }

    private async Task LoadAsync(Request request, CancellationToken token)
    {
        if (request is Request.Reload or Request.Check || Location == null)
        {
            try
            {
                var paths = await _database.ListAsync(_acquisition.DefaultRoot, token);
                token.ThrowIfCancellationRequested();
                UpdateLocations(paths);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (Location == null) { Warn("Каталог исследований недоступен. Выберите папку вручную."); return; }
            }
        }
        if (Location == null)
        {
            _database.Close();
            Warning = false;
            EmptyText = Locations.Count == 0
                ? "Исследований пока нет. Откройте папку с investigation.db или сохраните материалы в «Сетевом аудите»."
                : "Выберите исследование в списке или откройте его папку.";
            Status = "База не выбрана";
            return;
        }
        var directory = Location.Directory;
        if (request == Request.Details && Selected != null)
        {
            var row = await _database.DetailsAsync(directory, Table, Selected.Key, token);
            token.ThrowIfCancellationRequested();
            if (row != null)
            {
                if (row.Key == Selected?.Key) ShowDetails(row);
                return;
            }
        }
        var sort = SortIndex >= 0 && SortIndex < Table.Fields.Count ? SortIndex : 0;
        var query = new DatabaseQuery(Table, Search?.Trim() ?? "", sort, Descending, _page, Selected?.Key);
        var page = await _database.ReadAsync(directory, query, request == Request.Check && !Warning, token);
        token.ThrowIfCancellationRequested();
        if (page != null) Apply(page);
    }

    private void UpdateLocations(IReadOnlyList<string> paths)
    {
        var existing = Locations.ToDictionary(x => x.Directory, Paths);
        var target = paths.Select(path => existing.Remove(path, out var item) ? item : new DatabaseLocation(path)).ToList();
        target.AddRange(existing.Values.Where(x =>
            x == Location || !Paths.Equals(Path.GetDirectoryName(x.Directory), _acquisition.DefaultRoot)));
        _applying = true;
        var current = Location;
        SynchronizeRows(Locations, target);
        Location = current ?? (Locations.Count == 1 ? Locations[0] : null);
        _applying = false;
    }

    private void Apply(DatabasePage page)
    {
        Tables = page.HasAnalysis ? DatabaseTable.WithAnalysis : DatabaseTable.All;
        InvestigationName = page.InvestigationName;
        _page = page.Page;
        var known = Rows.ToDictionary(r => r.Key);
        var target = page.Rows.Select(record =>
        {
            var row = known.GetValueOrDefault(record.Key) ?? new DatabaseRow(record.Key);
            row.Update(record);
            return row;
        }).ToArray();
        _applying = true;
        SynchronizeRows(Rows, target);
        Selected = Rows.FirstOrDefault(r => r.Key == page.Details?.Key);
        _applying = false;
        ShowDetails(page.Details);
        var start = page.Page * DatabaseQuery.PageSize;
        HasPrevious = page.Page > 0;
        HasNext = start + Rows.Count < page.Matches;
        Summary = (Rows.Count == 0 ? "Показано 0" : $"Показано {start + 1:N0}–{start + Rows.Count:N0}") +
            (page.Total == page.Matches ? "" : $" · найдено {page.Matches:N0}") + $" · всего {page.Total:N0}";
        LastUpdate = $"Обновлено {DateTime.Now:HH:mm:ss}";
        EmptyText = page.Total == 0 ? "В таблице пока нет записей." : page.Matches == 0 ? "По вашему запросу ничего не найдено." : "";
        Status = AutoRefresh ? "Данные актуальны" : "Автообновление выключено";
        Warning = false;
    }

    private void Warn(string message)
    {
        Warning = true;
        Status = LastUpdate.Length > 0 ? "Снимок устарел. " + message : message;
        if (Rows.Count == 0) EmptyText = Status;
    }

    private void ShowDetails(DatabaseRecord? record)
    {
        if (record != null && record.Key == _details?.Key && record.Values.SequenceEqual(_details.Values)) return;
        var same = record != null && record.Key == _details?.Key;
        _details = record;
        var fields = record == null ? [] : Table.Fields.Zip(record.Values,
            (field, value) => new DatabaseValue(field, value ?? "NULL")).ToArray();
        Fields = fields.Where(x => x.Field.Name != "Text").ToArray();
        _text = fields.FirstOrDefault(x => x.Field.Name == "Text")?.Value;
        OnPropertyChanged(nameof(HasText));
        SetTextOffset(same && _textOffset < _text?.Length ? _textOffset : 0);
    }

    [RelayCommand] private void BackText() => SetTextOffset(Math.Max(0, _textOffset - Chunk));
    [RelayCommand] private void ForwardText() { if (NextText) SetTextOffset(_textOffset + Chunk); }

    private void SetTextOffset(int offset)
    {
        _textOffset = offset;
        var text = _text ?? "";
        int Boundary(int index) => index >= text.Length ? text.Length :
            char.IsLowSurrogate(text[index]) && index > 0 ? index - 1 : index;
        TextPage = text[Boundary(offset)..Boundary(offset + Chunk)];
        OnPropertyChanged(nameof(PreviousText));
        OnPropertyChanged(nameof(NextText));
        OnPropertyChanged(nameof(MultipleParts));
    }

    public Task StopAsync() { Dispose(); return _worker; }
    public void Dispose()
    {
        if (_disposed) return;
        SetActive(false);
        _disposed = true;
        _timer.Tick -= Tick;
    }
}
