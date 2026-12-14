using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using WirelessSecurityAnalyzer.App.Services;
using WirelessSecurityAnalyzer.Core.Acquisition;
using WirelessSecurityAnalyzer.Core.Content;
using WirelessSecurityAnalyzer.Core.NetworkAudit;

namespace WirelessSecurityAnalyzer.App.ViewModels;

public sealed partial class MaterialChoice(Material material, Action changed) : ViewModelBase
{
    public Material Item { get; } = material;
    public string Size => Item.Size is { } size ? $"{size:N0} Б" : "неизвестен";
    [ObservableProperty] private bool _chosen;
    partial void OnChosenChanged(bool value) => changed();
}

public sealed record ArchiveRow(StoredMaterial File)
{
    public string Name => File.Name;
    public string Source => $"{File.Protocol}, {File.Address}:{File.Port}";
    public string State => File.Status switch
    {
        "Saved" => "Сохранён", "Missing" => "Нет файла", "Changed" => "Изменён",
        "Cancelled" => "Отменено", "Interrupted" => "Прервано", _ => "Ошибка"
    };
    public string Preparation => !File.Available ? "Нет оригинала" : File.Preparation switch
    {
        PreparationState.Ready => "Текст готов", PreparationState.Image => "Изображение",
        PreparationState.Disabled => "Отключена", PreparationState.Empty => "Нет текста",
        PreparationState.Protected => "Защищён", PreparationState.Unsupported => "Нет обработчика",
        PreparationState.Cancelled or PreparationState.Pending => "Прервана", PreparationState.Partial => "Частично",
        _ => "Ошибка"
    };
    public string Description => string.Join("\n", new[]
    {
        File.RemotePath, File.RelativePath, Time("Получен", File.Acquired), Time("Изменён", File.Modified),
        File.Size is long size ? $"{size:N0} Б, {File.MediaType}" : File.MediaType,
        File.Hash.Length == 0 ? "" : $"SHA-256 {File.Hash}", File.Problem, File.PreparationMessage
    }.Where(s => s.Length > 0));

    private static string Time(string title, string date) => DateTimeOffset.TryParse(date, out var value)
        ? $"{title} {value.ToLocalTime():dd.MM.yyyy HH:mm:ss}" : "";
}

public sealed partial class InvestigationViewModel : ViewModelBase
{
    private readonly IResourceAcquisitionService _acquisition;
    private readonly IInvestigationReader _reader;
    private readonly IUserFolderService _folders;
    private readonly Func<HttpPage, ResourceSelection>? _selectPage;
    private ResourceSelection? _source;
    private CancellationTokenSource? _operation;
    private CancellationTokenSource? _preview;
    private Task _previewTask = Task.CompletedTask;
    private const int PageLength = 20000;
    private string _text = "";
    private int _offset;

    public InvestigationViewModel(IResourceAcquisitionService acquisition, IInvestigationReader reader, IUserFolderService folders,
        ResourceSelection? source, IReadOnlyList<HttpPage>? pages = null, Func<HttpPage, ResourceSelection>? selectPage = null)
    {
        _acquisition = acquisition;
        _reader = reader;
        _folders = folders;
        _root = acquisition.DefaultRoot;
        _selectPage = selectPage;
        Pages = pages ?? [];
        if (Pages.Count > 0) Page = Pages[0];
        else if (source != null) SetSource(source);
        else _selecting = false;
    }

    public IReadOnlyList<HttpPage> Pages { get; }
    public bool HasPages => Pages.Count > 0;
    public string SourceName => _source == null ? "" : $"{_source.Protocol}, {_source.Endpoint.Address}:{_source.Endpoint.Port}, " +
        (_source.Protocol == "HTTP" ? "Страница и опубликованные ссылки" :
            _source.Protocol == "FTP" ? _source.Root.TrimEnd('/') + "/" + string.Join('/', _source.Folders) :
            _source.Root + (_source.Folders.Count == 0 ? "" : "\\" + string.Join('\\', _source.Folders)));
    public IReadOnlyList<MaterialChoice> Choices { get; private set; } = [];
    public IReadOnlyList<ArchiveRow> Rows { get; private set; } = [];
    public bool HasDirectory => DirectoryPath.Length > 0;
    public bool HasSelection => Selected?.File.Available == true;
    public bool CanStart => !Busy && Selecting && Confirmed && Choices.Any(c => c.Chosen);
    public string Volume
    {
        get
        {
            var selected = Choices.Where(c => c.Chosen).ToArray();
            int unknown = selected.Count(c => c.Item.Size == null);
            var total = selected.Sum(c => (decimal)(c.Item.Size ?? 0));
            var caption = $"Выбрано {selected.Length} из {Choices.Count}";
            if (selected.Length == 0) return caption;
            if (unknown == selected.Length) return caption + ", размер неизвестен";
            return caption + $", {total:N0} Б" + (unknown == 0 ? "" : $", без указания размера {unknown}");
        }
    }

    [ObservableProperty] private HttpPage? _page;
    [ObservableProperty] private string _root;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasDirectory))] private string _directoryPath = "";
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanStart))] private bool _selecting = true;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanStart))] private bool _busy;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanStart))] private bool _confirmed;
    [ObservableProperty] private bool _prepare = true;
    [ObservableProperty] private string _message = "";
    [ObservableProperty] private string _summary = "";
    [ObservableProperty] private string _header = "";
    [ObservableProperty] private double _percent;
    [ObservableProperty] private bool _checking;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasSelection))] private ArchiveRow? _selected;
    [ObservableProperty] private string _previewText = "";
    [ObservableProperty] private string _format = "";
    [ObservableProperty] private bool _loadingText;
    public bool HasPrevious => _offset > 0;
    public bool HasNext => _offset + PageLength < _text.Length;
    public bool HasMore => HasPrevious || HasNext;

    partial void OnPageChanged(HttpPage? value)
    {
        if (value != null && _selectPage != null) SetSource(_selectPage(value));
    }

    private void SetSource(ResourceSelection source)
    {
        _source = source;
        Choices = source.Items.Select(i => new MaterialChoice(i, ChoiceChanged)).ToArray();
        OnPropertyChanged(nameof(Choices));
        OnPropertyChanged(nameof(SourceName));
        ChoiceChanged();
    }

    private void ChoiceChanged()
    {
        Confirmed = false;
        OnPropertyChanged(nameof(Volume));
        OnPropertyChanged(nameof(CanStart));
    }

    [RelayCommand]
    private async Task ChooseRootAsync()
    {
        try
        {
            var picked = await _folders.PickAsync(Root, "Куда сохранить исследование");
            if (picked == null) return;
            Root = picked;
            Confirmed = false;
            Message = "";
        }
        catch (Exception) { Message = "Не удалось выбрать локальную папку."; }
    }

    [RelayCommand]
    private async Task StartAsync()
    {
        if (_source == null || !CanStart) return;
        var selected = Choices.Where(c => c.Chosen).Select(c => c.Item).ToArray();
        Busy = true;
        Message = "Подготовка выгрузки…";
        using var cancel = new CancellationTokenSource();
        _operation = cancel;
        try
        {
            var progress = new Progress<TransferProgress>(p =>
            {
                if (_operation == cancel && !Checking && !cancel.IsCancellationRequested) Report(p);
            });
            var result = await _acquisition.SaveAsync(_source, selected, Root, Prepare, progress, cancel.Token);
            Report(result);
            if (result.Directory == null) return;
            DirectoryPath = result.Directory;
            Selecting = false;
            Checking = true;
            if (!cancel.IsCancellationRequested) await LoadAsync(cancel.Token);
            else Header = "Для просмотра сохранённых материалов нажмите «Обновить список».";
        }
        catch (OperationCanceledException) { Message = "Операция остановлена. Завершённые файлы сохранены."; }
        catch (Exception) { Message = "Не удалось завершить операцию. Проверьте доступ к каталогу исследования."; }
        finally { _operation = null; Busy = Checking = Confirmed = false; }
    }

    private void Report(TransferProgress result)
    {
        Message = result.Status;
        Summary = $"Сохранено {result.Saved}, уже в архиве {result.Reused}, ошибок {result.Errors}, " +
                  (result.PreparationIssues > 0 ? $"без полной подготовки {result.PreparationIssues}, " : "") +
            $"получено {result.Bytes:N0} Б";
        Percent = 100d * result.Processed / result.Total;
    }

    public Task OpenAsync(string directory)
    {
        DirectoryPath = directory;
        return ReloadCommand.ExecuteAsync(null);
    }

    [RelayCommand]
    private async Task ReloadAsync()
    {
        if (Busy || !HasDirectory) return;
        using var cancel = new CancellationTokenSource();
        _operation = cancel;
        Busy = Checking = true;
        try { await LoadAsync(cancel.Token); }
        catch (OperationCanceledException) { Header = "Проверка остановлена."; }
        finally { _operation = null; Busy = Checking = false; }
    }

    private async Task LoadAsync(CancellationToken token)
    {
        Selected = null;
        Rows = [];
        OnPropertyChanged(nameof(Rows));
        Header = "Проверка файлов по SHA-256…";
        try
        {
            var archive = await _reader.OpenAsync(DirectoryPath, token);
            Rows = archive.Materials.Select(item => new ArchiveRow(item)).ToArray();
            OnPropertyChanged(nameof(Rows));
            var issues = Rows.Count(x => !x.File.Available);
            Header = $"{archive.Name}, {AnalysisLabels.Fields(archive.Network)}, материалов {Rows.Count}" +
                (archive.State switch { "Running" => ", запись прервана", "Partial" => ", есть неполные результаты",
                    "Cancelled" => ", выгрузка остановлена", _ => "" }) +
                (issues > 0 ? $", недоступно {issues}" : "") +
                (archive.Unfinished > 0 ? $", незавершённых файлов {archive.Unfinished}" : "") +
                (archive.Untracked > 0 ? $", файлов вне базы {archive.Untracked}" : "");
            Selected = Rows.FirstOrDefault();
        }
        catch (OperationCanceledException) { Header = "Проверка остановлена."; }
        catch (Exception) { Header = "Не удалось прочитать исследование. Проверьте наличие investigation.db и доступ к накопителю."; }
    }

    partial void OnSelectedChanged(ArchiveRow? value)
    {
        _preview?.Cancel();
        _text = Format = "";
        ShowText(0);
        LoadingText = false;
        if (value?.File.Available == true) _previewTask = ReadPreviewAsync(value);
    }

    private async Task ReadPreviewAsync(ArchiveRow row)
    {
        using var cancel = new CancellationTokenSource();
        _preview = cancel;
        LoadingText = true;
        try
        {
            var input = await _reader.ReadAsync(DirectoryPath, row.File.Id, cancel.Token);
            if (cancel.IsCancellationRequested || row != Selected) return;
            _text = input.Resource.Available ? input.Text : "";
            Format = input.Resource.Available ? string.Join(", ", new[] { input.Method, AnalysisLabels.Fields(input.Format) }.Where(x => x.Length > 0))
                : input.Resource.Problem;
            ShowText(0);
        }
        catch (OperationCanceledException) { }
        catch (Exception) { if (!cancel.IsCancellationRequested) Format = "Не удалось прочитать сохранённый текст."; }
        finally { if (_preview == cancel) { _preview = null; LoadingText = false; } }
    }

    private void ShowText(int offset)
    {
        _offset = Math.Max(0, offset);
        PreviewText = _text.Substring(_offset, Math.Min(_text.Length - _offset, PageLength));
        OnPropertyChanged(nameof(HasPrevious));
        OnPropertyChanged(nameof(HasNext));
        OnPropertyChanged(nameof(HasMore));
    }

    [RelayCommand] private void PreviousText() { if (HasPrevious) ShowText(_offset - PageLength); }
    [RelayCommand] private void NextText() { if (HasNext) ShowText(_offset + PageLength); }
    [RelayCommand] private void OpenFolder() => OpenLocation(null);
    [RelayCommand] private void Locate() { if (HasSelection) OpenLocation(Selected?.File); }

    private void OpenLocation(StoredMaterial? file)
    {
        try { _folders.Open(_reader.OriginalDirectory(DirectoryPath, file)); }
        catch (Exception) { Message = "Папка недоступна. Проверьте подключение накопителя."; }
    }

    [RelayCommand]
    public void Stop()
    {
        _preview?.Cancel();
        _operation?.Cancel();
        if (Busy) Message = "Остановка…";
    }

    public async Task StopAsync()
    {
        Stop();
        await Task.WhenAll(_previewTask, StartCommand.ExecutionTask ?? Task.CompletedTask, ReloadCommand.ExecutionTask ?? Task.CompletedTask);
    }
}
