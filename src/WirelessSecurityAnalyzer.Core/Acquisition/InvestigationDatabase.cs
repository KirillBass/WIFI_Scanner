namespace WirelessSecurityAnalyzer.Core.Acquisition;

public sealed record DatabaseField(string Name, string Title);

// Only these immutable definitions can supply identifiers to the SQLite reader.
// The first field of each table is its stable primary key.
public sealed class DatabaseTable
{
    private DatabaseTable(string name, string title, params DatabaseField[] fields)
    {
        Name = name;
        Title = title;
        Fields = Array.AsReadOnly(fields);
    }

    public string Name { get; }
    public string Title { get; }
    public IReadOnlyList<DatabaseField> Fields { get; }
    public override string ToString() => $"{Title} · {Name}";

    public static IReadOnlyList<DatabaseTable> All { get; } = Array.AsReadOnly<DatabaseTable>(
    [
        new("Investigations", "Исследования",
            new("Id", "ID исследования"), new("Name", "Название"), new("State", "Состояние"),
            new("Network", "Сеть"), new("Created", "Создано"), new("Completed", "Завершено"),
            new("SessionId", "ID сессии")),
        new("ResourceSources", "Источники",
            new("Id", "ID"), new("Protocol", "Протокол"), new("Address", "IP-адрес"),
            new("Port", "Порт"), new("Server", "Сервер"), new("Root", "Корень ресурса"),
            new("InvestigationId", "ID исследования")),
        new("AcquiredResources", "Материалы",
            new("Id", "ID"), new("Name", "Имя"), new("Status", "Статус"), new("Size", "Размер, Б"),
            new("Kind", "Тип"), new("SourceId", "ID источника"), new("RemotePath", "Исходный путь"),
            new("RelativePath", "Путь в архиве"), new("Sha256", "SHA-256"), new("Acquired", "Получен"),
            new("Modified", "Изменён"), new("Created", "Создан"), new("Extension", "Расширение"),
            new("MediaType", "MIME-тип"), new("Charset", "Кодировка"), new("Error", "Ошибка"),
            new("RemoteKey", "Ключ ресурса")),
        new("ExtractedContents", "Содержимое",
            new("ResourceId", "ID материала"), new("State", "Состояние"), new("Format", "Формат"),
            new("Method", "Метод"), new("Text", "Текст"), new("Processed", "Обработан"),
            new("HandlerVersion", "Версия обработчика"), new("Message", "Сообщение"))
    ]);

    public static DatabaseTable Materials => All[2];
}

public sealed record DatabaseQuery(DatabaseTable Table, string Search = "", int SortIndex = 0,
    bool Descending = false, long Page = 0, string? SelectedKey = null)
{
    public const int PageSize = 50;
}

public sealed record DatabaseRecord(string Key, IReadOnlyList<string?> Values);
public sealed record DatabasePage(string InvestigationName, long Total, long Matches, long Page,
    IReadOnlyList<DatabaseRecord> Rows, DatabaseRecord? Details);

// One serial reader per database tab. No transaction is held between operations.
public interface IInvestigationDatabase : IDisposable
{
    Task<IReadOnlyList<string>> ListAsync(string root, CancellationToken token);
    // A null page means the last successful snapshot is still current.
    Task<DatabasePage?> ReadAsync(string directory, DatabaseQuery query, bool checkOnly, CancellationToken token);
    Task<DatabaseRecord?> DetailsAsync(string directory, DatabaseTable table, string key, CancellationToken token);
    void Close();
}
