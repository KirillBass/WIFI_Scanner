# Wireless Security Analyzer

Для Windows x64. Установка .NET не требуется: среда выполнения включена в поставку.

Полностью распакуйте архив и запустите `WirelessSecurityAnalyzer.exe` в папке `win-x64`.
Можно перенести папку целиком, в том числе в путь с пробелами и русскими буквами.
Переносите папку целиком вместе с созданным при работе каталогом `Data`.

```text
win-x64/
  WirelessSecurityAnalyzer.exe   основной файл запуска
  runtime/                      приложение, .NET, Avalonia и библиотеки
  docs/
    README.md                   эта инструкция
    THIRD-PARTY.txt             лицензии дополнительных библиотек
    dependencies.json           состав, происхождение и SHA-256 файлов
```

В `runtime` сохранена штатная раскладка зависимостей .NET. EXE создан обычным
загрузчиком из .NET SDK и указывает на `runtime/WirelessSecurityAnalyzer.dll`.
Метаданные `.deps.json` и `.runtimeconfig.json`, нативные библиотеки и возможные
подпапки локализации находятся рядом с управляемым приложением. Не перемещайте
отдельные DLL и не запускайте служебные файлы из `runtime`.

Карта `dependencies.json` различает собственный код, UI, сеть, диагностику,
сторонние пакеты, компоненты .NET и служебные файлы по фактическому графу
зависимостей. Категории в карте логические: физическое соседство библиотек нужно
штатному загрузчику. Ресурсы Avalonia, шрифты и локальная OUI-база остаются
встроенными в сборки. Отладочные PDB в пользовательскую поставку не включаются.

## Работа с материалами

1. В «Устройствах» выберите сетевой интерфейс и выполните поиск устройств. Для подключения к Wi-Fi служит «Эфир». В «Сетевом аудите» запустите поиск серверов и выберите подтверждённую службу.
2. Для HTTP выберите сайт. Для SMB откройте общую папку, для FTP откройте каталог. Доступ определяется правами текущей или введённой учётной записи.
3. Нажмите **Выгрузить данные**. Для HTTP укажите страницу. Отметьте нужные материалы, проверьте известный объём и выберите локальную папку. Подготовку текста можно отключить. После подтверждения нажмите **Начать выгрузку**.
4. **Остановить** прерывает работу с сохранением завершённых файлов. В итоговой таблице доступны состояния, сведения об ошибках и извлечённый текст. Для ручной работы открывается только папка оригинала.
5. Чтобы посмотреть сохранённые результаты без сети, нажмите **Открыть исследование** вверху главного окна и выберите каталог с `investigation.db`. При открытии проверяются контрольные суммы. Для больших файлов это может занять время.
6. Чтобы просмотреть записи SQLite, откройте вкладку **База данных**. Выберите исследование из списка или укажите его папку. Поиск работает по всей выбранной таблице, а полные значения видны справа. Автообновление включено по умолчанию.

В каталоге `Data/Investigations` рядом с EXE создаётся отдельная папка для каждого аудита.
В ней находятся SQLite и `Originals` с подкаталогами HTTP, FTP и SMB. При смене места хранения весь комплект создаётся в указанной папке. Переносите базу и оригиналы вместе. Одинаковое содержимое по тому же адресу в одном исследовании используется повторно. Изменённые версии сохраняются отдельно.

Программа обрабатывает только отмеченные файлы текущего каталога или выбранной страницы. Обход вложенных папок, запуск содержимого, OCR и классификация не выполняются. Оригиналы и текст в базе не шифруются. Открывайте вручную только доверенные материалы. Для HTTP и обычного FTP шифрование канала отсутствует.

Настройки хранятся в `Data/settings.json`, журналы в `Data/Logs`. Для записи нужна доступная папка. Путь журналов можно изменить в «Настройках». Если запись невозможна, выводится предупреждение. При обновлении поставки сохраните каталог `Data`. Локальные исследования и настройки в ZIP не входят.

Для функций Wi-Fi нужны Windows, исправный адаптер и служба WLAN AutoConfig.
Доступность сетевых узлов и служб зависит от настроек сети.

Для разработчика: команда публикации из корня репозитория:

```text
dotnet publish src/WirelessSecurityAnalyzer.App -c Release -p:PublishProfile=WindowsX64
```

Она автоматически создаёт папку `publish/win-x64`, ZIP и файл SHA-256 рядом.
Повторная публикация заменяет предыдущий состав поставки. Обычные `dotnet build`
и Debug сохраняют стандартные каталоги и символы отладки. Параметр
`-p:WsaOrganizePublish=false -p:WsaCreateArchive=false` оставляет стандартную
плоскую публикацию для диагностики; используйте для неё отдельный каталог.

Single-file, trimming, AOT и ReadyToRun здесь не включены.

По умолчанию открывается вкладка «Устройства». Стартовую вкладку и параметры интерфейса можно изменить в «Настройках».

## FluentFTP (MIT)

Copyright (c) 2015 Robin Rodricks and FluentFTP Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
