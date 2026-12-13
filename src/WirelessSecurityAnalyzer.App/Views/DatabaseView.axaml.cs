using System.ComponentModel;
using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Avalonia.Data;
using Avalonia.Media;
using WirelessSecurityAnalyzer.App.ViewModels;

namespace WirelessSecurityAnalyzer.App.Views;

public partial class DatabaseView : UserControl
{
    private DatabaseViewModel? _model;

    public DatabaseView()
    {
        InitializeComponent();
        DataContextChanged += (_, _) => BindColumns();
        AttachedToVisualTree += (_, _) => BindColumns();
        DetachedFromVisualTree += (_, _) => Unsubscribe();
    }

    private void Unsubscribe()
    {
        if (_model != null) _model.PropertyChanged -= OnPropertyChanged;
        _model = null;
    }

    private void BindColumns()
    {
        if (DataContext == _model) return;
        Unsubscribe();
        if (DataContext is not DatabaseViewModel model) return;
        _model = model;
        model.PropertyChanged += OnPropertyChanged;
        BuildColumns();
    }

    private void OnPropertyChanged(object? sender, PropertyChangedEventArgs args)
    {
        if (args.PropertyName == nameof(DatabaseViewModel.Table)) BuildColumns();
    }

    private void BuildColumns()
    {
        Records.Columns.Clear();
        foreach (var field in _model!.Table.Fields)
        {
            var index = Records.Columns.Count;
            var width = field.Name switch
            {
                "Id" when field.Title == "ID" => 62,
                "Port" => 66,
                "Size" or "Format" or "Kind" or "Protocol" => 102,
                "State" or "Status" or "SourceId" or "ResourceId" => 120,
                "Name" or "Text" or "RemotePath" or "RelativePath" or "Root" => 218,
                _ => 170
            };
            Records.Columns.Add(new TableViewColumn
            {
                Header = field.Title,
                Width = new GridLength(width),
                CellTemplate = new FuncDataTemplate<DatabaseRow>((_, _) =>
                {
                    var cell = new TextBlock { TextTrimming = TextTrimming.CharacterEllipsis };
                    cell.Bind(TextBlock.TextProperty, new ReflectionBinding($"Cells[{index}]"));
                    return cell;
                }, supportsRecycling: true)
            });
        }
    }
}
