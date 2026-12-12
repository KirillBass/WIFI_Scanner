using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using WirelessSecurityAnalyzer.App.ViewModels;
using WirelessSecurityAnalyzer.App.Views;
using WirelessSecurityAnalyzer.Core.Acquisition;
using WirelessSecurityAnalyzer.Core.NetworkAudit;

namespace WirelessSecurityAnalyzer.App.Services;

public sealed class InvestigationDialogs(IResourceAcquisitionService acquisition, IInvestigationReader reader, IUserFolderService folders)
{
    private InvestigationViewModel? _current;

    public async Task ShowAsync(ResourceSelection? source = null, IReadOnlyList<HttpPage>? pages = null,
        Func<HttpPage, ResourceSelection>? selectPage = null)
    {
        if (_current != null || Application.Current?.ApplicationLifetime is not IClassicDesktopStyleApplicationLifetime
            { MainWindow: { } owner }) return;
        var vm = _current = new InvestigationViewModel(acquisition, reader, folders, source, pages, selectPage);
        try
        {
            var dialog = new InvestigationDialog { DataContext = vm };
            if (source == null && pages == null)
            {
                var directory = await folders.PickAsync(acquisition.DefaultRoot, "Открыть папку исследования с investigation.db");
                if (directory == null) return;
                dialog.Opened += async (_, _) => await vm.OpenAsync(directory);
            }
            await dialog.ShowDialog(owner);
        }
        finally { await vm.StopAsync(); _current = null; }
    }

    public Task StopAsync() => _current?.StopAsync() ?? Task.CompletedTask;
}
