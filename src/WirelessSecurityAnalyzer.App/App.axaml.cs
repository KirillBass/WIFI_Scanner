using WirelessSecurityAnalyzer.Core.Content;
using WirelessSecurityAnalyzer.Infrastructure.Windows.Content;
using WirelessSecurityAnalyzer.Core.Acquisition;
using WirelessSecurityAnalyzer.Infrastructure.Windows.Acquisition;
using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Threading;
using Microsoft.Extensions.DependencyInjection;
using Serilog;
using WirelessSecurityAnalyzer.App.ViewModels;
using WirelessSecurityAnalyzer.App.Views;
using WirelessSecurityAnalyzer.App.Services;
using WirelessSecurityAnalyzer.Core.Interfaces;
using WirelessSecurityAnalyzer.Core.Analysis.Channels;
using WirelessSecurityAnalyzer.Core.Models;
using WirelessSecurityAnalyzer.Infrastructure.Windows.Services;
using WirelessSecurityAnalyzer.Infrastructure.Windows.Wifi;
using WirelessSecurityAnalyzer.Core.Network;
using WirelessSecurityAnalyzer.Infrastructure.Windows.Network;
using WirelessSecurityAnalyzer.Infrastructure.Windows.Network.Identity;
using WirelessSecurityAnalyzer.Core.NetworkAudit;
using WirelessSecurityAnalyzer.Infrastructure.Windows.NetworkAudit;

namespace WirelessSecurityAnalyzer.App;

public partial class App : Application
{
    private ServiceProvider? _services;
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var services = new ServiceCollection();
            ApplyAppearance();
            Program.LoggingSettings.PreferencesChanged += OnPreferencesChanged;
            services.AddSingleton<ILogger>(Log.Logger);
            services.AddSingleton(Program.LoggingSettings);
            services.AddSingleton<IUserFolderService, UserFolderService>();
            services.AddSingleton<WifiOperationCoordinator>();
            services.AddSingleton<INetworkSessionService, NetworkSessionService>();
            services.AddSingleton<NetworkSessionViewModel>();
            services.AddSingleton<WifiProfileBuilder>();
            services.AddSingleton(new WifiConnectionOptions());
            services.AddSingleton<IWifiConnectionBackend, NativeWifiConnectionBackend>();
            services.AddSingleton<IWifiConnectionService, WindowsWifiConnectionService>();
            services.AddSingleton<WindowsWifiScanner>();
            services.AddSingleton<WifiScanService>(p => new WifiScanService(p.GetRequiredService<WindowsWifiScanner>(), Log.Logger));
            services.AddSingleton<IWifiScanner>(p => p.GetRequiredService<WifiScanService>());
            services.AddSingleton<IWifiScanState>(p => p.GetRequiredService<WifiScanService>());
            services.AddSingleton<IWifiAdapterService>(p => p.GetRequiredService<WindowsWifiScanner>());
            services.AddSingleton<IWifiMonitorService, WifiMonitorService>();
            services.AddSingleton(new ChannelAnalysisOptions());
            services.AddSingleton<IChannelOverlapModel, ChannelOverlapCalculator>();
            services.AddSingleton<IChannelCandidateProvider, WifiChannelCatalog>();
            services.AddSingleton<IChannelAnalyzer, ChannelAnalyzer>();
            services.AddSingleton(new DeviceDiscoveryOptions { ResolveHostnames = false });
            services.AddSingleton(new DeviceIdentityOptions());
            services.AddSingleton<DeviceIdentityCache>();
            services.AddSingleton<MacVendorResolver>();
            services.AddSingleton<IIdentityDatagramClient, IdentityDatagramClient>();
            services.AddSingleton<IUpnpDescriptionClient, UpnpDescriptionClient>();
            services.AddSingleton<IDeviceNameResolver, LocalComputerNameResolver>();
            services.AddSingleton<IDeviceNameResolver, ReverseDnsNameResolver>();
            services.AddSingleton<IDeviceNameResolver, MdnsUnicastNameResolver>();
            services.AddSingleton<IDeviceNameResolver, NetBiosNameResolver>();
            services.AddSingleton<IDeviceNameResolver, LlmnrNameResolver>();
            services.AddSingleton<INetworkIdentityResolver, MdnsNameResolver>();
            services.AddSingleton<INetworkIdentityResolver, SsdpDeviceResolver>();
            services.AddSingleton<IDeviceIdentityResolver, DeviceIdentityResolver>();
            services.AddSingleton<ILocalNetworkService, WindowsLocalNetworkService>();
            services.AddSingleton<INeighborTableReader, WindowsNeighborTableReader>();
            services.AddSingleton<IHostProbe, PingHostProbe>();
            services.AddSingleton<IHostnameResolver, HostnameResolver>();
            services.AddSingleton<IDeviceDiscoveryService, WindowsDeviceDiscoveryService>();
            services.AddSingleton<IDeviceMonitorService, DeviceMonitorService>();
            services.AddSingleton(new NetworkAuditOptions());
            services.AddSingleton<IPortScanner, TcpConnectPortScanner>();
            services.AddSingleton<ILocalTcpPortProvider, LocalTcpPortProvider>();
            services.AddSingleton<IServiceDetector, SshServiceDetector>();
            services.AddSingleton<IServiceDetector, FtpServiceDetector>();
            services.AddSingleton<IServiceDetector, GenericBannerServiceDetector>();
            services.AddSingleton<IServiceDetector, HttpServiceDetector>();
            services.AddSingleton<IServiceDetector, HttpsServiceDetector>();
            services.AddSingleton<IServiceDetector, RdpServiceDetector>();
            services.AddSingleton<IServiceDetector, SmbServiceDetector>();
            services.AddSingleton<IServiceDetectionEngine, ServiceDetectionEngine>();
            services.AddSingleton(new HttpSiteDiscoveryOptions());
            services.AddSingleton<IHttpSiteHostResolver, HttpSiteHostResolver>();
            services.AddSingleton<HttpSiteDiscovery>();
            services.AddSingleton<IHttpSiteDiscovery>(p => p.GetRequiredService<HttpSiteDiscovery>());
            services.AddSingleton<SmbCatalogReader>();
            services.AddSingleton<IResourceCatalogReader>(p => p.GetRequiredService<SmbCatalogReader>());
            services.AddSingleton<ISmbShareEnumerator>(p => p.GetRequiredService<SmbCatalogReader>());
            services.AddSingleton<FtpCatalogReader>();
            services.AddSingleton<IResourceCatalogReader>(p => p.GetRequiredService<FtpCatalogReader>());
            services.AddSingleton<IResourceTransfer>(p => p.GetRequiredService<FtpCatalogReader>());
            services.AddSingleton<IResourceTransfer>(p => p.GetRequiredService<SmbCatalogReader>());
            services.AddSingleton<IResourceTransfer>(p => p.GetRequiredService<HttpSiteDiscovery>());
            services.AddSingleton<IInvestigationReader, InvestigationReader>();
            services.AddTransient<IInvestigationDatabase, InvestigationDatabase>();
            services.AddSingleton<ISignatureLibrary, SignatureLibrary>();
            services.AddSingleton<IContentAnalysis, ContentAnalysisService>();
            services.AddSingleton<ContentAnalysisViewModel>();
            services.AddSingleton<DatabaseViewModel>();
            services.AddSingleton<InvestigationDialogs>();
            services.AddSingleton<IContentPreparation>(_ => new LocalDocumentWorker(Environment.ProcessPath!,
                Path.GetFileNameWithoutExtension(Environment.ProcessPath) == "dotnet" ? typeof(Program).Assembly.Location : null));
            services.AddSingleton<IResourceAcquisitionService, ResourceAcquisitionService>();
            services.AddSingleton<INetworkAuditService, NetworkAuditService>();
            services.AddSingleton<ISystemSettingsService, WindowsSystemSettingsService>();
            services.AddSingleton<AccessPointsViewModel>();
            services.AddSingleton<ChannelsViewModel>();
            services.AddSingleton<SignalViewModel>();
            services.AddSingleton<DevicesViewModel>();
            services.AddSingleton<SettingsViewModel>();
            services.AddSingleton<MainWindowViewModel>();
            services.AddSingleton<NetworkAuditViewModel>();
            _services = services.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true });
            var viewModel = _services.GetRequiredService<MainWindowViewModel>();
            desktop.MainWindow = new MainWindow { DataContext = viewModel };
            desktop.Exit += (_, _) =>
            {
                viewModel.Stop();
                Program.LoggingSettings.PreferencesChanged -= OnPreferencesChanged;
                _services.Dispose();
                Log.Information("Application exit");
            };
        }
        base.OnFrameworkInitializationCompleted();
    }

    private void OnPreferencesChanged(object? sender, EventArgs e)
    {
        if (Dispatcher.UIThread.CheckAccess()) ApplyAppearance();
        else Dispatcher.UIThread.Post(ApplyAppearance);
    }
    private void ApplyAppearance()
    {
        var compact = Program.LoggingSettings.UserPreferences.CompactRows;
        Resources["TableRowHeight"] = compact ? 26d : 32d;
        Resources["TableCellPadding"] = new Thickness(6, compact ? 1 : 3);
    }
}
