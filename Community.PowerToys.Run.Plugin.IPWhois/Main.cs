using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using ManagedCommon;
using Microsoft.PowerToys.Settings.UI.Library;
using Wox.Plugin;

namespace Community.PowerToys.Run.Plugin.IPWhois
{
    /// <summary>"ip" shows your own address, "ip 8.8.8.8" or "ip example.com" looks one up.</summary>
    public class Main : IPlugin, IDelayedExecutionPlugin, IContextMenu, ISettingProvider
    {
        public static string PluginID => "2EEC1C3DEA3E49DB910D994320757CFC";

        private const string ApiKeyOption = "ApiKey";

        private PluginInitContext? _context;
        private string _icon = "Images\\ipwhois.dark.png";
        private string _apiKey = string.Empty;

        public string Name => "IPWHOIS.net";

        public string Description => "Look up an IP address, domain or URL: network, ASN, location and blacklist status.";

        public IEnumerable<PluginAdditionalOption> AdditionalOptions =>
        [
            new PluginAdditionalOption
            {
                Key = ApiKeyOption,
                DisplayLabel = "API key (optional)",
                DisplayDescription = "Without a key you get 200 free lookups a day. A free key from ipwhois.net/account/api gives 1,000.",
                PluginOptionType = PluginAdditionalOption.AdditionalOptionType.Textbox,
                TextValue = _apiKey,
            },
        ];

        public void Init(PluginInitContext context)
        {
            _context = context;
            _context.API.ThemeChanged += (_, theme) => UpdateIcon(theme);
            UpdateIcon(_context.API.GetCurrentTheme());
        }

        public List<Result> Query(Query query) => Query(query, false);

        public List<Result> Query(Query query, bool delayedExecution)
        {
            var text = query.Search?.Trim() ?? string.Empty;
            if (!delayedExecution)
            {
                if (text.Length == 0)
                {
                    return [Hint("Your IP address", "Wait a moment, or type an IP address, a domain or a URL")];
                }

                return Lookup.Clean(text).Length == 0
                    ? [Hint("Type an IP address, a domain or a URL", "For example: ip 8.8.8.8 or ip example.com")]
                    : [];
            }

            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(7));
                if (text.Length == 0)
                {
                    var me = Lookup.Self(_apiKey, cts.Token);
                    return [Item(me.Query, me.Network + (me.Place.Length > 0 ? " · " + me.Place : string.Empty), me), ];
                }

                var q = Lookup.Clean(text);
                if (q.Length == 0)
                {
                    return [Hint("Type an IP address, a domain or a URL", "For example: ip 8.8.8.8 or ip example.com")];
                }

                if (Lookup.IsIp(q, out var ip) && !Lookup.IsPublic(ip!))
                {
                    return [Hint(q + " is a private or reserved address", "There is nothing public to look up.")];
                }

                var r = Lookup.Host(q, _apiKey, cts.Token);
                return
                [
                    Item(r.Title, r.Network, r, 100),
                    Item(r.Place.Length > 0 ? r.Place : "Open the full report", "Enter opens the full report on ipwhois.net", r, 90),
                ];
            }
            catch (LookupException e)
            {
                return [Hint("IPWHOIS.net", e.Message)];
            }
            catch (OperationCanceledException)
            {
                return [Hint("IPWHOIS.net", "The lookup timed out.")];
            }
        }

        public List<ContextMenuResult> LoadContextMenus(Result selectedResult)
        {
            if (selectedResult.ContextData is not LookupResult r)
            {
                return [];
            }

            var copy = r.Title + Environment.NewLine + r.Network + (r.Place.Length > 0 ? Environment.NewLine + r.Place : string.Empty);
            var menu = new List<ContextMenuResult>
            {
                new()
                {
                    PluginName = Name,
                    Title = "Copy result (Ctrl+C)",
                    FontFamily = "Segoe Fluent Icons,Segoe MDL2 Assets",
                    Glyph = "\xE8C8",
                    AcceleratorKey = Key.C,
                    AcceleratorModifiers = ModifierKeys.Control,
                    Action = _ => Copy(copy),
                },
            };
            if (r.Ip != null)
            {
                menu.Add(new()
                {
                    PluginName = Name,
                    Title = "Copy IP address (Ctrl+Shift+C)",
                    FontFamily = "Segoe Fluent Icons,Segoe MDL2 Assets",
                    Glyph = "\xF0E3",
                    AcceleratorKey = Key.C,
                    AcceleratorModifiers = ModifierKeys.Control | ModifierKeys.Shift,
                    Action = _ => Copy(r.Ip),
                });
            }

            return menu;
        }

        public Control CreateSettingPanel() => throw new NotImplementedException();

        public void UpdateSettings(PowerLauncherPluginSettings settings)
        {
            _apiKey = settings?.AdditionalOptions?.FirstOrDefault(x => x.Key == ApiKeyOption)?.TextValue?.Trim() ?? string.Empty;
        }

        private Result Hint(string title, string sub) => new()
        {
            Title = title,
            SubTitle = sub,
            IcoPath = _icon,
            Action = _ => false,
        };

        private Result Item(string title, string sub, LookupResult r, int score = 100) => new()
        {
            Title = title,
            SubTitle = sub,
            IcoPath = _icon,
            Score = score,
            ContextData = r,
            ToolTipData = new ToolTipData(r.Title, r.Network + Environment.NewLine + r.Place),
            Action = _ => Open(r.ReportUrl),
        };

        private static bool Open(string url)
        {
            if (!url.StartsWith("https://ipwhois.net/", StringComparison.Ordinal))
            {
                return false;
            }

            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
            return true;
        }

        private static bool Copy(string text)
        {
            try
            {
                Clipboard.SetText(text);
                return true;
            }
            catch (Exception)
            {
                return false;
            }
        }

        private void UpdateIcon(Theme theme)
        {
            _icon = theme is Theme.Light or Theme.HighContrastWhite ? "Images\\ipwhois.light.png" : "Images\\ipwhois.dark.png";
        }
    }
}
