using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;

namespace Community.PowerToys.Run.Plugin.IPWhois
{
    public sealed class LookupException(string message) : Exception(message);

    public sealed record LookupResult(string Query, string? Ip, string Network, string Place, string ReportUrl)
    {
        public string Title => Ip != null && Ip != Query ? $"{Query} → {Ip}" : Query;
    }

    /// <summary>Talks to the IPWHOIS.net lookup API and turns its answer into short lines.</summary>
    public static class Lookup
    {
        public const string Endpoint = "https://ipwhois.net/api/ext/v1/lookup.php";
        public const string Version = "1.0.0";

        private static readonly HttpClient Http = new(new HttpClientHandler { AllowAutoRedirect = false })
        {
            Timeout = TimeSpan.FromSeconds(6),
        };

        private static readonly Regex HostRe = new(@"^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$", RegexOptions.Compiled);
        private static readonly Regex V4Re = new(@"^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$", RegexOptions.Compiled);

        /// <summary>IP, hostname or URL to a bare host, or "" when it is none of these.</summary>
        public static string Clean(string? input)
        {
            var q = (input ?? string.Empty).Trim().ToLowerInvariant();
            if (Regex.IsMatch(q, @"^[a-z][a-z0-9+.-]*://"))
            {
                q = Uri.TryCreate(q, UriKind.Absolute, out var u) ? u.Host : string.Empty;
            }

            q = q.Trim('[', ']', ' ');
            if (IsIp(q, out var ip))
            {
                return ip!.ToString();
            }

            q = Regex.Replace(q, @":\d{1,5}$", string.Empty).TrimEnd('.');
            return q.Length <= 253 && HostRe.IsMatch(q) ? q : string.Empty;
        }

        public static bool IsIp(string s, out IPAddress? ip)
        {
            ip = null;
            if (string.IsNullOrEmpty(s))
            {
                return false;
            }

            if (s.Contains(':'))
            {
                return IPAddress.TryParse(s, out ip) && ip.AddressFamily == AddressFamily.InterNetworkV6;
            }

            return V4Re.IsMatch(s) && IPAddress.TryParse(s, out ip);
        }

        /// <summary>True for addresses that mean something on the public internet.</summary>
        public static bool IsPublic(IPAddress ip)
        {
            var b = ip.GetAddressBytes();
            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                return !(b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] >= 224
                    || (b[0] == 100 && b[1] >= 64 && b[1] < 128)
                    || (b[0] == 169 && b[1] == 254)
                    || (b[0] == 172 && b[1] >= 16 && b[1] < 32)
                    || (b[0] == 192 && b[1] == 0 && (b[2] == 0 || b[2] == 2))
                    || (b[0] == 192 && b[1] == 168)
                    || (b[0] == 198 && (b[1] == 18 || b[1] == 19))
                    || (b[0] == 198 && b[1] == 51 && b[2] == 100)
                    || (b[0] == 203 && b[1] == 0 && b[2] == 113));
            }

            if (ip.IsIPv4MappedToIPv6)
            {
                return IsPublic(ip.MapToIPv4());
            }

            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8)
            {
                return false;
            }

            return (b[0] & 0xe0) == 0x20;
        }

        public static string ReportUrl(string q)
        {
            if (IsIp(q, out var ip))
            {
                return (ip!.AddressFamily == AddressFamily.InterNetwork ? "https://ipwhois.net/ipv4/" : "https://ipwhois.net/ipv6/") + ip;
            }

            return "https://ipwhois.net/domain/" + Uri.EscapeDataString(q);
        }

        public static LookupResult Host(string query, string apiKey, CancellationToken ct)
        {
            using var doc = Call(string.Empty, query, apiKey, ct);
            var root = doc.RootElement;
            if (!root.TryGetProperty("host", out var host) || host.ValueKind != JsonValueKind.Object)
            {
                throw new LookupException("The lookup service did not answer.");
            }

            if (host.TryGetProperty("error", out var err) && err.ValueKind == JsonValueKind.Object)
            {
                throw new LookupException(Str(err, "message") ?? "No result.");
            }

            var server = host.TryGetProperty("server", out var s) ? s : default;
            bool? listed = host.TryGetProperty("blacklist", out var bl) && bl.ValueKind == JsonValueKind.Object
                && bl.TryGetProperty("listed", out var l) && (l.ValueKind == JsonValueKind.True || l.ValueKind == JsonValueKind.False)
                ? l.GetBoolean() : null;
            return Describe(query, server, listed, Str(host, "report_url"));
        }

        public static LookupResult Self(string apiKey, CancellationToken ct)
        {
            using var doc = Call("?self=1", null, apiKey, ct);
            if (!doc.RootElement.TryGetProperty("self", out var self) || Str(self, "ip") is not { } ip)
            {
                throw new LookupException("Could not find your IP address. Try again in a moment.");
            }

            var r = Describe(ip, self, null, null);
            return r with { Query = "Your IP: " + ip };
        }

        public static LookupResult Describe(string query, JsonElement s, bool? listed, string? reportUrl)
        {
            var hasServer = s.ValueKind == JsonValueKind.Object;
            string? Get(string k) => hasServer ? Str(s, k) : null;
            var network = string.Join(" · ", new[] { Get("isp"), Get("asn") is { } a ? "AS" + a : null, Cap(Get("type")) }.Where(x => !string.IsNullOrEmpty(x)));
            var place = string.Join(", ", new[] { Get("city"), Get("region"), Get("country") }.Where(x => !string.IsNullOrEmpty(x)).Distinct());
            if (listed != null)
            {
                place += (place.Length > 0 ? " · " : string.Empty) + (listed.Value ? "On the IPWHOIS.net blacklist" : "Not blacklisted");
            }

            return new LookupResult(query, Get("ip"), network.Length > 0 ? network : "No data", place, reportUrl ?? Get("report_url") ?? ReportUrl(query));
        }

        private static JsonDocument Call(string query, string? host, string apiKey, CancellationToken ct)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, Endpoint + query);
            req.Headers.TryAddWithoutValidation("User-Agent", "IPWHOIS.net PowerToys Run plugin/" + Version);
            req.Headers.TryAddWithoutValidation("Accept", "application/json");
            if (host != null)
            {
                req.Headers.TryAddWithoutValidation("X-Lookup-Host", host);
            }

            if (!string.IsNullOrWhiteSpace(apiKey))
            {
                req.Headers.TryAddWithoutValidation("X-API-Key", apiKey.Trim());
            }

            HttpResponseMessage res;
            string text;
            try
            {
                res = Http.Send(req, ct);
                using var reader = new System.IO.StreamReader(res.Content.ReadAsStream(ct));
                text = reader.ReadToEnd();
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                throw new LookupException("The lookup timed out.");
            }
            catch (HttpRequestException)
            {
                throw new LookupException("Could not reach ipwhois.net.");
            }

            if ((int)res.StatusCode == 429)
            {
                throw new LookupException("The free daily lookups are used up. They reset tomorrow, or add an API key in the plugin settings.");
            }

            JsonDocument? doc = null;
            try
            {
                doc = JsonDocument.Parse(text);
            }
            catch (JsonException)
            {
            }

            if (doc == null || !res.IsSuccessStatusCode || !doc.RootElement.TryGetProperty("success", out var ok) || ok.ValueKind != JsonValueKind.True)
            {
                var msg = doc != null && doc.RootElement.TryGetProperty("error", out var e) && e.ValueKind == JsonValueKind.Object ? Str(e, "message") : null;
                doc?.Dispose();
                throw new LookupException(msg ?? "The lookup service did not answer.");
            }

            return doc;
        }

        private static string? Str(JsonElement e, string k)
        {
            if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(k, out var v))
            {
                return null;
            }

            var s = v.ValueKind switch
            {
                JsonValueKind.String => v.GetString(),
                JsonValueKind.Number => v.GetRawText(),
                _ => null,
            };
            return string.IsNullOrWhiteSpace(s) ? null : s.Trim();
        }

        private static string? Cap(string? s) => string.IsNullOrEmpty(s) ? s : char.ToUpperInvariant(s[0]) + s[1..];
    }
}
