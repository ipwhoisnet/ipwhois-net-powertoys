# IPWHOIS.net for PowerToys Run

Look up any IP address, domain or URL from PowerToys Run (Alt+Space) on Windows.

| Type | You get |
|---|---|
| `ip` | your own public IP address, provider and location |
| `ip 8.8.8.8` | network, AS number, network type, city, region, country and blacklist status |
| `ip example.com` | the same for the server the domain points to |
| `ip https://example.com/page` | URLs work too |

Enter opens the full report on ipwhois.net. Right-click or Ctrl+C copies the result, Ctrl+Shift+C copies only the IP address.

The plugin waits until you stop typing before it asks ipwhois.net, so a lookup is not sent for every key you press.

## Install

1. Download the zip for your Windows from [Releases](../../releases): `x64` for most PCs, `arm64` for Snapdragon laptops.
2. Close PowerToys.
3. Unzip it into `%LOCALAPPDATA%\Microsoft\PowerToys\PowerToys Run\Plugins\`, so you get a folder `...\Plugins\IPWhois`.
4. Start PowerToys again.

## Free to use

No sign-up: 200 lookups a day from your connection. A free API key from [ipwhois.net/account/api](https://ipwhois.net/account/api) raises it to 1,000. Add it in PowerToys Settings, PowerToys Run, IPWHOIS.net.

## Privacy

The plugin talks only to ipwhois.net and only for what you type after `ip`. Private and reserved addresses are recognised on your PC and never sent. Details: [privacy policy](https://ipwhois.net/privacy-policy).

## Building

.NET 9 SDK on Windows:

```
dotnet test Tests/Tests.csproj
dotnet build Community.PowerToys.Run.Plugin.IPWhois -c Release -p:Platform=x64
```

## License

MIT
