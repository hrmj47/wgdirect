# WGDirect · WireGuard split tunneling for Windows

[فارسی](README.fa.md) · [Download for Windows x64](https://github.com/hrmj47/wgdirect/releases/latest)

Keep the official WireGuard tunnel connected while selected domains, IP addresses, and subnets use your regular Wi-Fi or Ethernet connection. WGDirect manages the Windows routes for you and offers English and Persian interfaces.

![WGDirect demo showing destination rules and recovery controls using sample data](docs/media/wgdirect-demo.gif)

**Start here** · [Download the Windows installer](https://github.com/hrmj47/wgdirect/releases/latest) · [Set up and verify your first direct route](docs/split-tunneling-windows.md)

## Set up

1. Install the [official WireGuard client](https://www.wireguard.com/install/) on Windows 10 or 11 x64. Import your own profile and activate exactly one full tunnel.
2. Download and double-click **WGDirect-Setup-x64.exe**. Approve the Windows administrator prompt.
3. Select the language, check the detected tunnel, and optionally enter one destination per line. Choose a DNS resolver, refresh interval, and whether to run the monitor at startup. Select **Install**.
4. Open **WireGuard Direct Manager** from your desktop. Use **Destinations** to add, filter, enable, disable, remove, and test entries. Use **Settings** to change the resolver or startup options, view the log, or restore your original tunnel.

Setup starts with an empty destination list. WireGuard and a working user-owned profile are required. The program uses Windows PowerShell 5.1, WPF, and Windows networking APIs. Each setup or GUI session runs under Windows administrator approval.

## Import and export destinations

- Use **Export all** for the full destination list, including entries hidden by search. Select rows with Ctrl or Shift and use **Export selected** for a subset.
- Use **Import routes** to open a WGDirect JSON export or a UTF-8 `.txt` file with one destination per line. Text entries start enabled and lines beginning with `#` are ignored. The preview lets you import all rows or pick individual ones. Import merges by destination and updates the enabled state of matching entries.
- JSON exports preserve enabled states, wildcard and subnet rules, and an entered URL's scheme and port. URL paths and query strings are discarded when adding a route. The file contains destination rules only.
- Static routes reconcile on import. With automatic startup enabled, the monitor resolves new exact domains in the background. **Quick DNS refresh** checks up to 16 enabled domains that are due. **Refresh all DNS** requests resolution for the full exact-domain list.

```powershell
wgdirect export "C:\Users\YourName\Desktop\routes.json"
wgdirect import "C:\Users\YourName\Desktop\routes.json"
```

## Community subscriptions

In **Community**, choose categories and save. The monitor downloads selected sources and refreshes them daily. If a download fails, it keeps the last valid copy. **Refresh saved sources** requests an immediate refresh. Enter a hostname or HTTP(S) URL to check the enabled lists.

- The Geosite source supplies Iranian domains, finance, government and education, commerce, and media. WGDirect uses domain suffix and exact host rules. [V2Fly domain-list-community](https://github.com/v2fly/domain-list-community/tree/master/data)
- The hosted category uses the direct list of other domains hosted in Iran. [Iran Hosted Domains](https://github.com/bootmortis/iran-hosted-domains)
- The monitor adds routes when it sees matching Windows DNS responses. An application can start its first connection before the route is ready. An independent resolver may bypass Windows DNS observation.

Use `wgdirect community` for status or `wgdirect community-refresh` to refresh. Use `wgdirect community-set "regional,finance,public,commerce,media,hosted"` to select categories or pass `none` to disable subscriptions.

## Recovery

Open **Recovery** to check the monitor and last DNS refresh. **Recover monitor** starts a new monitoring session and checks the current routes. **Force DNS refresh** checks the full exact-domain list. **Reset DNS and routes** clears WGDirect's cached addresses and rebuilds routes from your saved rules. The corresponding commands are `wgdirect recover`, `wgdirect refresh`, and `wgdirect reset-dns`.

## Routing behavior

- Add a hostname, URL, IPv4 or IPv6 address, CIDR subnet, or wildcard such as `*.example.net`. A wildcard matches one or more levels below its suffix. Add the apex `example.net` separately if needed.
- Enable the background monitor for wildcard routes. WGDirect learns IPs from successful requests handled by the Windows DNS Client. Routes appear after lookup and learned IPs expire after ten minutes unless observed again. A first connection can precede the route. Applications using an independent DNS resolver may require an exact hostname or IP entry.
- IP routing is shared by applications. If several names resolve to the same IP, all traffic routed to that address uses the same path. The test button checks the selected route and performs the relevant TCP probe.
- A direct route needs a compatible physical route. Privately routed subnets need an existing physical subnet or a verified next hop. Direct IPv6 requires usable physical IPv6 connectivity and corresponding WireGuard defaults.
- Installing against a supported full tunnel can reconnect WireGuard and split its default routes. This disables the client's strict kill switch. If WireGuard disconnects, Windows can send ordinary traffic through the physical network. [WireGuard routing and firewall notes](https://git.zx2c4.com/wireguard-windows/about/docs/netquirk.md)
- WGDirect keeps an encrypted backup of the original WireGuard profile under protected `%ProgramData%\WGDirect\backups`. Use **Restore original tunnel** in Settings to restore it. To remove WGDirect, run `Uninstall.ps1` from the installed directory in Windows PowerShell as administrator. The uninstall retains the original backup and logs.

## Build and verify

Run the following in Windows PowerShell from the source folder.

```powershell
.\Build-Package.ps1
.\Test-MonitorLock.ps1
.\Test-WildcardDns.ps1
.\Test-RouteList.ps1
powershell.exe -NoProfile -STA -File .\Desktop.ps1 -SmokeTest
powershell.exe -NoProfile -STA -File .\Desktop.ps1 -Setup -SmokeTest
```

The standalone installer, ZIP, and SHA-256 checksums are written to `dist`. The GUI smoke checks use sample entries. To test extraction and both wizard screens from the standalone installer, run `.\dist\WGDirect-Setup-x64.exe --self-test`. The command line is also available as `wgdirect`, including `status`, `list`, `add`, `remove`, `on`, `off`, `refresh`, and `restore`.

Released under the [MIT License](LICENSE).
