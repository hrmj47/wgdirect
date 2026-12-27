# How to send selected domains outside WireGuard on Windows

[فارسی](split-tunneling-windows.fa.md) · [Download WGDirect for Windows x64](https://github.com/hrmj47/wgdirect/releases/latest)

Use WGDirect when a specific website needs to see your normal internet connection while the rest of your traffic goes through an active WireGuard full tunnel. A typical example is a local service that works on your regular connection but fails when the tunnel is on.

## Set up your first direct destination

1. On Windows 10 or 11 x64, activate your full tunnel in the official WireGuard client. Install WGDirect and select the detected tunnel. Setup can briefly reconnect WireGuard.
2. Open **WireGuard Direct Manager** from the desktop. In **Destinations**, add the exact hostname you intend to use. For example, a rule for `example.com` covers that hostname. If you also need subdomains such as `app.example.com`, add `*.example.com` separately. Replace these examples with your actual destination.
3. Confirm the destination is enabled and direct routing is on. Exact domains are resolved when added. Wildcard rules begin learning when Windows DNS sees a matching lookup, so open the intended subdomain before testing it.
4. Select the destination and choose **Test selected**. Read the interface and route result for each resolved address. You can also use the terminal.

```powershell
wgdirect test example.com
```

For an independent Windows check, compare one address printed by the test with a destination that should use your tunnel. Use your actual target's address in the first command.

```powershell
Find-NetRoute -RemoteIPAddress 192.0.2.42
Find-NetRoute -RemoteIPAddress 9.9.9.9
```

`192.0.2.42` is a documentation example. In a typical setup, the selected site's address uses Wi-Fi or Ethernet, while the control destination uses the WireGuard adapter. An effective route doesn't guarantee the remote site is accepting connections.

## After a Wi-Fi or Ethernet change

Open [**Recovery**](../README.md#recovery) to check the monitor and the last DNS refresh. Use **Recover monitor** when monitoring has stalled or **Force DNS refresh** when an exact domain's addresses have changed. If cached results remain stale, **Reset DNS and routes** clears WGDirect's address cache and rebuilds its managed routes from your saved rules.

## Routing and DNS limits

- WGDirect manages IP routes. If several websites share one IP, enabling a direct route for it can affect traffic to the other sites at the same address.
- Wildcard and community rules rely on Windows DNS observations. An application with its own resolver can require an exact hostname or IP rule. The first connection can also start before a wildcard route is ready.
- Setup can split WireGuard's default routes, which disables its strict kill switch. If WireGuard disconnects, Windows can fall back to the physical network. You can restore the original profile from **Settings**. [WireGuard routing and firewall notes](https://git.zx2c4.com/wireguard-windows/about/docs/netquirk.md)

If a route doesn't switch after reconnecting, include your WGDirect version, the type of network change, and the effective interface in a [bug report](https://github.com/hrmj47/wgdirect/issues/new). Remove tunnel keys and any private addresses before sharing logs.
