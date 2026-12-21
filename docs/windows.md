# Running on Windows as a service

Run as services, Tor and openTIcollect start with Windows, keep running when
you sign out, and restart by themselves if they stop. Without this,
collection quietly stops at the next reboot:
- Telegram and the dark web need Tor.
- Nothing else is reading while the console is closed.

[Back to the README](../README.md)

Every command below runs in a terminal opened with **Run as administrator**.

## 1. Tor (needed for the dark web, and for Telegram where t.me is blocked)

1. Download the **Tor Expert Bundle** for Windows from
   [torproject.org/download/tor](https://www.torproject.org/download/tor/)
   and unpack it to `C:\Tor`, so that `C:\Tor\tor\tor.exe` exists.
2. Create `C:\Tor\torrc` with:

   ```
   SocksPort 127.0.0.1:9050
   DataDirectory C:\Tor\data
   ```

3. Register and start it as the `tor` service:

   ```powershell
   C:\Tor\tor\tor.exe --service install -options -f C:\Tor\torrc
   ```

   Tor confirms that the service was installed and started. If the `tor`
   service stops right away, its reason is in Event Viewer under
   *Windows Logs → Application*. Usually the service account cannot write
   to `C:\Tor\data`; give it write access, or point `DataDirectory` at a
   folder it can write to, then run `sc start tor`.

## 2. openTIcollect

1. Put `openticollect.exe` and your `.env` in one folder, for example
   `C:\openticollect`. The database is created in `data\` inside it.
2. In `.env`, point it at Tor:

   ```
   TOR_PROXY=socks5://127.0.0.1:9050
   TELEGRAM_PROXY=tor
   ```

   Use `TELEGRAM_PROXY=tor` only if `t.me` is blocked on your network.
3. From that folder, install it so that it starts after Tor:

   ```powershell
   cd C:\openticollect
   .\openticollect.exe service install -depends tor
   .\openticollect.exe service start
   ```

4. Open http://localhost:8080.

The service:
- starts automatically with Windows, after the `tor` service
- is restarted 10 seconds after it stops unexpectedly
- runs in the folder you installed it from (`-dir` to choose another)
- writes its log to `data\openticollect.log`, rotated at 10 MB with three
  old files kept; the **Logs** page shows the same log

Saving the **Settings** page restarts openTIcollect inside the running
service, as it does in a terminal.

## Checking on it

```powershell
.\openticollect.exe service status
```

Both services are listed in `services.msc` as **tor** and **openTIcollect**.

If Tor stops anyway, openTIcollect notices within a minute:
- Every page shows a *Collection stopped* banner.
- One message goes to your webhook or email, if you have set one up.
- One more message goes out when Tor answers again.

## IPv6 problems

Some networks hand out IPv6 addresses but drop IPv6 traffic. You see sources
failing with timeouts or `unexpected EOF`, for example ransomware.live or
RansomLook. Turn on **Connect over IPv4 only** on the Settings page
(`NETWORK_IPV4_ONLY=true`). This replaces turning IPv6 off in Windows, and
it travels with your configuration.

## Removing it

```powershell
.\openticollect.exe service uninstall
C:\Tor\tor\tor.exe --service remove
```

Your `.env` and the `data` folder are left in place.
