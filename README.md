# Wi-Fi Local Viewer (Windows)

A local dashboard that shows your current Wi-Fi connection and lets you view the saved password of a profile **on your own PC**, using Windows' own `netsh` commands.

> A standalone `file:///index.html` page **cannot** read Wi-Fi data or passwords. Browsers are sandboxed from Windows networking. This project therefore uses a tiny Node.js helper that runs `netsh` and serves the dashboard on `http://localhost:5174`.

## What it runs

| Purpose | Command |
|---|---|
| Current connection | `netsh wlan show interfaces` |
| Saved profile list | `netsh wlan show profiles` |
| One profile's key | `netsh wlan show profile name="<profile>" key=clear` |

Windows decides what is allowed. Nothing is bypassed or decrypted by this tool. If Windows will not reveal a key, the dashboard says so.

## Requirements

- Windows 10 or 11 with a Wi-Fi adapter
- [Node.js](https://nodejs.org) 18 or newer (LTS recommended). No `npm install` is needed because there are no dependencies.

## Setup and run

1. Install Node.js from https://nodejs.org (accept the defaults), then reopen your terminal.
2. Check it works: open **PowerShell** and run
   ```powershell
   node --version
   ```
3. Put all four files in one folder, for example `C:\wifi-viewer`:
   `index.html` (HTML, CSS and JavaScript all in one file), `local-helper.js`, `package.json`, `README.md`.
4. Start the helper:
   ```powershell
   cd C:\wifi-viewer
   npm start
   ```
   (or `node local-helper.js`). Your browser opens `http://localhost:5174/`. If it does not, open that address yourself.
5. Keep the terminal window open while you use the dashboard. Press **Ctrl+C** to stop.

## Using it

1. **Dashboard** shows SSID, status, interface name, IPv4, signal and link details. It refreshes every 5 seconds.
2. Select **Scan Saved Wi-Fi** to list stored profiles.
3. Pick a profile, then **Show Password**.
4. The password stays as `••••••••` until you press the **eye** button. **Copy** copies it.

### Administrator permission

Profiles saved for all users usually need an elevated session before Windows reveals the key. If that happens the dashboard shows **Restart as administrator**. Approve the Windows UAC prompt and the helper restarts elevated, then the page reloads. If you decline, nothing changes.

You can also start it elevated yourself: right-click **PowerShell**, choose **Run as administrator**, then `cd C:\wifi-viewer` and `npm start`.

## Security design

- Listens on `127.0.0.1` only, never on your network.
- A random session token is generated every launch and embedded in the page it serves. API calls without it are rejected.
- `Host` and `Origin` headers are checked, which blocks other websites and DNS-rebinding attempts from talking to the helper.
- Strict Content-Security-Policy using a fresh nonce per request, so only the page's own inline code runs. No external scripts, fonts or requests.
- Passwords are fetched one profile at a time, only on a button press. There is no "dump all passwords" endpoint.
- Profile names are checked against the real saved list, and names with quotes, `%` or control characters are refused so nothing can be injected into a command.
- Passwords are never written to disk, logged, or placed in the source. The page clears the password from memory after 60 seconds and hides it when the tab is hidden.

## Troubleshooting

| Message | Meaning and fix |
|---|---|
| "Windows did not allow this key to be read..." | Use **Restart as administrator**. |
| "no stored security key" | Open network, so there is no password. |
| "no readable key ... enterprise" | The profile uses 802.1X, a certificate or a policy-protected key. Windows will not display it. |
| "No Wi-Fi interface information" | Wi-Fi adapter is off or missing, or the **WLAN AutoConfig** service is stopped. |
| Port in use | Run `$env:PORT=5175; npm start` in PowerShell. |
| Fields show "-" on a non-English Windows | The helper reads English `netsh` labels such as `SSID` and `Signal`. Localized Windows may need the labels in `shapeInterface()` and `getPassword()` adjusted. |
| Cannot reach helper | The terminal was closed. Run `npm start` again and reload. |

## Responsible use

Use this only on a PC and Wi-Fi profiles you own or administer.
