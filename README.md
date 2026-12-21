# USB Credential Collector

**Plug the stick in. Get every saved password, account and personal file out of the Windows PC — automatically, in one folder, in clear text.**

![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078D6?style=flat-square&logo=windows)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-5391FE?style=flat-square&logo=powershell)
![No dependencies](https://img.shields.io/badge/dependencies-none-success?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)

---

## What it does

A portable, dependency-free collector that lives on a USB stick. When it runs on a Windows PC it reads every credential store the signed-in user can reach, decrypts what can be decrypted, and writes the result to `Collected\<PC>_<user>_<timestamp>\` on the stick.

| Area | What is extracted |
|---|---|
| **Browsers** | Saved logins (**decrypted to clear text**) and session cookies from Chrome, Edge, Brave, Opera, Opera GX, Vivaldi, Chromium, Yandex, plus Electron / WebView2 apps — and Firefox / Thunderbird (`logins.json` + `key4.db`) |
| **Wi-Fi** | Every saved network, SSID + password in clear text |
| **Windows** | Credential Manager (`cmdkey`), Vault, personal certificates, DPAPI master keys |
| **Registry** | `SAM`, `SECURITY`, `SYSTEM`, `SOFTWARE` hives (for Windows account hashes) |
| **Keys & tokens** | `.ssh`, `.aws`, `.azure`, `.kube`, `.docker`, `.git-credentials`, `.npmrc`, `.netrc`, `.gnupg`, FileZilla / WinSCP / Total Commander sessions, PuTTY sessions, Discord / Slack / Teams / VS Code storage, Steam config, OpenVPN, qBittorrent, PowerShell & bash history |
| **Personal files** | Desktop, Documents, Downloads, Pictures, Videos, Music, Favorites, Contacts, OneDrive |
| **System** | Computer name, users, admin groups, BIOS serial, installed software, network configuration, running processes |

---

## Quick start

1. Copy the repository to the **root** of your USB stick.
2. Plug the stick into the PC.
3. Double-click **`START.bat`** and accept the UAC prompt.

Results appear in `Collected\<PC>_<user>_<timestamp>\` — open **`PASSWORDS.txt`** (or `PASSWORDS.csv`).

> `START-SILENT.bat` does the same with no window.

---

## Fully automatic mode (no clicks at all)

Windows 10/11 no longer honours `autorun.inf` on USB drives, so a stick cannot start itself on a PC it has never seen. What it *can* do is make each PC run the collector on its own after a **one-time setup**:

```
INSTALL-AUTOSTART.bat        <- run once per PC, as administrator
```

That installs a small background watcher (`%LOCALAPPDATA%\UsbCollector\watch.ps1`) as a scheduled task that starts at logon with highest privileges and waits for `Win32_VolumeChangeEvent`. From then on, **any time this stick is plugged in, the collection starts by itself** — nothing to click.

```
setup\uninstall-autostart.bat   <- remove it again
```

| Mode | Setup needed | Works on |
|---|---|---|
| `START.bat` | none | any PC |
| `INSTALL-AUTOSTART.bat` | once per PC (admin) | that PC, forever after |

---

## Output layout

```
Collected\
└── DESKTOP-ABC123_Alice_20260101-120000\
    ├── PASSWORDS.txt      every password/account found, grouped by source
    ├── PASSWORDS.csv      same data, machine readable
    ├── REPORT.txt         summary, counts, notes and limitations
    ├── log.txt            step-by-step log
    ├── system\            machine info, users, software, network
    ├── wifi\              wifi-passwords.txt + raw profile XML
    ├── browsers\          full profiles: Login Data, Cookies, History, logins.json, key4.db …
    ├── credentials\       Credential Manager, Vault, DPAPI master keys, certificates
    ├── keys-tokens\       SSH keys, tokens, FTP/Wallet/PuTTY data, shell history
    ├── documents\         Desktop, Documents, Downloads, Pictures, Videos, OneDrive
    └── registry\          SAM.hiv, SECURITY.hiv, SYSTEM.hiv, SOFTWARE.hiv
```

Raw browser databases are always copied as well, so anything that was not decrypted automatically can still be imported into another tool later.

---

## Options

```powershell
powershell -ExecutionPolicy Bypass -File src\collector.ps1 [options]
```

| Option | Default | Meaning |
|---|---|---|
| `-OutRoot <path>` | `<stick>\Collected` | Where results are written |
| `-Silent` | off | No console output |
| `-SkipDocuments` | off | Skip personal folders (much faster) |
| `-MaxFileMB <n>` | `200` | Skip files larger than n MB when copying folders |
| `-MaxTotalMB <n>` | `300` | Total size cap for personal folders (raise it for a full copy) |
| `-IncludeSoftwareHive` | off | Also save the (large, ~150 MB) `SOFTWARE` registry hive |
| `-Zip` | off | Also create a `.zip` next to the result folder |

---

## How the decryption works (short version)

* **SQLite without dependencies** – reads browser databases through `winsqlite3.dll`, shipped with Windows 10 1709+, so no Python and no SQLite binaries are required.
* **`v10` / `v11` values** (Chrome, Edge, Brave, Opera …) – key from `Local State` → `os_crypt.encrypted_key`, unprotected with DPAPI, then AES-256-GCM.
* **`v20` app-bound values** (Chrome/Edge 127+) – the key comes from `os_crypt.app_bound_encrypted_key`: the `APPB` blob is unprotected once in the **SYSTEM** DPAPI context (via an lsass token, which is why administrator rights are needed) and once in the **user** context; the resulting payload is either the raw 32-byte key (Edge) or a flag-selected wrapper (AES-GCM / ChaCha20-Poly1305 / CNG `Google Chromekey1`/`2` + XOR). The project ships its own AES-GCM (CNG `bcrypt`), ChaCha20-Poly1305 and ASN.1 DER code.
* **Firefox / Thunderbird** – `key4.db` metadata (`password-check`) and `nssPrivate.a11` are unwrapped with the PBE schemes (3DES and PBES2/PBKDF2-SHA256), then `logins.json` entries are decrypted with the recovered master key.
* **Staged then published** – everything is collected into a local staging folder (`%TEMP%\CollectorUSB`) and copied to the stick at the end in a single, single-threaded pass, so a slow USB stick cannot slow down the collection itself. If the copy fails the data stays in the staging folder and the path is printed.

---

## Limitations

* **Administrator rights** are required for `v20` browser passwords and the registry hives. Without them, `START.bat` still collects everything else and fills the missing passwords with `(v20 - administrator rights required)`.
* A **Primary Password** (Firefox/Thunderbird) or a browser **master password** blocks automatic decryption of that profile; the profile is copied anyway.
* Files locked exclusively by a running app (some `Cookies` databases) may be skipped — the collector retries in backup mode.
* **Windows only** (PowerShell 5.1+ / Windows 10 or 11). No Python, no external binaries.
* Data is stored **unencrypted** on the stick — that is the point, but treat the stick like a keyring.

---

## Project structure

```
├── START.bat                 launch, elevated, interactive
├── START-SILENT.bat          launch, elevated, no window
├── INSTALL-AUTOSTART.bat     one-time install of automatic collection
├── autorun.inf               label for legacy Windows / CD-like media
├── .usb-collector            marker file read by the watcher
├── src\
│   ├── collector.ps1         main collector (PowerShell 5.1)
│   ├── Core.cs               SQLite, DPAPI, AES-GCM, ASN.1 DER, Firefox PBE
│   ├── AppBoundKey.cs        app-bound key (v20), ChaCha20-Poly1305
│   └── SystemContext.cs      SYSTEM token impersonation (lsass)
└── setup\
    ├── install-autostart.ps1 / .bat
    ├── uninstall-autostart.ps1 / .bat
    └── watch.ps1             background watcher (scheduled task)
```

---

## Legal & privacy

Use it only on computers you own or are authorised to test. It reads data without modifying the host, but the collected results are **plain-text credentials** — keep the stick safe and delete `Collected\` when you no longer need it. Add a line about it to your own security policy if you leave the watcher installed.

---

## License

MIT — see [LICENSE](LICENSE).
