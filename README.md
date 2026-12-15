# Sentinel

Personal device diagnostics + cybersecurity for **PC and Android**.
**Monitor. Diagnose. Protect. Guide.**

Sentinel shows what is connected (USB name/maker/type/condition,
Bluetooth, Wi-Fi), checks device and phone health, scans files and
APKs, measures real transfer speed for transfers it performs, and —
when something fails — tells you **what is wrong and how to fix it**,
step by step.

Design by Keneni: soft light background, white and black cards, large
rounded corners, black pill navigation, thin line charts, big % number,
and an animated 3D ring/sphere that reacts to scanning, transfers and
alerts. Same design on PC (left sidebar) and phone (bottom navigation).

> **Honest limits:** Sentinel is not a full antivirus and does not
> replace Windows Defender or Google Play Protect. Values the OS does
> not expose show as **"Not available"** — Sentinel never invents
> measurements. Transfer speed is measured only for Sentinel's own
> transfers; Explorer/MTP copy speed is not exposed by the OS. The
> security number is *checks passed X/Y (Z%)*, with unavailable checks
> excluded and listed — never a fake "100% secure".

## Run on PC

```bash
python3 desktop/sentinel.py
```

Open the localhost address it prints (default `http://127.0.0.1:8765`).
Python 3 standard library only — nothing to install, $0.
Best on Linux (CachyOS: USB via `/sys` + `lsblk`, Bluetooth via
`bluetoothctl`, Wi-Fi via `nmcli`/`iw`). Windows fallbacks are included
where the standard library allows; anything unavailable says so.

## Android

Install **`Sentinel100.apk`** (v1.0.0, debug-signed) on your phone:
download it, delete any older copy first, tap the file, allow install
from your browser/files app if Android asks. The file name must end
with only `.apk` — if it saved as `.apk.txt`, rename it.

Or build it yourself:

```bash
cd android
gradle assembleDebug
# APK: app/build/outputs/apk/debug/app-debug.apk
```

Permissions are asked only when needed, with explanation. Denied =
that check shows "Not available" with a Fix-it guide. Sentinel has
**no INTERNET permission** — it works fully offline, no account,
no cloud, history stays on the device.

## What it does

- **Home** — security checks X/Y (Z%), real-data chart, Sentinel core,
  connected devices, recent activity.
- **Devices** — USB (name, maker, vendor:product ID, type, condition/
  reconnects, storage, filesystem, health only if exposed), Bluetooth
  (paired, signal where available), Wi-Fi (name, signal, security,
  link speed — not internet speed), hotspot where accessible, health
  (battery, temperature, storage, memory — only where exposed).
- **Scan & Transfer** — file scan (type, size, SHA-256, known test
  signatures, suspicious traits), APK scan (package, version, signer,
  risky permissions), and Sentinel Transfer with live + average MB/s,
  progress chart, history and SHA-256 verify. No automatic delete.
- **Apps** (Android) — installed apps sorted by risky permission mixes.
- **Activity** — alerts (INFO–CRITICAL: what, when, why, evidence,
  what to do) and local history of events, scans and transfers.
- **Fix-it** — every failure: what is wrong, possible reasons with
  confidence (Confirmed/Likely/Possible/Unknown), step-by-step fix,
  settings shortcut, retest. Offline guides for USB, Bluetooth, Wi-Fi,
  hotspot, permissions, scans, storage, battery and pairing.

## Develop

One shared UI (`app/`, plain HTML/CSS/JS, no dependencies) used by the
desktop service (`desktop/sentinel.py`) and the Android WebView app
(`android/`, Kotlin bridge `SentinelNative`). The Android build copies
`app/` into assets at build time.

```bash
node --test tests/core.test.js   # core logic tests
```

Master plan: [docs/PLAN.md](docs/PLAN.md). Built phase by phase;
each phase is a git commit.
