# Sentinel

Personal device diagnostics + cybersecurity for **PC and Android**.
Monitor. Diagnose. Protect. Guide.

Sentinel shows what is connected (USB, Bluetooth, Wi-Fi), checks device
and phone health, scans files and APKs, measures real transfer speed
for transfers it performs, and — when something fails — tells you what
is wrong and how to fix it, step by step.

> Sentinel is not a full antivirus and does not replace Windows
> Defender or Google Play Protect. Values the OS does not expose are
> shown as "Not available". Sentinel never invents measurements.

## Run on PC

```bash
python3 desktop/sentinel.py
```

Then open the localhost address it prints. Python 3 standard library
only — nothing to install. Works best on Linux (CachyOS); Windows
fallbacks are included where the standard library allows.

## Android

Install `Sentinel100.apk` (debug-signed v1.0.0) on your phone, or build
from `android/` with Gradle (`gradle assembleDebug`).

## Plan

See [docs/PLAN.md](docs/PLAN.md).
