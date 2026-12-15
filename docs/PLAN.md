# Sentinel — Master Plan (v2)

Sentinel is a personal device-diagnostics and cybersecurity app for
**desktop/PC and Android**. It helps you **Monitor, Diagnose, Protect,
and Guide**: see what is connected, understand problems, scan files,
and fix failures step by step.

Planned with ChatGPT on 2026-12-15. Design chosen by Keneni from his
reference picture. Budget: $0. Offline-first. No account. No cloud.

## Honest limits

- Sentinel is **not a full antivirus**. It does not replace Windows
  Defender or Google Play Protect.
- It never invents measurements. If the system does not expose a value,
  Sentinel says **"Not available"**.
- If the cause of a failure is not known, Sentinel says: *"We don't
  know the exact cause. Here are the checks you can try."*
- Transfer speed is measured for real only for transfers Sentinel itself
  performs. Speed of transfers done in Explorer/Finder/MTP is not
  promised, because the OS does not expose it to ordinary apps.
- USB "health" is shown only if the device/OS exposes it; otherwise
  Sentinel shows condition signals it can really see (reconnect count,
  stability, storage, filesystem) and marks health "Not available".
- The security number is **checks passed X/Y (Z%)**. Unavailable checks
  are excluded and listed. It is never a fake "100% secure".

## Design (Keneni's reference)

- Soft light background `#F1F1EF`, white cards, light grey `#E7E7E5`,
  medium grey `#A5A5A3`, dark grey `#333333`, near black `#080808`.
- One restrained red, only for serious alerts.
- Large rounded corners (cards 18–26px), black feature cards.
- Desktop: tall rounded left sidebar, black pill = selected item.
- Phone: bottom navigation (Home, Devices, Scan, Activity, Settings).
- Pill buttons and search, thin black line charts, big % number,
  small progress bars, clean sans type, lots of empty space.
- Black card with a lightweight animated 2.5D ring/sphere ("3D moving
  thingy") that reacts to state: idle slow, scanning rotates,
  transfer speed changes its motion, problem pauses, alert warns.
- Charts use real data only. No data = empty state, never fake speed.

Screens: Home, Devices, USB detail, Scan, Apps, Alerts/Activity,
Settings. Advanced tools stay inside their screens, not crowding lists.

## Features

### Devices
- USB: name, maker, vendor/product ID, type, condition (reconnects,
  stability), storage capacity/free/filesystem, health only if exposed,
  charging state where available.
- Bluetooth: name, paired state, signal where available.
- Wi-Fi: name, signal, security type, link speed (this is not internet
  speed, and Sentinel says so). Hotspot state where accessible.
- PC/phone health: battery, storage, memory, temperature — only where
  the OS exposes them.

### Transfer (Sentinel-controlled)
- Copy a file between user-chosen paths (desktop) with real measured
  live and average speed in MB/s, progress chart, history, and
  SHA-256 verify after copy.

### Scans
- File scan: type, size, SHA-256, known-test-hash signatures,
  suspicious traits (double extension, executable disguised, etc.).
- APK scan: package, version, signer, requested permissions.
- Android installed-apps permission analysis: risky permission mixes.
- No automatic delete. Warn first; the user decides. Quarantine: later.

### Alerts
Levels INFO / LOW / MEDIUM / HIGH / CRITICAL. Every alert shows what
happened, when, why, evidence, and what to do.

### Fix-it (core feature)
Every failure shows: what is wrong in simple words, possible reasons
with confidence (Confirmed / Likely / Possible / Unknown), step-by-step
fix, a shortcut to the right setting where possible, and retest.
Offline guides: USB not detected, USB disconnecting, slow transfer,
Bluetooth fail, Wi-Fi weak/unsafe, hotspot problem, permission denied,
scan failed, file unreadable, storage full, battery hot, pairing
rejected.

### History
Events, scans, and transfers are kept locally on the device only.
User can clear history in Settings.

## Architecture ($0, no build step for UI)

One shared web UI (plain HTML/CSS/JS, no npm dependencies) used by both:

1. **Desktop** — `desktop/sentinel.py`, Python 3 standard library only.
   Serves the UI on localhost and JSON APIs from real OS data
   (Linux `/sys`, `lsusb`/`lsblk`/`bluetoothctl`/`nmcli`, `/proc`;
   Windows fallbacks where stdlib allows; honest "Not available").
   Run: `python3 desktop/sentinel.py`
2. **Android** — Kotlin WebView app (`com.keneni.sentinel`) embedding
   the same UI from assets, with a `SentinelNative` JS bridge returning
   real JSON (device, battery, storage, Wi-Fi, Bluetooth, USB,
   installed apps, file-picker scan). Permissions are requested only
   when needed, with explanation and a Fix-it path on denial.

## Defaults (Keneni can change later)

- Name: Sentinel. Repo: `sentinel-security-suite`.
- Background monitoring: user-controlled (off by default in v1.0;
  checks run when the app is open / on refresh).
- Quarantine: later. Warn-first in v1.0.
- Alert red: one restrained red for serious alerts only.
- Push to GitHub after every phase.

## Phases

0. Master plan, README, .gitignore.
1. Foundation + shared UI in the reference design (all screens,
   sidebar + bottom nav, 3D canvas object, charts).
2. Desktop diagnostics APIs + wiring.
3. Android app + native bridge + APK build.
4. Scan + transfer + alerts + Fix-it guides + history.
5. Tests, GitHub Actions APK workflow, final README, screenshots.

Each phase: build, test, commit, push.
