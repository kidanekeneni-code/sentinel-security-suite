"use strict";
/* Sentinel shared UI + core logic. Same file runs on desktop (served by
   desktop/sentinel.py) and Android (WebView + SentinelNative bridge).
   Core logic is pure and unit-tested in tests/core.test.js. */

/* ================= Core logic (pure, testable) ================= */
const NA = "Not available";

function formatBytes(bytes) {
  if (bytes === null || bytes === undefined || isNaN(bytes)) return NA;
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = Number(bytes), i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return (i === 0 ? v.toFixed(0) : v.toFixed(v >= 100 ? 0 : 1)) + " " + units[i];
}
function formatSpeed(mbps) { // megabytes per second
  if (mbps === null || mbps === undefined || isNaN(mbps)) return NA;
  return (mbps >= 100 ? mbps.toFixed(0) : mbps.toFixed(1)) + " MB/s";
}
/* Real measured speed from bytes moved in elapsed milliseconds. */
function speedMbps(bytes, elapsedMs) {
  if (!bytes || !elapsedMs || elapsedMs <= 0) return 0;
  return (bytes / (1024 * 1024)) / (elapsedMs / 1000);
}
/* Security metric: checks passed X/Y (Z%). Unavailable checks are
   excluded from Y and reported separately — never a fake 100%. */
function scoreChecks(checks) {
  const available = (checks || []).filter(c => c.status !== "unavailable");
  const passed = available.filter(c => c.status === "pass").length;
  const failed = available.filter(c => c.status === "fail").length;
  const unavailable = (checks || []).length - available.length;
  return {
    passed, failed, total: available.length, unavailable,
    percent: available.length ? Math.round((passed / available.length) * 100) : null,
  };
}
function usbCondition(reconnects) {
  if (reconnects === null || reconnects === undefined) return "Unknown";
  if (reconnects >= 5) return "Unstable — disconnects often";
  if (reconnects >= 2) return "Watch — reconnected " + reconnects + " times";
  return "Stable";
}
const RISKY_PERMISSIONS = {
  "android.permission.READ_SMS": "Reads your SMS messages",
  "android.permission.SEND_SMS": "Sends SMS messages",
  "android.permission.READ_CONTACTS": "Reads your contacts",
  "android.permission.ACCESS_FINE_LOCATION": "Precise location",
  "android.permission.ACCESS_BACKGROUND_LOCATION": "Location in background",
  "android.permission.RECORD_AUDIO": "Uses the microphone",
  "android.permission.CAMERA": "Uses the camera",
  "android.permission.READ_CALL_LOG": "Reads call history",
  "android.permission.SYSTEM_ALERT_WINDOW": "Draws over other apps",
  "android.permission.REQUEST_INSTALL_PACKAGES": "Installs other apps",
  "android.permission.BIND_ACCESSIBILITY_SERVICE": "Accessibility control",
  "android.permission.QUERY_ALL_PACKAGES": "Sees all installed apps",
};
function riskyPermissions(permissions) {
  return (permissions || []).filter(p => RISKY_PERMISSIONS[p])
    .map(p => ({ permission: p, label: RISKY_PERMISSIONS[p] }));
}
function appRiskLevel(permissions) {
  const risky = riskyPermissions(permissions || []);
  const names = risky.map(r => r.permission);
  const dangerousCombo =
    (names.includes("android.permission.BIND_ACCESSIBILITY_SERVICE") && risky.length >= 2) ||
    (names.includes("android.permission.READ_SMS") && names.includes("android.permission.SEND_SMS")) ||
    (names.includes("android.permission.REQUEST_INSTALL_PACKAGES") && risky.length >= 3);
  if (dangerousCombo) return "HIGH";
  if (risky.length >= 4) return "MEDIUM";
  if (risky.length >= 1) return "LOW";
  return "INFO";
}
/* Scan verdict from evidence only. No evidence = no scary claim. */
function scanVerdict(scan) {
  if (!scan) return { level: "INFO", label: "No scan yet" };
  if (scan.knownHash) return { level: "HIGH", label: "Matches a known test signature" };
  const traits = scan.traits || [];
  if (traits.length >= 2) return { level: "MEDIUM", label: "Suspicious traits found" };
  if (traits.length === 1) return { level: "LOW", label: "One thing to check" };
  return { level: "INFO", label: "No suspicious traits found" };
}
function alertLevelForCheck(check) {
  if (!check || check.status !== "fail") return "INFO";
  return check.severity || "MEDIUM";
}
/* SVG polyline points for a real data series. Empty series = no chart. */
function chartPoints(values, width, height, pad) {
  const vals = (values || []).filter(v => typeof v === "number" && isFinite(v));
  if (vals.length < 2) return "";
  pad = pad === undefined ? 6 : pad;
  const min = Math.min.apply(null, vals), max = Math.max.apply(null, vals);
  const span = (max - min) || 1;
  return vals.map((v, i) => {
    const x = pad + (i / (vals.length - 1)) * (width - pad * 2);
    const y = height - pad - ((v - min) / span) * (height - pad * 2);
    return x.toFixed(1) + "," + y.toFixed(1);
  }).join(" ");
}
function wifiSecurityVerdict(security) {
  if (!security) return { status: "unavailable", detail: "Security type " + NA.toLowerCase() };
  const s = String(security).toUpperCase();
  if (s.includes("WPA3") || s.includes("WPA2")) return { status: "pass", detail: security };
  if (s.includes("WPA")) return { status: "fail", detail: security + " (old)" };
  if (s.includes("WEP") || s.includes("OPEN") || s === "NONE" || s === "--")
    return { status: "fail", detail: security + " (unsafe)" };
  return { status: "unavailable", detail: security };
}

/* ================= Fix-it guides (offline) ================= */
const FIX_GUIDES = {
  "usb-not-detected": {
    title: "USB device not detected",
    what: "Sentinel cannot see the USB device you connected.",
    reasons: [
      { text: "The cable is charge-only and has no data wires.", confidence: "Likely" },
      { text: "The port or cable is damaged or loose.", confidence: "Possible" },
      { text: "The phone is in charge-only mode.", confidence: "Possible" },
      { text: "The device needs more power than the port gives.", confidence: "Possible" },
    ],
    steps: [
      "Unplug the cable and plug it in again firmly.",
      "Try a different cable — use the original cable if you have it.",
      "Try a different USB port.",
      "On the phone, pull down the notification shade and choose File transfer / MTP instead of Charge only.",
      "Restart the phone or PC, then connect again.",
      "Come back to Sentinel and press Refresh checks (Retest).",
    ],
    setting: "USB settings",
  },
  "usb-disconnecting": {
    title: "USB keeps disconnecting",
    what: "The USB device connects and disconnects again and again. This can break file transfers.",
    reasons: [
      { text: "The cable is damaged or worn inside.", confidence: "Likely" },
      { text: "The port is loose or dirty.", confidence: "Possible" },
      { text: "The device is not getting enough power.", confidence: "Possible" },
    ],
    steps: [
      "Do not move the cable while copying files.",
      "Try a different, shorter cable.",
      "Try a different USB port, directly on the PC (no hub).",
      "Clean dust from the port gently with a dry soft brush.",
      "Copy a small test file with Sentinel Transfer and watch the speed chart.",
      "If it still disconnects with a new cable, the port or device may need repair.",
    ],
    setting: "USB settings",
  },
  "slow-transfer": {
    title: "Transfer is slow",
    what: "Files are copying slower than expected.",
    reasons: [
      { text: "The cable or port is USB 2.0 speed, not USB 3.", confidence: "Likely" },
      { text: "Many small files copy slower than one big file.", confidence: "Likely" },
      { text: "The USB drive itself is slow or almost full.", confidence: "Possible" },
      { text: "Another copy or scan is using the disk at the same time.", confidence: "Possible" },
    ],
    steps: [
      "Use a USB 3 port (often blue inside) and a USB 3 cable.",
      "Plug directly into the PC, not through a hub.",
      "Free space on the USB drive if it is almost full.",
      "Close other copies, then retest with Sentinel Transfer — it measures the real speed.",
      "Compare: one big file should be much faster than many small files.",
    ],
    setting: null,
  },
  "bluetooth-fail": {
    title: "Bluetooth will not connect",
    what: "The Bluetooth device does not connect or does not appear.",
    reasons: [
      { text: "The device is already connected to another phone or PC.", confidence: "Likely" },
      { text: "Bluetooth is off, or the device is not in pairing mode.", confidence: "Possible" },
      { text: "Sentinel does not have Bluetooth permission.", confidence: "Possible" },
    ],
    steps: [
      "Turn Bluetooth off and on again.",
      "Put the device in pairing mode (check its manual — often hold the power button).",
      "Disconnect it from other phones/PCs first.",
      "Stay close — within about 2 metres for pairing.",
      "If Sentinel asks for Bluetooth permission, allow it, then retest.",
      "Forget the device in Bluetooth settings and pair it again as new.",
    ],
    setting: "Bluetooth settings",
  },
  "pairing-rejected": {
    title: "Pairing was rejected",
    what: "The other device refused the Bluetooth pairing.",
    reasons: [
      { text: "The pairing code did not match, or nobody accepted on the other device.", confidence: "Likely" },
      { text: "The device only allows one connection and is busy.", confidence: "Possible" },
    ],
    steps: [
      "Start pairing again and watch both screens.",
      "Check the code is the same on both devices, then accept on both.",
      "Disconnect the device from other phones/PCs.",
      "Forget the device and pair again as new.",
    ],
    setting: "Bluetooth settings",
  },
  "wifi-weak": {
    title: "Wi-Fi signal is weak",
    what: "The Wi-Fi signal is low, so the connection may drop or feel slow.",
    reasons: [
      { text: "You are far from the router, or walls block the signal.", confidence: "Likely" },
      { text: "Many devices are using the same Wi-Fi.", confidence: "Possible" },
    ],
    steps: [
      "Move closer to the router and retest.",
      "Restart the router: unplug 30 seconds, plug in, wait 2 minutes.",
      "Forget the network and join it again.",
      "Note: Wi-Fi link speed is not internet speed. A strong link can still have slow internet.",
    ],
    setting: "Wi-Fi settings",
  },
  "wifi-unsafe": {
    title: "Wi-Fi security is weak",
    what: "This Wi-Fi uses old or no encryption. Other people nearby could watch unencrypted traffic.",
    reasons: [
      { text: "The router is set to WEP, WPA (old), or Open.", confidence: "Confirmed" },
    ],
    steps: [
      "If it is your router: open its settings and choose WPA2 or WPA3 with a strong password.",
      "If it is not your router: avoid banking and private logins on it.",
      "Use mobile data for sensitive things until you are on a safe network.",
      "Reconnect and press Refresh checks to retest.",
    ],
    setting: "Wi-Fi settings",
  },
  "hotspot-problem": {
    title: "Hotspot problem",
    what: "The hotspot is not working as expected, or Sentinel cannot see its state.",
    reasons: [
      { text: "Android limits what apps can see about hotspots.", confidence: "Likely" },
      { text: "Mobile data is off, or the plan does not allow hotspot.", confidence: "Possible" },
    ],
    steps: [
      "Check mobile data is on and working in the browser.",
      "Turn hotspot off and on again in system settings.",
      "Check the hotspot name and password on the other device.",
      "If Sentinel says Not available, check the hotspot in system settings — Android may block this information.",
    ],
    setting: "Hotspot settings",
  },
  "permission-denied": {
    title: "Permission denied",
    what: "Sentinel does not have permission to check this. Without it, the check shows Not available.",
    reasons: [
      { text: "The permission was denied, or not asked yet.", confidence: "Confirmed" },
    ],
    steps: [
      "Read why Sentinel needs it — each permission is explained before asking.",
      "Tap Allow when asked, or open app settings and allow it there.",
      "Come back and press Refresh checks to retest.",
      "You can deny again any time in system settings. Sentinel still works, with fewer checks.",
    ],
    setting: "App settings",
  },
  "scan-failed": {
    title: "Scan failed",
    what: "Sentinel could not finish scanning this file.",
    reasons: [
      { text: "The file is very large, damaged, or changed during the scan.", confidence: "Possible" },
      { text: "Sentinel does not have permission to read it.", confidence: "Possible" },
    ],
    steps: [
      "Try scanning the file again.",
      "Copy the file to a normal folder (Downloads) and scan the copy.",
      "Check the file opens normally in its own app.",
      "If it still fails, treat the file with care — do not open it until you trust its source.",
    ],
    setting: null,
  },
  "file-unreadable": {
    title: "File cannot be read",
    what: "Sentinel cannot read this file.",
    reasons: [
      { text: "The file was moved or deleted.", confidence: "Possible" },
      { text: "Permission to read it was not given.", confidence: "Possible" },
      { text: "The storage device disconnected.", confidence: "Possible" },
    ],
    steps: [
      "Check the file still exists and reconnect the USB device if needed.",
      "Pick the file again with the file picker so permission is given.",
      "Retest the scan.",
    ],
    setting: null,
  },
  "storage-full": {
    title: "Storage almost full",
    what: "Free storage is low. Transfers, updates, and scans can fail.",
    reasons: [{ text: "Less than 10% of storage is free.", confidence: "Confirmed" }],
    steps: [
      "Delete downloads and files you no longer need.",
      "Move photos and videos to a PC or USB drive.",
      "Clear app caches in system settings (Storage).",
      "Empty the trash/recycle bin.",
      "Press Refresh checks to retest.",
    ],
    setting: "Storage settings",
  },
  "battery-hot": {
    title: "Battery is hot",
    what: "The battery temperature is high. Heat damages batteries over time.",
    reasons: [
      { text: "Charging while using heavy apps or games.", confidence: "Likely" },
      { text: "Direct sun or a hot room.", confidence: "Possible" },
      { text: "A damaged cable or charger.", confidence: "Possible" },
    ],
    steps: [
      "Stop charging for a while and let the phone cool.",
      "Close heavy apps and games.",
      "Remove the cover while it cools.",
      "Use the original charger and cable.",
      "If it stays hot with no use, have the battery checked by a technician.",
    ],
    setting: "Battery settings",
  },
  "unknown": {
    title: "Something is wrong",
    what: "We don't know the exact cause. Here are the checks you can try.",
    reasons: [{ text: "The system did not give Sentinel enough information.", confidence: "Unknown" }],
    steps: [
      "Press Refresh checks and see if it happens again.",
      "Restart the app, then the device if needed.",
      "Check cables and connections are firm.",
      "Look at the Activity screen for what happened just before.",
    ],
    setting: null,
  },
};
function guideFor(id) { return FIX_GUIDES[id] || FIX_GUIDES["unknown"]; }

const SentinelCore = {
  NA, formatBytes, formatSpeed, speedMbps, scoreChecks, usbCondition,
  riskyPermissions, appRiskLevel, scanVerdict, alertLevelForCheck,
  chartPoints, wifiSecurityVerdict, guideFor, FIX_GUIDES, RISKY_PERMISSIONS,
};
if (typeof module !== "undefined" && module.exports) module.exports = SentinelCore;

/* ================= UI (browser / WebView only) ================= */
if (typeof document !== "undefined") {
  const $ = s => document.querySelector(s);
  const esc = s => String(s === null || s === undefined ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  const ICONS = {
    home: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 11l8-7 8 7v9a1 1 0 0 1-1 1h-5v-6h-4v6H5a1 1 0 0 1-1-1v-9z"/></svg>',
    devices: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="5" width="13" height="10" rx="2"/><path d="M8 19h6M17 9l4 3-4 3z"/></svg>',
    usb: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M9 3h6v6H9zM12 9v4M12 13l-3 3v5M12 13l3 3v2"/><circle cx="9" cy="21" r="0"/></svg>',
    scan: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 8V5a1 1 0 0 1 1-1h3M16 4h3a1 1 0 0 1 1 1v3M20 16v3a1 1 0 0 1-1 1h-3M8 20H5a1 1 0 0 1-1-1v-3M4 12h16"/></svg>',
    apps: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="4" y="4" width="7" height="7" rx="2"/><rect x="13" y="4" width="7" height="7" rx="2"/><rect x="4" y="13" width="7" height="7" rx="2"/><rect x="13" y="13" width="7" height="7" rx="2"/></svg>',
    activity: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M3 12h4l2.5-6 4 12L16 12h5"/></svg>',
    settings: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="3.2"/><path d="M12 2.8v3M12 18.2v3M2.8 12h3M18.2 12h3M5.5 5.5l2.1 2.1M16.4 16.4l2.1 2.1M18.5 5.5l-2.1 2.1M7.6 16.4l-2.1 2.1"/></svg>',
    wifi: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M3 10a13 13 0 0 1 18 0M6.5 13.5a8 8 0 0 1 11 0M10 17a3.5 3.5 0 0 1 4 0"/><circle cx="12" cy="20" r="1" fill="currentColor"/></svg>',
    bluetooth: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M7 8l10 8-5 4V4l5 4L7 16"/></svg>',
    file: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M7 3h7l4 4v14H7zM14 3v4h4"/></svg>',
    shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 3l7 3v5c0 4.5-3 8.2-7 10-4-1.8-7-5.5-7-10V6l7-3z"/></svg>',
    battery: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="8" width="15" height="8" rx="2"/><path d="M21 11v2M6 11v2M9.5 11v2"/></svg>',
  };
  const NAV = [
    { id: "home", label: "Home", icon: "home" },
    { id: "devices", label: "Devices", icon: "devices" },
    { id: "scan", label: "Scan", icon: "scan" },
    { id: "apps", label: "Apps", icon: "apps" },
    { id: "activity", label: "Activity", icon: "activity" },
    { id: "settings", label: "Settings", icon: "settings" },
  ];
  const BOTTOM_NAV = NAV.filter(n => n.id !== "apps");
  const TITLES = {
    home: ["Sentinel", "Monitor. Diagnose. Protect. Guide."],
    devices: ["Devices", "USB, Bluetooth, Wi-Fi — what is connected, really."],
    usb: ["USB device", "Name, condition, storage, health — only what the system exposes."],
    scan: ["Scan & Transfer", "Scan files and APKs. Transfer with real measured speed."],
    apps: ["Apps", "Installed apps and risky permissions."],
    activity: ["Activity", "Alerts, events, scans and transfers on this device."],
    settings: ["Settings", "Your choices. Data stays on this device."],
  };

  const store = {
    get(k, d) { try { const v = localStorage.getItem("sentinel." + k); return v ? JSON.parse(v) : d; } catch (e) { return d; } },
    set(k, v) { try { localStorage.setItem("sentinel." + k, JSON.stringify(v)); } catch (e) {} },
  };
  const state = {
    screen: "home", data: null, apps: null, loading: true, error: null,
    usbId: null, search: "", lastScan: store.get("lastScan", null),
    transfer: null, orbState: "idle",
    history: store.get("history", []),
    scoreHistory: store.get("scoreHistory", []),
    settings: Object.assign({ autoRefresh: false, orb: true }, store.get("settings", {})),
  };
  const isAndroid = () => !!window.SentinelNative;
  let refreshTimer = null;

  function addHistory(kind, title, detail, level) {
    state.history.unshift({ t: Date.now(), kind, title, detail: detail || "", level: level || "INFO" });
    state.history = state.history.slice(0, 200);
    store.set("history", state.history);
  }

  /* ---- data adapter: Android bridge or desktop JSON API ---- */
  function bridgeCall(method, arg) {
    return new Promise((resolve, reject) => {
      try {
        const raw = arg === undefined ? window.SentinelNative[method]()
                                      : window.SentinelNative[method](arg);
        resolve(typeof raw === "string" ? JSON.parse(raw) : raw);
      } catch (e) { reject(e); }
    });
  }
  let pendingCallback = null;
  window.__sentinelCallback = function (json) {
    if (pendingCallback) { const cb = pendingCallback; pendingCallback = null; cb(json); }
  };
  function bridgeAsync(method, arg) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("Timed out waiting for Android")), 120000);
      pendingCallback = json => {
        clearTimeout(timer);
        try { resolve(typeof json === "string" ? JSON.parse(json) : json); }
        catch (e) { reject(e); }
      };
      try {
        if (arg === undefined) window.SentinelNative[method]();
        else window.SentinelNative[method](arg);
      } catch (e) { clearTimeout(timer); reject(e); }
    });
  }
  async function api(path, options) {
    const res = await fetch(path, options);
    if (!res.ok) throw new Error("Sentinel desktop service returned " + res.status);
    return res.json();
  }
  async function loadData() {
    state.loading = true; state.error = null;
    try {
      state.data = isAndroid() ? await bridgeCall("getOverview") : await api("/api/overview");
      const checks = computeChecks();
      const score = scoreChecks(checks);
      if (score.percent !== null) {
        const last = state.scoreHistory[state.scoreHistory.length - 1];
        if (!last || last.percent !== score.percent || Date.now() - last.t > 60000) {
          state.scoreHistory.push({ t: Date.now(), percent: score.percent });
          state.scoreHistory = state.scoreHistory.slice(-60);
          store.set("scoreHistory", state.scoreHistory);
        }
      }
      state.orbState = checks.some(c => c.status === "fail" && (c.severity === "HIGH" || c.severity === "CRITICAL"))
        ? "alert" : checks.some(c => c.status === "fail") ? "problem" : "idle";
      if (!isAndroid()) {
        // Merge server-side history (scans/transfers recorded by the
        // desktop service) into the local activity history.
        try {
          const server = await api("/api/history");
          const seen = new Set(state.history.map(h => h.t + "|" + h.title));
          for (const h of server.history || []) {
            if (!seen.has(h.t + "|" + h.title)) {
              state.history.push({ t: h.t, kind: h.kind, title: h.title,
                                   detail: h.detail, level: "INFO" });
            }
          }
          state.history.sort((a, b) => b.t - a.t);
          state.history = state.history.slice(0, 200);
          store.set("history", state.history);
        } catch (e) { /* local history still works */ }
      }
    } catch (e) {
      state.error = String(e && e.message || e);
      state.orbState = "problem";
    }
    state.loading = false;
    render();
  }
  async function loadApps() {
    try {
      state.apps = isAndroid() ? await bridgeCall("getApps") : await api("/api/apps");
    } catch (e) { state.apps = { available: false, reason: String(e && e.message || e), apps: [] }; }
    render();
  }

  /* ---- checks & alerts from real data ---- */
  function computeChecks() {
    const d = state.data || {};
    const health = d.health || {}, wifi = d.wifi || null;
    const checks = [];
    const st = health.storage;
    if (st && st.total) {
      const freePct = Math.round((st.free / st.total) * 100);
      checks.push({ id: "storage", label: "Storage space", status: freePct >= 10 ? "pass" : "fail",
        detail: formatBytes(st.free) + " free of " + formatBytes(st.total) + " (" + freePct + "%)",
        guide: "storage-full", severity: "MEDIUM", pct: 100 - freePct });
    } else checks.push({ id: "storage", label: "Storage space", status: "unavailable", detail: NA });
    const bat = health.battery;
    if (bat && bat.temperatureC !== null && bat.temperatureC !== undefined) {
      checks.push({ id: "battery-temp", label: "Battery temperature",
        status: bat.temperatureC <= 45 ? "pass" : "fail",
        detail: bat.temperatureC.toFixed(1) + " °C" + (bat.percent != null ? " · " + bat.percent + "%" : ""),
        guide: "battery-hot", severity: "HIGH", pct: Math.min(100, bat.temperatureC * 2) });
    } else if (bat && bat.percent != null) {
      checks.push({ id: "battery-temp", label: "Battery", status: "pass",
        detail: bat.percent + "%" + (bat.charging ? " · charging" : ""), pct: bat.percent });
    } else checks.push({ id: "battery-temp", label: "Battery", status: "unavailable", detail: NA });
    if (wifi && wifi.connected) {
      const v = wifiSecurityVerdict(wifi.security);
      checks.push({ id: "wifi", label: "Wi-Fi security", status: v.status,
        detail: (wifi.ssid || "Connected") + " · " + v.detail, guide: "wifi-unsafe", severity: "MEDIUM" });
      if (wifi.signalDbm != null) {
        checks.push({ id: "wifi-signal", label: "Wi-Fi signal",
          status: wifi.signalDbm >= -75 ? "pass" : "fail",
          detail: wifi.signalDbm + " dBm" + (wifi.linkSpeedMbps ? " · link " + wifi.linkSpeedMbps + " Mbps (not internet speed)" : ""),
          guide: "wifi-weak", severity: "LOW", pct: Math.max(0, Math.min(100, (wifi.signalDbm + 100) * 2)) });
      }
    } else checks.push({ id: "wifi", label: "Wi-Fi security", status: "unavailable",
      detail: wifi ? "Not connected" : NA });
    const usb = d.usb || [];
    if (usb.length) {
      const unstable = usb.find(u => (u.reconnects || 0) >= 3);
      checks.push({ id: "usb", label: "USB stability", status: unstable ? "fail" : "pass",
        detail: unstable ? unstable.name + ": " + usbCondition(unstable.reconnects)
                         : usb.length + " USB device(s) connected",
        guide: "usb-disconnecting", severity: "MEDIUM" });
    } else checks.push({ id: "usb", label: "USB stability", status: "unavailable", detail: "No USB device connected" });
    const bt = d.bluetooth;
    if (bt && bt.available) {
      checks.push({ id: "bluetooth", label: "Bluetooth", status: bt.enabled ? "pass" : "fail",
        detail: bt.enabled ? ((bt.devices || []).length + " paired/seen device(s)") : "Bluetooth is off",
        guide: "bluetooth-fail", severity: "LOW" });
    } else checks.push({ id: "bluetooth", label: "Bluetooth", status: "unavailable",
      detail: bt && bt.reason ? bt.reason : NA });
    if (state.lastScan) {
      const v = scanVerdict(state.lastScan);
      checks.push({ id: "scan", label: "Last file scan",
        status: v.level === "INFO" ? "pass" : "fail",
        detail: state.lastScan.name + " · " + v.label, guide: "scan-failed",
        severity: v.level === "HIGH" ? "HIGH" : "MEDIUM" });
    } else checks.push({ id: "scan", label: "Last file scan", status: "unavailable", detail: "No scan yet" });
    if (state.apps && state.apps.available) {
      const risky = (state.apps.apps || []).filter(a => appRiskLevel(a.permissions) === "HIGH");
      checks.push({ id: "apps", label: "App permissions", status: risky.length ? "fail" : "pass",
        detail: risky.length ? risky.length + " app(s) with risky permission mixes"
                             : (state.apps.apps || []).length + " apps checked",
        guide: "permission-denied", severity: "HIGH" });
    }
    return checks;
  }
  function computeAlerts(checks) {
    return checks.filter(c => c.status === "fail").map(c => ({
      level: alertLevelForCheck(c), title: c.label, detail: c.detail,
      guide: c.guide || "unknown", when: "Now",
      why: guideFor(c.guide || "unknown").what,
    }));
  }

  /* ---- small render helpers ---- */
  function chartSvg(values, label) {
    const pts = chartPoints(values, 320, 92);
    if (!pts) return '<div class="empty">No chart yet.<br>' + esc(label) + '</div>';
    const last = pts.split(" ").pop().split(",");
    return '<svg class="chart" viewBox="0 0 320 92" preserveAspectRatio="none" role="img" aria-label="Chart">' +
      '<polygon class="area" points="6,86 ' + pts + ' 314,86"></polygon>' +
      '<polyline points="' + pts + '"></polyline>' +
      '<circle class="dot" cx="' + last[0] + '" cy="' + last[1] + '" r="3.5"></circle></svg>';
  }
  function barRow(label, value, pct, cls) {
    return '<div class="bar-row"><div class="label"><i class="' + (cls || "") + '"></i>' + esc(label) +
      '</div><div class="value">' + esc(value) + '</div>' +
      (pct === null || pct === undefined ? "" :
        '<div class="progress"><span class="' + (cls === "red" ? "red" : "") +
        '" style="width:' + Math.max(0, Math.min(100, pct)) + '%"></span></div>') + '</div>';
  }
  function tag(level) {
    const cls = level === "HIGH" || level === "CRITICAL" ? "tag red"
      : level === "MEDIUM" ? "tag black" : "tag";
    return '<span class="' + cls + '">' + esc(level) + '</span>';
  }
  function orbCard(caption, sub) {
    const st = state.orbState;
    const label = { idle: "Watching", scanning: "Scanning", transfer: "Transferring",
                    problem: "Problem found", alert: "Alert" }[st] || "Watching";
    return '<div class="card black"><div class="card-head"><div><h2>Sentinel core</h2>' +
      '<p class="sub">Reacts to scanning, transfer and alerts</p></div>' +
      '<span class="state-pill' + (st === "alert" ? " alert" : "") + '"><i></i>' + label + '</span></div>' +
      '<div class="orb-wrap"><canvas id="orbCanvas" width="520" height="500"></canvas></div>' +
      '<div class="orb-caption"><div><b>' + esc(caption) + '</b><span>' + esc(sub) + '</span></div>' +
      '<span>1.0.0</span></div></div>';
  }

  /* ---- screens ---- */
  function homeScreen(checks, score, alerts) {
    const d = state.data || {}, health = d.health || {};
    const wifi = d.wifi, bt = d.bluetooth, usb = d.usb || [];
    const scoreVals = state.scoreHistory.map(s => s.percent);
    const checkRows = checks.map(c => barRow(c.label,
      c.status === "unavailable" ? NA : c.detail, c.pct,
      c.status === "fail" ? "red" : c.status === "unavailable" ? "grey" : "")).join("");
    const recent = state.history.slice(0, 5);
    const timeline = recent.length ? recent.map(h =>
      '<div class="tl-item"><div class="tl-time">' +
      new Date(h.t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) +
      '</div><div class="tl-pill' + (h.level === "INFO" ? " light" : "") + '"><span>' +
      esc(h.title) + '</span><small>' + esc(h.level) + '</small></div></div>').join("")
      : '<div class="empty">No activity yet.<br>Scans, transfers and alerts will appear here with real times.</div>';
    const deviceRows = [
      ...usb.map(u => ({ icon: "usb", name: u.name || "USB device",
        sub: "USB · " + (u.type || "device") + " · " + usbCondition(u.reconnects),
        side: u.storage ? formatBytes(u.storage.free) + " free" : "Connected", act: "usb:" + u.id })),
      wifi && wifi.connected ? { icon: "wifi", name: wifi.ssid || "Wi-Fi",
        sub: "Wi-Fi · " + (wifi.security || NA) + (wifi.signalDbm != null ? " · " + wifi.signalDbm + " dBm" : ""),
        side: wifi.linkSpeedMbps ? wifi.linkSpeedMbps + " Mbps link" : "", act: "devices" } : null,
      bt && bt.available ? { icon: "bluetooth", name: "Bluetooth",
        sub: bt.enabled ? (bt.devices || []).length + " paired/seen" : "Off",
        side: bt.enabled ? "On" : "Off", act: "devices" } : null,
    ].filter(Boolean);
    return '<div class="grid hero">' +
      '<div class="card"><div class="card-head"><div><h2>Security checks</h2>' +
      '<p class="sub">Real checks on this device, right now</p></div>' +
      (alerts.length ? tag(alerts[0].level) : '<span class="tag black">OK</span>') + '</div>' +
      (score.percent === null
        ? '<div class="big-percent">—</div><p class="checks-line">No checks available yet.</p>'
        : '<div class="big-percent">' + score.percent + '<small>%</small></div>' +
          '<p class="checks-line"><b>' + score.passed + "/" + score.total + "</b> checks passed" +
          (score.failed ? " · " + score.failed + " need attention" : "") + "</p>") +
      (score.unavailable ? '<p class="unavailable-line">' + score.unavailable +
        " check(s) not available on this device — excluded, not counted as passed.</p>" : "") +
      chartSvg(scoreVals, "The line grows as Sentinel records real check results over time.") +
      "</div>" +
      orbCard((d.device && d.device.name) || "This device",
              (d.device && (d.device.os || d.device.model)) || "") +
      '<div class="card"><div class="card-head"><div><h2>Connected now</h2>' +
      '<p class="sub">Tap a device for detail and Fix-it</p></div></div>' +
      (deviceRows.length ? '<div class="rows">' + deviceRows.map(r =>
        '<button class="row" data-act="' + esc(r.act) + '"><span class="row-icon">' + ICONS[r.icon] +
        '</span><span class="row-main"><strong>' + esc(r.name) + "</strong><span>" + esc(r.sub) +
        '</span></span><span class="row-side">' + esc(r.side) + "</span></button>").join("") + "</div>"
        : '<div class="empty">Nothing connected that Sentinel can see.<br>Connect a USB device, or turn on Wi-Fi / Bluetooth, then Refresh.</div>') +
      '<div class="btn-row"><button class="pill-btn dark" data-act="scan">Scan a file</button>' +
      '<button class="pill-btn" data-act="devices">All devices</button></div></div></div>' +
      '<div class="grid two"><div class="card"><div class="card-head"><div><h2>Checks detail</h2>' +
      '<p class="sub">What passed, what failed, what is not available</p></div></div>' + checkRows +
      (alerts.length ? '<div class="btn-row">' + alerts.slice(0, 3).map(a =>
        '<button class="pill-btn" data-guide="' + esc(a.guide) + '">Fix: ' + esc(a.title) + "</button>").join("") + "</div>" : "") +
      '</div><div class="card"><div class="card-head"><div><h2>Recent activity</h2>' +
      '<p class="sub">Your real events on this device</p></div>' +
      '<button class="pill-btn" data-act="activity">See all</button></div>' +
      '<div class="timeline">' + timeline + "</div></div></div>";
  }

  function devicesScreen() {
    const d = state.data || {}, usb = d.usb || [], wifi = d.wifi, bt = d.bluetooth, health = d.health || {};
    const q = state.search.toLowerCase();
    const match = s => !q || String(s || "").toLowerCase().includes(q);
    const usbRows = usb.filter(u => match(u.name)).map(u =>
      '<button class="row" data-act="usb:' + esc(u.id) + '"><span class="row-icon black">' + ICONS.usb +
      '</span><span class="row-main"><strong>' + esc(u.name || "USB device") + "</strong><span>" +
      esc([u.maker, u.type, u.vendorId && u.productId ? u.vendorId + ":" + u.productId : null]
        .filter(Boolean).join(" · ") || "USB device") + "</span></span>" +
      '<span class="row-side">' + esc(usbCondition(u.reconnects)) + "<br>" +
      esc(u.storage ? formatBytes(u.storage.free) + " free" : "") + "</span></button>").join("");
    const btRows = bt && bt.devices ? bt.devices.filter(b => match(b.name)).map(b =>
      '<div class="row"><span class="row-icon">' + ICONS.bluetooth + '</span><span class="row-main"><strong>' +
      esc(b.name || "Bluetooth device") + "</strong><span>" +
      esc([b.paired ? "Paired" : "Seen nearby", b.address,
           b.signalDbm != null ? b.signalDbm + " dBm" : null].filter(Boolean).join(" · ")) +
      '</span></span><span class="row-side">' + (b.connected ? '<span class="tag black">Connected</span>' : "") +
      "</span></div>").join("") : "";
    const healthItems = [
      ["Battery", health.battery && health.battery.percent != null
        ? health.battery.percent + "%" + (health.battery.charging ? " · charging" : "") : NA],
      ["Battery temperature", health.battery && health.battery.temperatureC != null
        ? health.battery.temperatureC.toFixed(1) + " °C" : NA],
      ["Storage free", health.storage ? formatBytes(health.storage.free) + " / " + formatBytes(health.storage.total) : NA],
      ["Memory available", health.memory && health.memory.available != null
        ? formatBytes(health.memory.available) + " / " + formatBytes(health.memory.total) : NA],
      ["Device temperature", health.temperatureC != null ? health.temperatureC.toFixed(1) + " °C" : NA],
      ["Hotspot", wifi && wifi.hotspot !== null && wifi.hotspot !== undefined
        ? (wifi.hotspot ? "On" : "Off") : NA],
    ];
    return '<div class="grid two">' +
      '<div class="card"><div class="card-head"><div><h2>USB devices</h2><p class="sub">' +
      usb.length + ' connected</p></div><button class="pill-btn" data-guide="usb-not-detected">Not detected?</button></div>' +
      (usbRows ? '<div class="rows">' + usbRows + "</div>"
        : '<div class="empty">No USB device Sentinel can see.<br>Connect one with a data cable, then Refresh.</div>') +
      '</div><div class="card black"><div class="card-head"><div><h2>Wi-Fi</h2><p class="sub">' +
      (wifi && wifi.connected ? "Connected" : "Not connected") + '</p></div>' + ICONS.wifi + "</div>" +
      (wifi && wifi.connected
        ? '<div class="kv">' +
          [["Network", wifi.ssid || NA], ["Signal", wifi.signalDbm != null ? wifi.signalDbm + " dBm" : NA],
           ["Security", wifi.security || NA],
           ["Link speed", wifi.linkSpeedMbps ? wifi.linkSpeedMbps + " Mbps" : NA]]
            .map(([k, v]) => '<div class="item"><span>' + k + "</span><strong>" + esc(v) + "</strong></div>").join("") +
          '</div><p class="sub" style="margin-top:14px">Link speed is the Wi-Fi radio speed — it is not your internet speed.</p>'
        : '<div class="empty" style="background:#141414;border-color:#2a2a2a;color:#9a9a98">Wi-Fi is not connected, or the system does not expose it.</div>') +
      '<div class="btn-row"><button class="pill-btn" data-guide="wifi-weak">Weak signal fix</button>' +
      '<button class="pill-btn" data-guide="wifi-unsafe">Unsafe Wi-Fi fix</button></div></div></div>' +
      '<div class="grid two"><div class="card"><div class="card-head"><div><h2>Bluetooth</h2><p class="sub">' +
      (bt && bt.available ? (bt.enabled ? "On" : "Off") : NA) + '</p></div>' +
      '<button class="pill-btn" data-guide="bluetooth-fail">Fix-it</button></div>' +
      (btRows ? '<div class="rows">' + btRows + "</div>"
        : '<div class="empty">' + esc(bt && bt.reason ? bt.reason :
            "No Bluetooth devices seen. Pair a device in system settings, then Refresh.") + "</div>") +
      (isAndroid() ? '<div class="btn-row"><button class="pill-btn dark" id="btPermBtn">Allow Bluetooth check</button></div>' : "") +
      '</div><div class="card"><div class="card-head"><div><h2>Device health</h2>' +
      '<p class="sub">Only values this system really exposes</p></div></div><div class="kv">' +
      healthItems.map(([k, v]) => '<div class="item"><span>' + k + "</span><strong>" + esc(v) + "</strong></div>").join("") +
      "</div></div></div>";
  }

  function usbScreen() {
    const usb = (state.data && state.data.usb) || [];
    const u = usb.find(x => String(x.id) === String(state.usbId)) || usb[0];
    if (!u) return '<div class="card"><div class="empty">This USB device is no longer connected.<br>' +
      '<button class="pill-btn dark" data-act="devices" style="margin-top:12px">Back to devices</button></div></div>';
    const items = [
      ["Name", u.name || NA], ["Maker", u.maker || NA],
      ["Vendor : Product ID", u.vendorId && u.productId ? u.vendorId + " : " + u.productId : NA],
      ["Type", u.type || NA], ["Condition", usbCondition(u.reconnects)],
      ["Reconnects seen", u.reconnects === null || u.reconnects === undefined ? NA : String(u.reconnects)],
      ["Health", u.health || NA + " — this device/OS does not expose USB health"],
      ["Charging", u.charging === null || u.charging === undefined ? NA : (u.charging ? "Charging" : "Not charging")],
      ["Storage", u.storage ? formatBytes(u.storage.free) + " free of " + formatBytes(u.storage.total) : NA],
      ["Filesystem", u.storage && u.storage.filesystem ? u.storage.filesystem : NA],
      ["Mount / path", u.storage && u.storage.mount ? u.storage.mount : NA],
      ["Speed class", u.speedClass || NA],
    ];
    const usedPct = u.storage && u.storage.total
      ? Math.round((1 - u.storage.free / u.storage.total) * 100) : null;
    return '<div class="grid two"><div class="card"><div class="card-head"><div><h2>' +
      esc(u.name || "USB device") + '</h2><p class="sub">USB detail</p></div>' +
      '<button class="pill-btn" data-act="devices">Back</button></div><div class="kv">' +
      items.map(([k, v]) => '<div class="item"><span>' + k + "</span><strong>" + esc(v) + "</strong></div>").join("") +
      "</div>" + (usedPct !== null ? barRow("Storage used", usedPct + "%", usedPct, usedPct > 90 ? "red" : "") : "") +
      '</div><div class="card black"><div class="card-head"><div><h2>Transfer speed</h2>' +
      '<p class="sub">Measured for real, only for Sentinel transfers</p></div></div>' +
      '<div class="notice" style="background:#141414;color:#cfcfcc">Sentinel measures live MB/s when ' +
      "<b style=\"color:#fff\">Sentinel itself</b> copies the file. Speed of copies done in Explorer / " +
      "file manager / MTP is not exposed by the OS, so Sentinel does not invent it.</div>" +
      '<div class="btn-row"><button class="pill-btn" data-act="scan">Open Sentinel Transfer</button>' +
      '<button class="pill-btn" data-guide="slow-transfer">Slow? Fix-it</button>' +
      '<button class="pill-btn" data-guide="usb-disconnecting">Disconnecting? Fix-it</button></div>' +
      "</div></div>";
  }

  function scanResultHtml(scan) {
    if (!scan) return "";
    const v = scanVerdict(scan);
    const apk = scan.apk;
    return '<div class="card"><div class="card-head"><div><h2>Scan result</h2><p class="sub">' +
      esc(scan.name) + " · " + formatBytes(scan.size) + " · " + esc(scan.type || "file") +
      "</p></div>" + tag(v.level) + "</div>" +
      '<p style="font-size:15px;margin-bottom:12px"><b>' + esc(v.label) + ".</b> " +
      (scan.knownHashLabel ? esc(scan.knownHashLabel) + ". " : "") +
      (v.level === "INFO" ? "This is not a guarantee the file is safe — Sentinel checks traits and known test signatures, it is not a full antivirus."
        : "Do not open it until you trust where it came from. Sentinel never deletes automatically — you decide.") + "</p>" +
      '<div class="kv"><div class="item"><span>SHA-256</span><strong class="mono">' + esc(scan.sha256 || NA) + "</strong></div>" +
      (apk ? '<div class="item"><span>APK package</span><strong>' + esc(apk.package || NA) + "</strong></div>" +
             '<div class="item"><span>Version</span><strong>' + esc(apk.version || NA) + "</strong></div>" +
             '<div class="item"><span>Signer</span><strong class="mono">' + esc(apk.signer || NA) + "</strong></div>" : "") +
      "</div>" +
      ((scan.traits || []).length ? "<h3 style=\"margin:16px 0 8px;font-size:14px\">Traits found</h3>" +
        scan.traits.map(t => barRow(t, "check", null, "red")).join("") : "") +
      (apk && apk.risky && apk.risky.length ? "<h3 style=\"margin:16px 0 8px;font-size:14px\">Risky permissions in this APK</h3>" +
        apk.risky.map(r => barRow(r.label, r.permission.split(".").pop(), null, "grey")).join("") : "") +
      "</div>";
  }

  function scanScreen() {
    const t = state.transfer;
    const transferHtml = isAndroid()
      ? '<div class="notice">On Android, Sentinel Transfer runs on the <b>PC side</b>: connect the phone by USB, ' +
        "open Sentinel on the PC, and copy with real measured speed there. Android does not let an app " +
        "measure MTP/Explorer copy speed, so Sentinel does not invent it.</div>"
      : '<div class="field"><label for="srcPath">From (file path)</label>' +
        '<input type="text" id="srcPath" placeholder="/home/you/Downloads/file.zip"></div>' +
        '<div class="field"><label for="dstPath">To (folder path, e.g. USB drive)</label>' +
        '<input type="text" id="dstPath" placeholder="/media/you/USB/"></div>' +
        '<div class="btn-row"><button class="pill-btn dark" id="transferBtn">Start transfer</button>' +
        '<button class="pill-btn" data-guide="slow-transfer">Slow? Fix-it</button></div>' +
        (t ? '<div style="margin-top:18px">' +
          barRow(t.status === "done" ? "Transfer complete" : t.status === "error" ? "Transfer failed" : "Copying…",
                 formatBytes(t.copied) + " / " + formatBytes(t.total),
                 t.total ? (t.copied / t.total) * 100 : 0, t.status === "error" ? "red" : "") +
          '<div class="kv" style="margin-top:12px">' +
          '<div class="item"><span>Live speed</span><strong>' + formatSpeed(t.speedMbps) + "</strong></div>" +
          '<div class="item"><span>Average speed</span><strong>' + formatSpeed(t.avgMbps) + "</strong></div>" +
          '<div class="item"><span>Hash verify</span><strong>' +
            (t.status === "done" ? (t.verified ? "SHA-256 matches ✓" : "Mismatch — copy again") : "After copy") +
            "</strong></div></div>" +
          chartSvg(t.samples || [], "Live speed chart appears while copying.") +
          (t.error ? '<div class="notice" style="margin-top:12px"><b>What went wrong:</b> ' + esc(t.error) +
            '<div class="btn-row"><button class="pill-btn" data-guide="file-unreadable">How to fix it</button></div></div>' : "") +
          "</div>" : "");
    return '<div class="grid two"><div class="card"><div class="card-head"><div><h2>Scan a file or APK</h2>' +
      '<p class="sub">Type, size, SHA-256, traits, APK permissions</p></div>' + ICONS.scan + "</div>" +
      '<div class="field"><label for="scanFile">Choose a file</label>' +
      '<input type="file" id="scanFile"></div>' +
      (isAndroid() ? '<div class="btn-row"><button class="pill-btn dark" id="androidScanBtn">Pick file on phone</button></div>'
        : '<div class="field"><label for="scanPath">…or type a path on this PC</label>' +
          '<input type="text" id="scanPath" placeholder="/home/you/Downloads/app.apk"></div>' +
          '<div class="btn-row"><button class="pill-btn dark" id="scanBtn">Scan</button></div>') +
      '<p class="sub" style="margin-top:12px">Files are read on this device only. Nothing is uploaded.</p></div>' +
      '<div class="card black"><div class="card-head"><div><h2>Sentinel Transfer</h2>' +
      '<p class="sub">Real live speed, progress chart, hash verify</p></div></div>' + transferHtml + "</div></div>" +
      scanResultHtml(state.lastScan);
  }

  function appsScreen() {
    if (!state.apps) return '<div class="card"><div class="empty">Loading apps…</div></div>';
    if (!state.apps.available)
      return '<div class="card"><div class="card-head"><div><h2>Apps</h2></div></div>' +
        '<div class="notice"><b>Not available here.</b> ' + esc(state.apps.reason || "") +
        "<br>On Android, Sentinel lists installed apps and risky permissions. On PC, scan an APK file in the Scan screen instead.</div>" +
        '<div class="btn-row"><button class="pill-btn dark" data-act="scan">Scan an APK</button></div></div>';
    const q = state.search.toLowerCase();
    const apps = (state.apps.apps || [])
      .map(a => Object.assign({}, a, { level: appRiskLevel(a.permissions), risky: riskyPermissions(a.permissions) }))
      .filter(a => !q || (a.name || "").toLowerCase().includes(q))
      .sort((a, b) => ({ HIGH: 0, MEDIUM: 1, LOW: 2, INFO: 3 }[a.level] - { HIGH: 0, MEDIUM: 1, LOW: 2, INFO: 3 }[b.level]));
    return '<div class="card"><div class="card-head"><div><h2>Installed apps</h2><p class="sub">' +
      apps.length + ' apps · sorted by permission risk</p></div></div><div class="rows">' +
      apps.slice(0, 120).map(a =>
        '<div class="row"><span class="row-icon' + (a.level === "HIGH" ? " black" : "") + '">' + ICONS.apps +
        '</span><span class="row-main"><strong>' + esc(a.name || a.package) + "</strong><span>" +
        esc(a.package) + (a.risky.length ? " · " + a.risky.map(r => r.label).join(", ") : " · no risky permissions seen") +
        '</span></span><span class="row-side">' + tag(a.level) + "</span></div>").join("") +
      "</div>" + (apps.length > 120 ? '<p class="sub">Showing first 120. Use search to filter.</p>' : "") + "</div>";
  }

  function activityScreen(alerts) {
    const hist = state.history;
    return '<div class="grid two"><div class="card"><div class="card-head"><div><h2>Alerts now</h2>' +
      '<p class="sub">What, why, evidence, what to do</p></div></div>' +
      (alerts.length ? alerts.map(a =>
        '<div class="notice" style="margin-bottom:12px">' + tag(a.level) +
        ' <b>' + esc(a.title) + "</b><br>" + esc(a.why) + "<br><span style=\"color:var(--mid)\">Evidence: " +
        esc(a.detail) + ' · ' + esc(a.when) + '</span><div class="btn-row">' +
        '<button class="pill-btn dark" data-guide="' + esc(a.guide) + '">How to fix it</button></div></div>').join("")
        : '<div class="empty">No alerts right now.<br>Failed checks will appear here with a Fix-it guide.</div>') +
      '</div><div class="card"><div class="card-head"><div><h2>History</h2>' +
      '<p class="sub">Events, scans, transfers — this device only</p></div>' +
      '<button class="pill-btn" id="clearHistBtn">Clear</button></div>' +
      (hist.length ? '<div class="timeline">' + hist.slice(0, 40).map(h =>
        '<div class="tl-item"><div class="tl-time">' +
        new Date(h.t).toLocaleDateString([], { month: "short", day: "numeric" }) +
        '</div><div class="tl-pill' + (h.level === "INFO" ? " light" : "") + '"><span>' +
        esc(h.title) + (h.detail ? " — " + esc(h.detail) : "") + "</span><small>" +
        new Date(h.t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) +
        "</small></div></div>").join("") + "</div>"
        : '<div class="empty">No history yet.</div>') + "</div></div>";
  }

  function settingsScreen() {
    const s = state.settings;
    return '<div class="grid two"><div class="card"><div class="card-head"><div><h2>Watching</h2>' +
      '<p class="sub">You control monitoring</p></div></div>' +
      '<div class="switch-row"><div><strong>Auto-refresh checks</strong>' +
      "<span>Re-run checks every 30 seconds while Sentinel is open. Background monitoring is off unless you turn this on.</span></div>" +
      '<button class="switch' + (s.autoRefresh ? " on" : "") + '" id="autoRefreshSwitch" aria-label="Auto-refresh"></button></div>' +
      '<div class="switch-row"><div><strong>Animated Sentinel core</strong>' +
      "<span>The moving 3D ring. Turn off to save battery.</span></div>" +
      '<button class="switch' + (s.orb ? " on" : "") + '" id="orbSwitch" aria-label="Animated core"></button></div>' +
      (isAndroid() ? '<div class="switch-row"><div><strong>Permissions</strong>' +
        "<span>Bluetooth, Wi-Fi and app list are asked only when needed, with explanation. Denied = that check shows Not available, with a Fix-it guide.</span></div>" +
        '<button class="pill-btn" id="permBtn">Review</button></div>' : "") +
      '</div><div class="card black"><div class="card-head"><div><h2>About Sentinel</h2>' +
      '<p class="sub">Version 1.0.0 · PC + Android</p></div></div>' +
      '<div class="notice" style="background:#141414;color:#cfcfcc">Sentinel monitors, diagnoses, ' +
      "protects and guides. It is <b style=\"color:#fff\">not a full antivirus</b> and does not replace " +
      "Windows Defender or Google Play Protect. Values the system does not expose show as " +
      "<b style=\"color:#fff\">Not available</b> — Sentinel never invents measurements. " +
      "No account, no cloud, works offline. History stays on this device.</div>" +
      '<div class="btn-row"><button class="pill-btn" id="clearHistBtn2">Clear history</button>' +
      '<button class="pill-btn" data-guide="unknown">Fix-it guides</button></div></div></div>';
  }

  /* ---- Fix-it sheet ---- */
  function openGuide(id) {
    const g = guideFor(id);
    $("#sheetBody").innerHTML =
      '<span class="tag black">Fix-it guide</span><h2 id="sheetTitle" style="margin-top:12px">' + esc(g.title) + "</h2>" +
      "<p><b>What is wrong:</b> " + esc(g.what) + "</p>" +
      "<h3>Possible reasons</h3><ul>" +
      g.reasons.map(r => "<li>" + esc(r.text) + ' <span class="tag outline">' + esc(r.confidence) + "</span></li>").join("") +
      "</ul><h3>How to fix it</h3><ol>" +
      g.steps.map(s => "<li>" + esc(s) + "</li>").join("") + "</ol>" +
      '<div class="btn-row" style="margin-top:20px">' +
      (g.setting ? '<button class="pill-btn dark" id="guideSettingBtn">Open ' + esc(g.setting) + "</button>" : "") +
      '<button class="pill-btn" id="guideRetestBtn">Retest (refresh checks)</button></div>' +
      '<p class="sub" style="margin-top:14px;color:var(--mid);font-size:12.5px">Works offline. If a step does not help, try the next one in order.</p>';
    $("#sheet").hidden = false;
    const sb = $("#guideSettingBtn");
    if (sb) sb.onclick = async () => {
      if (isAndroid()) { try { await bridgeCall("openSettings", id); } catch (e) {} }
      else alert("Open " + g.setting + " in your system settings, then come back and Retest.");
    };
    $("#guideRetestBtn").onclick = () => { $("#sheet").hidden = true; loadData(); };
  }

  /* ---- 3D orb (lightweight 2.5D canvas) ---- */
  let orbAngle = 0, orbRaf = null;
  function drawOrb() {
    const canvas = document.getElementById("orbCanvas");
    if (!canvas) { orbRaf = null; return; }
    const ctx = canvas.getContext("2d");
    const W = canvas.width, H = canvas.height, cx = W / 2, cy = H / 2;
    const speed = { idle: 0.006, scanning: 0.045, transfer: 0.03, problem: 0.0015, alert: 0.012 }[state.orbState] || 0.006;
    orbAngle += state.settings.orb ? speed : 0;
    ctx.clearRect(0, 0, W, H);
    const bg = ctx.createRadialGradient(cx, cy, 40, cx, cy, 320);
    bg.addColorStop(0, "#1d1d1d"); bg.addColorStop(1, "#000000");
    ctx.fillStyle = bg; ctx.fillRect(0, 0, W, H);
    // rotating rings (the reference torus feel)
    for (let i = 0; i < 7; i++) {
      const tilt = 0.32 + i * 0.09;
      const r = 152 + Math.sin(orbAngle * 2 + i) * 7;
      ctx.beginPath();
      ctx.ellipse(cx, cy, r, r * tilt, orbAngle * (i % 2 ? -1 : 1) + i * 0.45, 0, Math.PI * 2);
      ctx.strokeStyle = "rgba(255,255,255," + (0.13 + i * 0.07) + ")";
      ctx.lineWidth = 13 - i * 1.2;
      ctx.stroke();
    }
    // sphere
    const sphere = ctx.createRadialGradient(cx - 34, cy - 42, 12, cx, cy, 96);
    sphere.addColorStop(0, "#ffffff"); sphere.addColorStop(0.45, "#c9c9c6");
    sphere.addColorStop(0.8, "#5a5a58"); sphere.addColorStop(1, "#171717");
    ctx.beginPath(); ctx.arc(cx, cy, 104, 0, Math.PI * 2);
    ctx.fillStyle = sphere; ctx.fill();
    // speckle on sphere, rotating
    ctx.save(); ctx.beginPath(); ctx.arc(cx, cy, 104, 0, Math.PI * 2); ctx.clip();
    for (let i = 0; i < 46; i++) {
      const a = orbAngle * 1.6 + i * 2.39996;
      const rr = 16 + (i * 37) % 82;
      const x = cx + Math.cos(a) * rr, y = cy + Math.sin(a) * rr * 0.72;
      ctx.beginPath(); ctx.arc(x, y, 1.6, 0, Math.PI * 2);
      ctx.fillStyle = "rgba(8,8,8,.35)"; ctx.fill();
    }
    ctx.restore();
    if (state.orbState === "alert") {
      ctx.beginPath(); ctx.arc(cx, cy, 158, 0, Math.PI * 2);
      ctx.strokeStyle = "rgba(192,57,43,.85)"; ctx.lineWidth = 3; ctx.stroke();
    }
    if (state.settings.orb && !document.hidden &&
        !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      orbRaf = requestAnimationFrame(drawOrb);
    } else orbRaf = null;
  }

  /* ---- render + events ---- */
  function renderNav() {
    const alerts = state.data ? computeAlerts(computeChecks()).length : 0;
    const item = n => '<button class="nav-item' +
      (state.screen === n.id || (state.screen === "usb" && n.id === "devices") ? " active" : "") +
      '" data-act="' + n.id + '">' + ICONS[n.icon] + "<span>" + n.label + "</span>" +
      (n.id === "activity" && alerts ? '<span class="badge">' + alerts + "</span>" : "") + "</button>";
    $("#sideNav").innerHTML = NAV.map(item).join("");
    $("#bottomNav").innerHTML = BOTTOM_NAV.map(item).join("");
  }
  function render() {
    renderNav();
    const [title, sub] = TITLES[state.screen] || TITLES.home;
    $("#screenTitle").textContent = title;
    $("#screenSub").textContent = sub;
    const d = state.data;
    if (d && d.device) {
      $("#deviceName").textContent = d.device.name || "This device";
      $("#deviceSub").textContent = d.device.os || d.device.model || "";
      $("#deviceInitial").textContent = (d.device.name || "S").trim().charAt(0).toUpperCase();
      $("#platformLabel").textContent = d.platform === "android" ? "Android" : "PC / Desktop";
    }
    const el = $("#screen");
    if (state.loading && !d) {
      el.innerHTML = '<div class="card"><div class="empty">Running real checks on this device…</div></div>';
      return;
    }
    if (state.error && !d) {
      el.innerHTML = '<div class="card"><div class="notice"><b>Sentinel could not read this device.</b><br>' +
        esc(state.error) + '<div class="btn-row"><button class="pill-btn dark" id="retryBtn">Try again</button>' +
        '<button class="pill-btn" data-guide="unknown">How to fix it</button></div></div></div>';
      const rb = $("#retryBtn"); if (rb) rb.onclick = loadData;
      bindCommon(); return;
    }
    const checks = computeChecks(), score = scoreChecks(checks), alerts = computeAlerts(checks);
    el.innerHTML =
      state.screen === "home" ? homeScreen(checks, score, alerts) :
      state.screen === "devices" ? devicesScreen() :
      state.screen === "usb" ? usbScreen() :
      state.screen === "scan" ? scanScreen() :
      state.screen === "apps" ? appsScreen() :
      state.screen === "activity" ? activityScreen(alerts) :
      settingsScreen();
    bindCommon();
    if (orbRaf) cancelAnimationFrame(orbRaf);
    drawOrb();
  }
  function go(screen) {
    state.screen = screen;
    if (screen === "apps" && !state.apps) loadApps();
    render();
    window.scrollTo({ top: 0, behavior: "smooth" });
  }
  function bindCommon() {
    document.querySelectorAll("[data-act]").forEach(b => {
      b.onclick = () => {
        const act = b.getAttribute("data-act");
        if (act.startsWith("usb:")) { state.usbId = act.slice(4); go("usb"); }
        else go(act);
      };
    });
    document.querySelectorAll("[data-guide]").forEach(b => {
      b.onclick = () => openGuide(b.getAttribute("data-guide"));
    });
    const clear = () => {
      state.history = []; store.set("history", []);
      state.scoreHistory = []; store.set("scoreHistory", []);
      render();
    };
    const c1 = $("#clearHistBtn"), c2 = $("#clearHistBtn2");
    if (c1) c1.onclick = clear;
    if (c2) c2.onclick = clear;
    const scanBtn = $("#scanBtn");
    if (scanBtn) scanBtn.onclick = doDesktopScan;
    const fileInput = $("#scanFile");
    if (fileInput) fileInput.onchange = () => { if (fileInput.files[0]) doFileScan(fileInput.files[0]); };
    const androidScan = $("#androidScanBtn");
    if (androidScan) androidScan.onclick = doAndroidScan;
    const transferBtn = $("#transferBtn");
    if (transferBtn) transferBtn.onclick = doTransfer;
    const btPerm = $("#btPermBtn");
    if (btPerm) btPerm.onclick = () => requestAndroidPermission("bluetooth");
    const permBtn = $("#permBtn");
    if (permBtn) permBtn.onclick = () => requestAndroidPermission("all");
    const ar = $("#autoRefreshSwitch");
    if (ar) ar.onclick = () => {
      state.settings.autoRefresh = !state.settings.autoRefresh;
      store.set("settings", state.settings); applyAutoRefresh(); render();
    };
    const orb = $("#orbSwitch");
    if (orb) orb.onclick = () => {
      state.settings.orb = !state.settings.orb;
      store.set("settings", state.settings); render();
    };
  }
  async function requestAndroidPermission(which) {
    try {
      const res = await bridgeAsync("requestPermissions", which);
      if (res && res.denied) openGuide("permission-denied");
      await loadData();
      if (state.screen === "apps") { state.apps = null; loadApps(); }
    } catch (e) { openGuide("permission-denied"); }
  }
  function finishScan(scan) {
    state.orbState = "idle";
    state.lastScan = scan; store.set("lastScan", scan);
    const v = scanVerdict(scan);
    addHistory("scan", "Scanned " + scan.name, v.label, v.level);
    go("scan");
  }
  async function doFileScan(file) {
    state.orbState = "scanning"; render();
    try {
      if (isAndroid()) { await doAndroidScan(); return; }
      const buf = await file.arrayBuffer();
      const scan = await api("/api/scan-upload?name=" + encodeURIComponent(file.name), {
        method: "POST", body: buf, headers: { "Content-Type": "application/octet-stream" },
      });
      finishScan(scan);
    } catch (e) {
      state.orbState = "problem";
      addHistory("scan", "Scan failed: " + file.name, String(e.message || e), "MEDIUM");
      render(); openGuide("scan-failed");
    }
  }
  async function doDesktopScan() {
    const path = ($("#scanPath") || {}).value || "";
    const fileInput = $("#scanFile");
    if (fileInput && fileInput.files[0]) return doFileScan(fileInput.files[0]);
    if (!path.trim()) { alert("Choose a file, or type its path on this PC."); return; }
    state.orbState = "scanning"; render();
    try {
      const scan = await api("/api/scan", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: path.trim() }),
      });
      finishScan(scan);
    } catch (e) {
      state.orbState = "problem"; render(); openGuide("file-unreadable");
    }
  }
  async function doAndroidScan() {
    state.orbState = "scanning"; render();
    try {
      const scan = await bridgeAsync("scanFilePicker");
      if (scan && scan.cancelled) { state.orbState = "idle"; render(); return; }
      if (scan && scan.error) throw new Error(scan.error);
      finishScan(scan);
    } catch (e) {
      state.orbState = "problem"; render(); openGuide("scan-failed");
    }
  }
  async function doTransfer() {
    const source = ($("#srcPath") || {}).value || "";
    const dest = ($("#dstPath") || {}).value || "";
    if (!source.trim() || !dest.trim()) { alert("Type the file path and the destination folder."); return; }
    state.orbState = "transfer";
    try {
      let job = await api("/api/transfer", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ source: source.trim(), dest: dest.trim() }),
      });
      state.transfer = job; render();
      while (job.status === "running") {
        await new Promise(r => setTimeout(r, 350));
        job = await api("/api/transfer/" + encodeURIComponent(job.id));
        state.transfer = job;
        if (state.screen === "scan") render();
      }
      state.orbState = job.status === "done" ? "idle" : "problem";
      addHistory("transfer",
        job.status === "done" ? "Transfer complete" : "Transfer failed",
        formatBytes(job.total) + " · avg " + formatSpeed(job.avgMbps) +
          (job.verified ? " · hash verified" : ""),
        job.status === "done" ? "INFO" : "MEDIUM");
      render();
      if (job.status !== "done") openGuide("file-unreadable");
    } catch (e) {
      state.orbState = "problem"; render(); openGuide("file-unreadable");
    }
  }
  function applyAutoRefresh() {
    if (refreshTimer) { clearInterval(refreshTimer); refreshTimer = null; }
    if (state.settings.autoRefresh) refreshTimer = setInterval(loadData, 30000);
  }

  $("#refreshBtn").onclick = () => { loadData(); if (state.screen === "apps") { state.apps = null; loadApps(); } };
  $("#searchInput").addEventListener("input", e => {
    state.search = e.target.value;
    if (state.screen === "home") go("devices"); else render();
  });
  $("#sheetClose").onclick = () => { $("#sheet").hidden = true; };
  $("#sheet").addEventListener("click", e => { if (e.target.id === "sheet") $("#sheet").hidden = true; });
  document.addEventListener("visibilitychange", () => { if (!document.hidden) drawOrb(); });

  render();
  loadData();
  applyAutoRefresh();
}
