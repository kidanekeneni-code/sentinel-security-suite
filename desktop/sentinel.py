#!/usr/bin/env python3
"""Sentinel desktop service — Python 3 standard library only.

Serves the shared Sentinel UI on localhost and JSON APIs built from real
OS data. Values the OS does not expose are returned as null and shown by
the UI as "Not available". Sentinel never invents measurements.

Run:  python3 desktop/sentinel.py [--port 8765] [--no-browser]
"""
import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import webbrowser
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs, unquote

ROOT = Path(__file__).resolve().parent.parent
APP_DIR = ROOT / "app"
DATA_DIR = Path(os.environ.get("SENTINEL_DATA_DIR", Path.home() / ".sentinel"))
HISTORY_FILE = DATA_DIR / "history.json"
STATE_FILE = DATA_DIR / "state.json"
NA = None  # JSON null -> UI shows "Not available"

# EICAR anti-malware test file (harmless industry test signature).
KNOWN_TEST_HASHES = {
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f":
        "EICAR test signature (harmless test file)",
}
RISKY_PERMISSIONS = {
    "android.permission.READ_SMS", "android.permission.SEND_SMS",
    "android.permission.READ_CONTACTS", "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION", "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA", "android.permission.READ_CALL_LOG",
    "android.permission.SYSTEM_ALERT_WINDOW", "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.QUERY_ALL_PACKAGES",
}
RISKY_LABELS = {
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
}

_lock = threading.Lock()
_jobs = {}


def run(cmd, timeout=4):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return out.stdout if out.returncode == 0 else ""
    except Exception:
        return ""


def read_text(path):
    try:
        return Path(path).read_text(errors="ignore").strip()
    except Exception:
        return ""


def load_json(path, default):
    try:
        return json.loads(Path(path).read_text())
    except Exception:
        return default


def save_json(path, data):
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(json.dumps(data, indent=1))
    except Exception:
        pass


def record_history(kind, title, detail):
    with _lock:
        hist = load_json(HISTORY_FILE, [])
        hist.insert(0, {"t": int(time.time() * 1000), "kind": kind,
                        "title": title, "detail": detail})
        save_json(HISTORY_FILE, hist[:200])


# ---------------- health ----------------
def health():
    result = {"battery": NA, "storage": NA, "memory": NA, "temperatureC": NA}
    try:
        usage = shutil.disk_usage(str(Path.home()))
        result["storage"] = {"total": usage.total, "free": usage.free}
    except Exception:
        pass
    if sys.platform.startswith("linux"):
        mem = {}
        for line in read_text("/proc/meminfo").splitlines():
            parts = line.split(":")
            if len(parts) == 2:
                mem[parts[0].strip()] = parts[1].strip()
        def kb(name):
            try:
                return int(mem[name].split()[0]) * 1024
            except Exception:
                return NA
        if kb("MemTotal"):
            result["memory"] = {"total": kb("MemTotal"), "available": kb("MemAvailable")}
        for bat in sorted(Path("/sys/class/power_supply").glob("BAT*")):
            cap = read_text(bat / "capacity")
            status = read_text(bat / "status")
            temp = read_text(bat / "temp")
            result["battery"] = {
                "percent": int(cap) if cap.isdigit() else NA,
                "charging": status.lower() in ("charging", "full"),
                "temperatureC": (int(temp) / 10.0) if temp.lstrip("-").isdigit() else NA,
            }
            break
        for zone in sorted(Path("/sys/class/thermal").glob("thermal_zone*")):
            temp = read_text(zone / "temp")
            if temp.lstrip("-").isdigit() and int(temp) > 0:
                result["temperatureC"] = int(temp) / 1000.0
                break
    elif sys.platform == "win32":
        try:
            import ctypes
            class Power(ctypes.Structure):
                _fields_ = [("ACLineStatus", ctypes.c_byte), ("BatteryFlag", ctypes.c_byte),
                            ("BatteryLifePercent", ctypes.c_byte), ("SystemStatusFlag", ctypes.c_byte),
                            ("BatteryLifeTime", ctypes.c_ulong), ("BatteryFullLifeTime", ctypes.c_ulong)]
            p = Power()
            if ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(p)) and p.BatteryLifePercent != 255:
                result["battery"] = {"percent": int(p.BatteryLifePercent),
                                     "charging": p.ACLineStatus == 1, "temperatureC": NA}
        except Exception:
            pass
    return result


# ---------------- USB ----------------
USB_CLASS = {"00": "Device", "01": "Audio", "02": "Communications", "03": "Input (HID)",
             "06": "Camera / imaging", "07": "Printer", "08": "Storage",
             "09": "Hub", "0e": "Video", "e0": "Wireless", "ff": "Vendor specific"}


def usb_storage_linux():
    """Removable USB storage from lsblk: capacity, free, filesystem, mount."""
    out = run(["lsblk", "-J", "-b", "-o",
               "NAME,TYPE,RM,SIZE,FSTYPE,MOUNTPOINT,TRAN,MODEL,VENDOR"])
    storages = []
    try:
        devices = json.loads(out).get("blockdevices", []) if out else []
    except Exception:
        devices = []

    def walk(dev, parent_usb):
        is_usb = parent_usb or dev.get("tran") == "usb"
        if is_usb and dev.get("mountpoint"):
            try:
                usage = shutil.disk_usage(dev["mountpoint"])
                total, free = usage.total, usage.free
            except Exception:
                total, free = dev.get("size"), NA
            storages.append({
                "name": " ".join(x for x in [dev.get("vendor"), dev.get("model")] if x).strip(),
                "total": total, "free": free,
                "filesystem": dev.get("fstype") or NA,
                "mount": dev.get("mountpoint"),
            })
        for child in dev.get("children") or []:
            walk(child, is_usb)

    for d in devices:
        walk(d, False)
    return storages


def usb_devices():
    devices = []
    if sys.platform.startswith("linux"):
        storages = usb_storage_linux()
        base = Path("/sys/bus/usb/devices")
        if base.exists():
            for entry in sorted(base.iterdir()):
                vid = read_text(entry / "idVendor")
                pid = read_text(entry / "idProduct")
                if not vid or not pid:
                    continue
                # Skip root hubs (usb1, usb2, ...)
                if re.fullmatch(r"usb\d+", entry.name):
                    continue
                name = read_text(entry / "product") or "USB device"
                maker = read_text(entry / "manufacturer") or NA
                cls = read_text(entry / "bDeviceClass")
                speed = read_text(entry / "speed")
                dev = {
                    "id": entry.name, "name": name, "maker": maker,
                    "vendorId": vid, "productId": pid,
                    "type": USB_CLASS.get(cls.lower(), "USB device"),
                    "speedClass": (speed + " Mbps link") if speed else NA,
                    "health": NA, "charging": NA, "storage": NA,
                    "reconnects": NA,
                }
                for st in storages:
                    if st["name"] and (st["name"].lower() in name.lower()
                                       or name.lower() in st["name"].lower()):
                        dev["storage"] = {k: st[k] for k in ("total", "free", "filesystem", "mount")}
                        dev["type"] = "Storage"
                        break
                devices.append(dev)
        # Storage with no matching USB entry still deserves a card.
        matched = {d["storage"]["mount"] for d in devices if d.get("storage")}
        for st in storages:
            if st["mount"] not in matched:
                devices.append({
                    "id": "storage:" + st["mount"], "name": st["name"] or "USB storage",
                    "maker": NA, "vendorId": NA, "productId": NA, "type": "Storage",
                    "speedClass": NA, "health": NA, "charging": NA,
                    "storage": {k: st[k] for k in ("total", "free", "filesystem", "mount")},
                    "reconnects": NA,
                })
    elif sys.platform == "win32":
        out = run(["powershell", "-NoProfile", "-Command",
                   "Get-PnpDevice -PresentOnly | Where-Object {$_.InstanceId -like 'USB*'} | "
                   "Select-Object FriendlyName,InstanceId,Status | ConvertTo-Json"], timeout=10)
        try:
            items = json.loads(out) if out else []
            if isinstance(items, dict):
                items = [items]
            for i, it in enumerate(items):
                m = re.search(r"VID_([0-9A-Fa-f]{4}).*PID_([0-9A-Fa-f]{4})", it.get("InstanceId", ""))
                devices.append({
                    "id": "win-usb-" + str(i), "name": it.get("FriendlyName") or "USB device",
                    "maker": NA, "vendorId": m.group(1).lower() if m else NA,
                    "productId": m.group(2).lower() if m else NA, "type": "USB device",
                    "speedClass": NA, "health": NA, "charging": NA, "storage": NA,
                    "reconnects": NA,
                })
        except Exception:
            pass
    # Reconnect tracking (condition): count reappearances across refreshes.
    with _lock:
        state = load_json(STATE_FILE, {})
        seen = state.get("usbSeen", {})
        present_ids = set()
        for dev in devices:
            key = dev["id"]
            present_ids.add(key)
            rec = seen.get(key)
            if rec is None:
                seen[key] = {"reconnects": 0, "present": True}
            else:
                if not rec.get("present"):
                    rec["reconnects"] = rec.get("reconnects", 0) + 1
                rec["present"] = True
            dev["reconnects"] = seen[key]["reconnects"]
        for key, rec in seen.items():
            if key not in present_ids:
                rec["present"] = False
        state["usbSeen"] = seen
        save_json(STATE_FILE, state)
    return devices


# ---------------- Bluetooth / Wi-Fi ----------------
def bluetooth():
    if sys.platform.startswith("linux"):
        if not shutil.which("bluetoothctl"):
            return {"available": False, "enabled": False, "devices": [],
                    "reason": "bluetoothctl not found on this PC"}
        show = run(["bluetoothctl", "show"])
        if not show:
            return {"available": False, "enabled": False, "devices": [],
                    "reason": "No Bluetooth adapter seen by this PC"}
        enabled = "Powered: yes" in show
        devices = []
        for line in run(["bluetoothctl", "devices", "Paired"]).splitlines():
            m = re.match(r"Device\s+([0-9A-Fa-f:]{17})\s+(.*)", line.strip())
            if not m:
                continue
            addr, name = m.group(1), m.group(2)
            info = run(["bluetoothctl", "info", addr])
            rssi = re.search(r"RSSI:\s*(-?\d+)", info)
            devices.append({"name": name, "address": addr, "paired": True,
                            "connected": "Connected: yes" in info,
                            "signalDbm": int(rssi.group(1)) if rssi else NA})
        return {"available": True, "enabled": enabled, "devices": devices}
    return {"available": False, "enabled": False, "devices": [],
            "reason": "Bluetooth detail is not available from the desktop service on this OS yet"}


def wifi():
    result = {"connected": False, "ssid": NA, "signalDbm": NA,
              "security": NA, "linkSpeedMbps": NA, "hotspot": NA}
    if sys.platform.startswith("linux") and shutil.which("nmcli"):
        out = run(["nmcli", "-t", "-f", "ACTIVE,SSID,SIGNAL,SECURITY", "dev", "wifi"])
        for line in out.splitlines():
            # nmcli -t escapes ':' inside fields as '\:'
            parts = re.split(r"(?<!\\):", line)
            parts = [p.replace("\\:", ":") for p in parts]
            if len(parts) >= 4 and parts[0] == "yes":
                result["connected"] = True
                result["ssid"] = parts[1] or NA
                try:
                    # nmcli SIGNAL is percent; convert roughly to dBm.
                    result["signalDbm"] = int(int(parts[2]) / 2 - 100)
                except Exception:
                    pass
                result["security"] = parts[3] or "Open"
                break
        link = run(["iw", "dev"]) if shutil.which("iw") else ""
        iface = re.search(r"Interface\s+(\S+)", link)
        if iface:
            info = run(["iw", "dev", iface.group(1), "link"])
            m = re.search(r"tx bitrate:\s*([\d.]+)\s*MBit/s", info)
            if m:
                result["linkSpeedMbps"] = round(float(m.group(1)))
            m = re.search(r"signal:\s*(-?\d+)\s*dBm", info)
            if m:
                result["signalDbm"] = int(m.group(1))
    elif sys.platform == "win32":
        out = run(["netsh", "wlan", "show", "interfaces"])
        if "State" in out and "connected" in out.lower():
            result["connected"] = True
            for key, field in [("SSID", "ssid"), ("Authentication", "security")]:
                m = re.search(r"^\s*" + key + r"\s*:\s*(.+)$", out, re.M)
                if m and field == "ssid" and "BSSID" not in m.group(0):
                    result[field] = m.group(1).strip()
                elif m:
                    result[field] = m.group(1).strip()
            m = re.search(r"Receive rate \(Mbps\)\s*:\s*([\d.]+)", out)
            if m:
                result["linkSpeedMbps"] = round(float(m.group(1)))
            m = re.search(r"Signal\s*:\s*(\d+)%", out)
            if m:
                result["signalDbm"] = int(int(m.group(1)) / 2 - 100)
    return result


def overview():
    return {
        "platform": "desktop",
        "device": {"name": socket.gethostname() or "This PC",
                   "os": platform.system() + " " + platform.release(),
                   "model": platform.machine()},
        "health": health(),
        "usb": usb_devices(),
        "bluetooth": bluetooth(),
        "wifi": wifi(),
    }


# ---------------- scan ----------------
MAGIC = [
    (b"\x7fELF", "Linux executable"), (b"MZ", "Windows executable"),
    (b"PK\x03\x04", "ZIP archive"), (b"%PDF", "PDF document"),
    (b"\x89PNG", "PNG image"), (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF8", "GIF image"), (b"#!/", "Script"),
]
EXEC_EXTS = {".exe", ".dll", ".bat", ".cmd", ".sh", ".msi", ".scr", ".com", ".ps1", ".vbs", ".js", ".jar"}
DOC_EXTS = {".pdf", ".doc", ".docx", ".jpg", ".jpeg", ".png", ".gif", ".txt", ".mp3", ".mp4"}


def utf16_strings(data, min_len=4):
    strings, current = [], []
    i = 0
    while i + 1 < len(data):
        lo, hi = data[i], data[i + 1]
        if hi == 0 and 32 <= lo < 127:
            current.append(chr(lo))
            i += 2
        else:
            if len(current) >= min_len:
                strings.append("".join(current))
            current = []
            i += 1
    if len(current) >= min_len:
        strings.append("".join(current))
    return strings


def apk_info(path):
    """Best-effort APK metadata from the zip + binary manifest strings.
    Anything not found stays null (Not available) — never guessed."""
    info = {"package": NA, "version": NA, "signer": NA, "permissions": [], "risky": []}
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            for name in names:
                if re.match(r"META-INF/.*\.(RSA|DSA|EC)$", name, re.I):
                    digest = hashlib.sha256(z.read(name)).hexdigest()
                    info["signer"] = "SHA-256 " + digest[:32] + "…"
                    break
            if "AndroidManifest.xml" in names:
                strings = utf16_strings(z.read("AndroidManifest.xml"))
                # Binary-manifest strings carry a length prefix character,
                # so search inside each string instead of matching whole.
                perms = sorted({m.group(0) for s in strings
                                for m in re.finditer(r"android\.permission\.[A-Z_]+", s)})
                info["permissions"] = perms
                info["risky"] = [{"permission": p, "label": RISKY_LABELS[p]}
                                  for p in perms if p in RISKY_PERMISSIONS]
                for s in strings:
                    m = re.search(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){2,}", s)
                    if m and not m.group(0).startswith("android."):
                        info["package"] = m.group(0)
                        break
                for s in strings:
                    if re.fullmatch(r"\d+\.\d+(\.\d+)?", s.strip()):
                        info["version"] = s.strip()
                        break
    except Exception:
        return NA
    return info


def scan_file(path, display_name=None):
    path = Path(path)
    name = display_name or path.name
    sha = hashlib.sha256()
    head = b""
    size = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            if not head:
                head = chunk[:8]
            size += len(chunk)
            sha.update(chunk)
    digest = sha.hexdigest()
    file_type = "File"
    for magic, label in MAGIC:
        if head.startswith(magic):
            file_type = label
            break
    exts = ["." + p.lower() for p in name.split(".")[1:]]
    ext = exts[-1] if exts else ""
    traits = []
    if len(exts) >= 2 and exts[-2] in DOC_EXTS and ext in EXEC_EXTS:
        traits.append("Double extension disguise (" + "".join(exts[-2:]) + ")")
    if ext in DOC_EXTS and file_type in ("Windows executable", "Linux executable", "Script"):
        traits.append("Executable content with a document/image extension")
    if ext in EXEC_EXTS and ext not in (".js",):
        traits.append("Executable file type (" + ext + ") — only run it if you trust the source")
    apk = NA
    if ext == ".apk":
        file_type = "Android APK"
        apk = apk_info(path)
        if apk and apk.get("risky"):
            traits.append("APK asks for " + str(len(apk["risky"])) + " risky permission(s)")
    result = {
        "name": name, "size": size, "type": file_type, "sha256": digest,
        "knownHash": digest in KNOWN_TEST_HASHES,
        "knownHashLabel": KNOWN_TEST_HASHES.get(digest),
        "traits": traits, "apk": apk,
    }
    record_history("scan", "Scanned " + name,
                   ("Known test signature" if result["knownHash"]
                    else str(len(traits)) + " trait(s)"))
    return result


# ---------------- transfer (real measured speed) ----------------
def transfer_worker(job_id, source, dest):
    job = _jobs[job_id]
    try:
        src = Path(source)
        dst = Path(dest)
        if dst.is_dir() or dest.endswith(("/", "\\")):
            dst = dst / src.name
        total = src.stat().st_size
        job.update({"total": total, "dest": str(dst)})
        sha = hashlib.sha256()
        copied = 0
        start = time.time()
        last_t, last_copied = start, 0
        with open(src, "rb") as fin, open(dst, "wb") as fout:
            while True:
                chunk = fin.read(1024 * 1024)
                if not chunk:
                    break
                fout.write(chunk)
                sha.update(chunk)
                copied += len(chunk)
                now = time.time()
                if now - last_t >= 0.25 or copied == total:
                    live = ((copied - last_copied) / (1024 * 1024)) / max(now - last_t, 0.001)
                    job["samples"] = (job["samples"] + [round(live, 2)])[-80:]
                    job["speedMbps"] = round(live, 2)
                    last_t, last_copied = now, copied
                job["copied"] = copied
                job["avgMbps"] = round((copied / (1024 * 1024)) / max(now - start, 0.001), 2)
        # Verify: hash the copy and compare with the source hash.
        verify = hashlib.sha256()
        with open(dst, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                verify.update(chunk)
        elapsed = max(time.time() - start, 0.001)
        job.update({
            "status": "done", "copied": copied,
            "avgMbps": round((copied / (1024 * 1024)) / elapsed, 2),
            "sha256": sha.hexdigest(),
            "verified": verify.hexdigest() == sha.hexdigest(),
        })
        record_history("transfer", "Transfer complete",
                       src.name + " · avg " + str(job["avgMbps"]) + " MB/s")
    except Exception as e:
        job.update({"status": "error", "error": str(e)})
        record_history("transfer", "Transfer failed", str(e))


def start_transfer(source, dest):
    if not Path(source).is_file():
        raise FileNotFoundError("Source file not found: " + source)
    job_id = uuid.uuid4().hex[:12]
    _jobs[job_id] = {"id": job_id, "status": "running", "source": source,
                     "dest": dest, "total": 0, "copied": 0, "speedMbps": 0,
                     "avgMbps": 0, "samples": [], "sha256": NA,
                     "verified": False, "error": NA}
    threading.Thread(target=transfer_worker, args=(job_id, source, dest),
                     daemon=True).start()
    return _jobs[job_id]


# ---------------- HTTP ----------------
STATIC = {"/": ("index.html", "text/html; charset=utf-8"),
          "/index.html": ("index.html", "text/html; charset=utf-8"),
          "/styles.css": ("styles.css", "text/css; charset=utf-8"),
          "/app.js": ("app.js", "text/javascript; charset=utf-8")}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_json(self, data, status=200):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > 1024 * 1024:
            raise ValueError("Request too large")
        return json.loads(self.rfile.read(length) or b"{}")

    def do_GET(self):
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        if path in STATIC:
            name, ctype = STATIC[path]
            file = APP_DIR / name
            if not file.exists():
                return self.send_json({"error": "UI file missing: " + name}, 500)
            body = file.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/overview":
            self.send_json(overview())
        elif path == "/api/apps":
            self.send_json({"available": False, "apps": [],
                            "reason": "Installed-app permission analysis runs on Android. "
                                      "On PC, scan an APK file instead."})
        elif path == "/api/history":
            self.send_json({"history": load_json(HISTORY_FILE, [])})
        elif path.startswith("/api/transfer/"):
            job = _jobs.get(path.rsplit("/", 1)[-1])
            self.send_json(job or {"error": "Unknown transfer job"},
                           200 if job else 404)
        else:
            self.send_json({"error": "Not found"}, 404)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        try:
            if path == "/api/scan":
                target = (self.read_json().get("path") or "").strip()
                if not target or not Path(target).is_file():
                    return self.send_json({"error": "File not found: " + target}, 404)
                self.send_json(scan_file(target))
            elif path == "/api/scan-upload":
                name = (parse_qs(parsed.query).get("name") or ["file"])[0]
                length = int(self.headers.get("Content-Length") or 0)
                if length > 512 * 1024 * 1024:
                    return self.send_json({"error": "File too large to scan (512 MB limit)"}, 413)
                with tempfile.NamedTemporaryFile(delete=False) as tmp:
                    remaining = length
                    while remaining > 0:
                        chunk = self.rfile.read(min(1024 * 1024, remaining))
                        if not chunk:
                            break
                        tmp.write(chunk)
                        remaining -= len(chunk)
                    tmp_path = tmp.name
                try:
                    self.send_json(scan_file(tmp_path, display_name=Path(name).name))
                finally:
                    os.unlink(tmp_path)
            elif path == "/api/transfer":
                body = self.read_json()
                job = start_transfer((body.get("source") or "").strip(),
                                     (body.get("dest") or "").strip())
                self.send_json(job)
            else:
                self.send_json({"error": "Not found"}, 404)
        except FileNotFoundError as e:
            self.send_json({"error": str(e)}, 404)
        except Exception as e:
            self.send_json({"error": str(e)}, 500)


def main():
    parser = argparse.ArgumentParser(description="Sentinel desktop service")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    url = "http://127.0.0.1:" + str(args.port)
    print("Sentinel is running at " + url)
    print("Press Ctrl+C to stop. Data stays on this PC.")
    if not args.no_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nSentinel stopped.")


if __name__ == "__main__":
    main()
