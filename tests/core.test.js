"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const core = require("../app/app.js");

test("formatBytes formats real sizes and honest Not available", () => {
  assert.equal(core.formatBytes(0), "0 B");
  assert.equal(core.formatBytes(1536), "1.5 KB");
  assert.equal(core.formatBytes(5 * 1024 * 1024), "5.0 MB");
  assert.equal(core.formatBytes(null), "Not available");
  assert.equal(core.formatBytes(undefined), "Not available");
});

test("speedMbps measures real bytes over real time", () => {
  // 10 MiB in 1000 ms = 10 MB/s; 10 MiB in 500 ms = 20 MB/s.
  assert.equal(core.speedMbps(10 * 1024 * 1024, 1000), 10);
  assert.equal(core.speedMbps(10 * 1024 * 1024, 500), 20);
  assert.equal(core.speedMbps(0, 1000), 0);
  assert.equal(core.speedMbps(1000, 0), 0);
  assert.equal(core.formatSpeed(12.34), "12.3 MB/s");
  assert.equal(core.formatSpeed(null), "Not available");
});

test("scoreChecks excludes unavailable checks (no fake 100%)", () => {
  const score = core.scoreChecks([
    { status: "pass" }, { status: "pass" }, { status: "fail" },
    { status: "unavailable" }, { status: "unavailable" },
  ]);
  assert.deepEqual(score, { passed: 2, failed: 1, total: 3, unavailable: 2, percent: 67 });
  const none = core.scoreChecks([{ status: "unavailable" }]);
  assert.equal(none.percent, null);
  assert.equal(none.total, 0);
});

test("usbCondition reflects reconnect count honestly", () => {
  assert.equal(core.usbCondition(0), "Stable");
  assert.match(core.usbCondition(3), /Watch/);
  assert.match(core.usbCondition(7), /Unstable/);
  assert.equal(core.usbCondition(null), "Unknown");
});

test("riskyPermissions and appRiskLevel flag dangerous mixes", () => {
  const perms = ["android.permission.READ_SMS", "android.permission.SEND_SMS",
                 "android.permission.INTERNET"];
  assert.equal(core.riskyPermissions(perms).length, 2);
  assert.equal(core.appRiskLevel(perms), "HIGH"); // read + send SMS combo
  assert.equal(core.appRiskLevel(["android.permission.CAMERA"]), "LOW");
  assert.equal(core.appRiskLevel(["android.permission.INTERNET"]), "INFO");
  assert.equal(core.appRiskLevel([]), "INFO");
  assert.equal(core.appRiskLevel([
    "android.permission.CAMERA", "android.permission.RECORD_AUDIO",
    "android.permission.READ_CONTACTS", "android.permission.ACCESS_FINE_LOCATION",
  ]), "MEDIUM");
});

test("scanVerdict is evidence-based, never scary without evidence", () => {
  assert.equal(core.scanVerdict(null).level, "INFO");
  assert.equal(core.scanVerdict({ traits: [] }).level, "INFO");
  assert.equal(core.scanVerdict({ traits: ["x"] }).level, "LOW");
  assert.equal(core.scanVerdict({ traits: ["x", "y"] }).level, "MEDIUM");
  assert.equal(core.scanVerdict({ knownHash: true, traits: [] }).level, "HIGH");
});

test("chartPoints needs real data (empty state, no fake line)", () => {
  assert.equal(core.chartPoints([], 320, 92), "");
  assert.equal(core.chartPoints([50], 320, 92), "");
  const pts = core.chartPoints([10, 50, 30], 320, 92);
  assert.equal(pts.split(" ").length, 3);
  // Highest value maps near the top (small y).
  const ys = pts.split(" ").map(p => Number(p.split(",")[1]));
  assert.ok(ys[1] < ys[0] && ys[1] < ys[2]);
});

test("wifiSecurityVerdict separates safe, unsafe and unknown", () => {
  assert.equal(core.wifiSecurityVerdict("WPA3").status, "pass");
  assert.equal(core.wifiSecurityVerdict("WPA2-PSK").status, "pass");
  assert.equal(core.wifiSecurityVerdict("WEP").status, "fail");
  assert.equal(core.wifiSecurityVerdict("Open").status, "fail");
  assert.equal(core.wifiSecurityVerdict(null).status, "unavailable");
});

test("every Fix-it guide is complete with confidence and steps", () => {
  const required = ["usb-not-detected", "usb-disconnecting", "slow-transfer",
    "bluetooth-fail", "wifi-weak", "wifi-unsafe", "hotspot-problem",
    "permission-denied", "scan-failed", "file-unreadable", "storage-full",
    "battery-hot", "pairing-rejected", "unknown"];
  const confidences = new Set(["Confirmed", "Likely", "Possible", "Unknown"]);
  for (const id of required) {
    const guide = core.guideFor(id);
    assert.ok(guide.title.length > 3, id + " title");
    assert.ok(guide.what.length > 10, id + " what");
    assert.ok(guide.steps.length >= 3, id + " steps");
    assert.ok(guide.reasons.length >= 1, id + " reasons");
    for (const reason of guide.reasons) {
      assert.ok(confidences.has(reason.confidence), id + " confidence");
    }
  }
  // Unknown failures say so honestly instead of inventing a cause.
  assert.match(core.guideFor("no-such-guide").what, /don't know the exact cause/);
});

test("alertLevelForCheck only alerts on failure", () => {
  assert.equal(core.alertLevelForCheck({ status: "pass" }), "INFO");
  assert.equal(core.alertLevelForCheck({ status: "unavailable" }), "INFO");
  assert.equal(core.alertLevelForCheck({ status: "fail" }), "MEDIUM");
  assert.equal(core.alertLevelForCheck({ status: "fail", severity: "HIGH" }), "HIGH");
});
