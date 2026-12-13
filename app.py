"""
🌾 AgriShield — Smart Farm Cyber Defense Console
================================================
A defensive cybersecurity demo for connected agriculture:
device inventory, behavioral baselines, suspicious-communication detection,
incident correlation, agentic AI triage, NLP copilot, and recovery simulation.

• 100% synthetic telemetry generated in-process (no real network activity).
• "Unauthorized" endpoints use RFC 5737 documentation IPs (TEST-NET-3).
• No API keys, no external services. All agent reasoning is local/deterministic.
• Auto-runs a live simulation on launch: backfilled history + streaming ticks.

Run:  streamlit run app.py
Independent demo inspired by connected-agriculture IoT ecosystems (e.g., digi.com).
Not affiliated with Digi International.
"""

import random
import re
import time
from datetime import timedelta
from statistics import mean, pstdev

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

# ────────────────────────────── constants ──────────────────────────────

C2_DST = "203.0.113.77"  # RFC 5737 TEST-NET-3 (documentation range, safe for demos)

KILLCHAIN = ["Reconnaissance", "Command & Control", "Exfiltration", "Impact / Disruption"]
SEV_ORDER = ["Notice", "Medium", "High", "Critical"]
SEV_COLORS = {"Notice": "#38bdf8", "Medium": "#eab308", "High": "#f97316", "Critical": "#ef4444"}
SEV_DOT = {"Notice": "🔵", "Medium": "🟡", "High": "🟠", "Critical": "🔴"}
STATUS_COLORS = {
    "Normal": "#22c55e", "Watch": "#eab308", "Anomalous": "#f97316",
    "Critical": "#ef4444", "Isolated": "#a855f7", "Recovering": "#38bdf8",
}
FEED_COLORS = {"info": "#38bdf8", "warn": "#eab308", "crit": "#ef4444", "ok": "#22c55e"}
ZONES = {"North Field": 42, "South Field": 38, "Orchard": 25, "Nursery": 8, "Greenhouse A": 6}

RECOVERY_STAGES = [
    ("Isolation verified", 1, "Quarantine VLAN enforced; east-west and actuation traffic blocked."),
    ("Forensic snapshot", 2, "Volatile memory + config captured; chain-of-custody hash recorded."),
    ("Signed firmware reimage", 3, "Factory image verified against vendor signing key; flash rewritten."),
    ("Golden config restore", 2, "Irrigation schedules & endpoint allowlist restored from signed backup."),
    ("Credential rotation", 1, "MQTT certificates + API tokens rotated; old credentials revoked."),
    ("Staged reconnect (telemetry-only)", 2, "Read-only telemetry permitted; actuation commands still blocked."),
    ("Baseline relearn & watch", 3, "Behavioral baseline relearning; device placed on 24h heightened watch."),
]

HELP_MD = (
    "🤖 **AgriShield copilot** — I understand plain-English requests like:\n\n"
    "- **Farm status** — live threat overview\n"
    "- **IC-02** / **cameras** / **greenhouse** — device posture & baselines\n"
    "- **Why was IC-02 flagged?** — evidence & kill-chain explanation\n"
    "- **Show suspicious endpoints** — unauthorized destinations (IoCs)\n"
    "- **List incidents** — the incident queue\n"
    "- **Isolate IC-02** / **Recover IC-02** — response actions (simulated)\n"
    "- **Generate incident report** — full markdown report\n"
    "- **Trigger the scenario** — start the irrigation-controller demo\n\n"
    "_All analysis is local & deterministic — no API keys, no external calls._"
)

CSS = """
<style>
#MainMenu, footer {visibility: hidden;}
header[data-testid="stHeader"] {background: transparent;}
[data-testid="stAppViewContainer"] {
  background: radial-gradient(1200px 600px at 80% -10%, #12233f 0%, #0b1220 55%) fixed;
}
[data-testid="stSidebar"] {background: #0d1526; border-right: 1px solid #1e293b;}
[data-testid="stMetric"] {
  background: #101a2e; border: 1px solid #1f2b45; border-radius: 14px; padding: 12px 14px;
}
[data-testid="stMetricLabel"] {color: #94a3b8;}
.pill {padding: 3px 10px; border-radius: 999px; font-weight: 700; font-size: 12px; letter-spacing: .5px;}
.badge {padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 700;}
.live-dot {
  height: 9px; width: 9px; border-radius: 50%; background: #22c55e;
  display: inline-block; margin-right: 6px; animation: pulse 1.2s infinite;
}
@keyframes pulse {
  0% {box-shadow: 0 0 0 0 rgba(34,197,94,.6);}
  70% {box-shadow: 0 0 0 8px rgba(34,197,94,0);}
  100% {box-shadow: 0 0 0 0 rgba(34,197,94,0);}
}
.feedline {
  font-family: ui-monospace, Menlo, monospace; font-size: 12px;
  padding: 3px 0; border-bottom: 1px dashed #1e293b;
}
.small {font-size: 12px; color: #94a3b8;}
h1, h2, h3 {color: #e2e8f0;}
</style>
"""

# ────────────────────────────── small helpers ──────────────────────────────

def badge(text, color):
    return (f"<span class='badge' style='background:{color}22;color:{color};"
            f"border:1px solid {color}55'>{text}</span>")


def fmt_s(v):
    if v is None:
        return "—"
    return f"{v:.0f}s" if v < 120 else f"{v / 60:.1f}m"


def status_of(S, dev):
    if dev["isolated"]:
        rec = S.agx_recovery
        if rec and rec["device"] == dev["id"] and not rec["done"]:
            return "Recovering"
        return "Isolated"
    r = dev["risk"]
    if r >= 78:
        return "Critical"
    if r >= 55:
        return "Anomalous"
    if r >= 20:
        return "Watch"
    return "Normal"


def status_color(s):
    if s in STATUS_COLORS:
        return STATUS_COLORS[s]
    if s == "Open":
        return "#f97316"
    if s == "Contained":
        return "#a855f7"
    return "#22c55e"


def threat(S):
    mx = max((d["risk"] for d in S.agx_devices.values()), default=0.0)
    if mx >= 78:
        return "CRITICAL", "#ef4444"
    if mx >= 55:
        return "HIGH", "#f97316"
    if mx >= 20:
        return "ELEVATED", "#eab308"
    return "LOW", "#22c55e"


def severity_from_risk(r):
    if r >= 78:
        return "Critical"
    if r >= 55:
        return "High"
    if r >= 32:
        return "Medium"
    return "Notice"


def flows_df(S):
    if not S.agx_flows:
        return pd.DataFrame(columns=["ts", "device", "src", "dst", "label", "port",
                                     "proto", "bout", "bin", "allowed", "susp", "sig"])
    return pd.DataFrame(S.agx_flows)


def latest_campaign(S):
    camps = [i for i in S.agx_incidents.values() if i["kind"] == "campaign"]
    if not camps:
        return None
    return sorted(camps, key=lambda i: i["updated"], reverse=True)[0]


def feed(S, ts, level, text):
    S.agx_feed.append({"ts": ts, "level": level, "text": text})
    if len(S.agx_feed) > 80:
        S.agx_feed = S.agx_feed[-80:]


def agent(S, ts, name, thought, action, conf):
    S.agx_agents.append({"ts": ts, "agent": name, "thought": thought, "action": action, "conf": conf})
    if len(S.agx_agents) > 200:
        S.agx_agents = S.agx_agents[-200:]

# ────────────────────────────── device fleet ──────────────────────────────

def build_devices(rng):
    def mac():
        return "02:1B:%02X:%02X:%02X:%02X" % tuple(rng.randint(0, 255) for _ in range(4))

    def ep(dst, label, port, proto, w):
        return {"dst": dst, "label": label, "port": port, "proto": proto, "w": w}

    broker = ep("10.20.0.10", "Farm MQTT broker", 8883, "MQTT/TLS", 6)
    hist = ep("10.20.0.11", "Historian / TSDB", 8086, "HTTPS", 2)
    ntp = ep("10.20.0.12", "NTP (internal)", 123, "NTP", 1)
    ota = ep("10.20.0.13", "OTA update server", 443, "HTTPS", 1)
    soc = ep("10.20.0.14", "SOC collector", 6514, "syslog-TLS", 1)
    nvr = ep("10.20.0.15", "Video NVR", 554, "RTSP", 5)
    cloud = ep("cloud.agrivendor.example", "Vendor device cloud", 443, "HTTPS", 2)
    video = ep("video.farmsecure.example", "Camera vendor cloud", 443, "HTTPS", 1)
    lora = ep("10.20.0.2", "LoRa field gateway", 8883, "MQTT/TLS", 8)

    vendors = {"Irrigation": "AquaLogic", "Climate": "GreenCore", "Actuator": "GreenCore",
               "Camera": "OptiField", "Sensor": "TerraSense", "Gateway": "AgriLink", "PLC": "HydroDrive"}

    defs = [
        ("IC-01", "Irrigation Controller · North Field", "Irrigation", "🚿", "North Field", 42, "10.20.1.11", "2.4.1", [broker, hist, ntp, cloud], 900, 180, 2.0),
        ("IC-02", "Irrigation Controller · South Field", "Irrigation", "🚿", "South Field", 38, "10.20.1.12", "2.4.1", [broker, hist, ntp, cloud], 900, 180, 2.0),
        ("IC-03", "Irrigation Controller · Orchard", "Irrigation", "🚿", "Orchard", 25, "10.20.1.13", "2.3.9", [broker, hist, ntp, cloud], 820, 160, 1.8),
        ("IC-04", "Irrigation Controller · Nursery", "Irrigation", "🚿", "Nursery", 8, "10.20.1.14", "2.4.1", [broker, hist, ntp, cloud], 640, 120, 1.5),
        ("GH-01", "Greenhouse Climate Controller", "Climate", "🌡️", "Greenhouse A", 6, "10.20.2.21", "5.1.0", [broker, hist, ntp, ota], 1200, 220, 2.4),
        ("GH-02", "Vent & Shade Actuator", "Actuator", "⚙️", "Greenhouse A", 6, "10.20.2.22", "5.1.0", [broker, ntp], 380, 80, 1.2),
        ("CAM-01", "Barn Camera", "Camera", "📷", "Barn", 0, "10.20.3.31", "7.2.3", [nvr, video, ntp], 45000, 9000, 3.0),
        ("CAM-02", "Greenhouse Camera", "Camera", "📷", "Greenhouse A", 6, "10.20.3.32", "7.2.3", [nvr, video, ntp], 45000, 9000, 3.0),
        ("CAM-03", "Perimeter Camera", "Camera", "📷", "Perimeter", 0, "10.20.3.33", "7.2.2", [nvr, video, ntp, ota], 42000, 8400, 3.0),
        ("SM-01", "Soil Moisture Array · North", "Sensor", "💧", "North Field", 42, "10.20.4.41", "1.8.0", [lora, broker], 240, 60, 1.0),
        ("SM-02", "Soil Moisture Array · South", "Sensor", "💧", "South Field", 38, "10.20.4.42", "1.8.0", [lora, broker], 240, 60, 1.0),
        ("WX-01", "Weather Station", "Sensor", "🌤️", "HQ Roof", 0, "10.20.4.45", "3.0.2", [broker, ntp], 500, 90, 1.0),
        ("GW-01", "Cellular Farm Gateway", "Gateway", "📡", "HQ", 0, "10.20.0.1", "4.7.0", [cloud, ntp, broker, soc], 26000, 6000, 6.0),
        ("GW-02", "LoRa Field Gateway", "Gateway", "📡", "Field Hut", 0, "10.20.0.2", "4.7.0", [broker, ntp, soc], 9000, 2200, 4.0),
        ("PU-01", "Pump Station PLC", "PLC", "🔧", "Pump House", 0, "10.20.1.50", "1.2.7", [broker, hist, ntp], 700, 120, 1.6),
    ]

    devices = {}
    for (did, name, typ, icon, zone, acres, ip, fw, eps, mb, sb, cpm) in defs:
        devices[did] = {
            "id": did, "name": name, "type": typ, "icon": icon, "zone": zone, "acres": acres,
            "ip": ip, "mac": mac(), "fw": fw, "vendor": vendors.get(typ, "AgriLink"),
            "endpoints": eps, "allow": {e["dst"] for e in eps} | {"10.20.99.1"},
            "mean_bpm": mb, "std_bpm": sb, "cpm": cpm,
            "risk": float(rng.uniform(2, 8)), "isolated": False, "last_seen": None,
        }
    return devices

# ────────────────────────────── telemetry generation ──────────────────────────────

def normal_device_tick(dev, dt, ts, rng, burst=False):
    n = max(1, int(round(max(0.2, rng.gauss(dev["cpm"], dev["cpm"] * 0.35)) * dt / 60.0)))
    total = max(40.0, rng.gauss(dev["mean_bpm"], dev["std_bpm"]) * dt / 60.0)
    if burst:
        total *= 4.6
    rows = []
    for _ in range(n):
        e = rng.choices(dev["endpoints"], weights=[x["w"] for x in dev["endpoints"]])[0]
        bout = int(max(20, total / n * rng.uniform(0.7, 1.3)))
        bin_ = int(bout * (0.12 if dev["type"] == "Camera" else rng.uniform(0.3, 0.9)))
        rows.append({
            "ts": ts + timedelta(seconds=rng.uniform(0, max(1, dt))),
            "device": dev["id"], "src": dev["ip"], "dst": e["dst"], "label": e["label"],
            "port": e["port"], "proto": e["proto"], "bout": bout, "bin": bin_,
            "allowed": True, "susp": False, "sig": "",
        })
    return rows, total


def attack_flows(S, dt, ts):
    """Synthetic adversarial telemetry for the scripted irrigation-controller scenario."""
    rng = S.agx_rng
    a = S.agx_attack
    dev = S.agx_devices[a["device"]]
    rows = []

    def flow(dst, label, port, proto, bout, bin_, sig):
        rows.append({
            "ts": ts + timedelta(seconds=rng.uniform(0, max(1, dt))),
            "device": dev["id"], "src": dev["ip"], "dst": dst, "label": label,
            "port": port, "proto": proto, "bout": int(bout), "bin": int(bin_),
            "allowed": False, "susp": True, "sig": sig,
        })

    if a["stage"] == "recon":
        targets = ["10.20.0.10", "10.20.2.21", "10.20.1.50", "10.20.3.31",
                   "10.20.0.2", "10.20.1.11", "10.20.4.45", "10.20.0.11"]
        for t in targets:
            flow(t, "Unapproved internal host", rng.choice([22, 23, 80, 502, 8080, 443]),
                 "TCP", rng.randint(60, 140), rng.randint(0, 60), "recon")
    elif a["stage"] in ("c2", "exfil") or (a["stage"] == "persist" and a["stage_tick"] % 2 == 0):
        flow(C2_DST, "UNREGISTERED · test endpoint", 4444, "TLS (unverified)",
             rng.randint(180, 260), rng.randint(60, 140), "c2")
        if a["stage"] == "exfil":
            for _ in range(3):
                flow(C2_DST, "UNREGISTERED · test endpoint", 4444, "TLS (unverified)",
                     max(500, rng.gauss(30000, 5000) * dt / 60.0), rng.randint(40, 120), "exfil")
    return rows

# ────────────────────────────── detection & incidents ──────────────────────────────

def ensure_incident(S, dev, kind, ts):
    key = (dev["id"], kind)
    if key in S.agx_inc_index:
        inc = S.agx_incidents[S.agx_inc_index[key]]
        return inc if inc["status"] == "Open" else None
    iid = f"INC-{S.agx_inc_seq}"
    S.agx_inc_seq += 1
    title = (f"Suspected compromise · {dev['name']}" if kind == "campaign"
             else f"Volume watch · {dev['name']}")
    inc = {
        "id": iid, "device": dev["id"], "kind": kind, "title": title,
        "severity": "Notice", "status": "Open", "opened": ts, "updated": ts,
        "events": [], "killchain": [], "iocs": [], "corr_note": "", "corr_done": False,
        "notes": [], "beacon_logged": False, "exfil_logged": False, "benign_logged": False,
        "first_signal_ts": ts,
    }
    S.agx_incidents[iid] = inc
    S.agx_inc_index[key] = iid
    feed(S, ts, "warn", f"{iid} opened · {title}")
    if kind == "campaign":
        agent(S, ts, "TriageAgent",
              f"New anomaly cluster on {dev['id']} ({dev['type']}, {dev['zone']}). "
              "Deviations from the 45-min behavioral baseline exceed detection gates.",
              "Open incident; begin evidence capture & kill-chain correlation", 0.88)
    return inc


def detect(S, rows, totals, dt, ts):
    dev_rows = {}
    for r in rows:
        dev_rows.setdefault(r["device"], []).append(r)
    auto = bool(st.session_state.get("auto_contain_tgl", False))

    for dev in S.agx_devices.values():
        did = dev["id"]
        rr = dev_rows.get(did, [])
        observed = totals.get(did, 0.0)
        expected = dev["mean_bpm"] * dt / 60.0
        sigma = max(dev["std_bpm"] * dt / 60.0, 1.0)
        z = (observed - expected) / sigma

        ext = sorted({r["dst"] for r in rr if (not r["allowed"]) and (not r["dst"].startswith("10."))})
        internal_bad = [r for r in rr if (not r["allowed"]) and r["dst"].startswith("10.")]
        burst = did == "CAM-03" and S.agx_benign["left"] > 0

        signals, add, chain = [], 0.0, set()
        benign_only = False

        if ext:
            add += 30
            signals.append(("Unapproved external endpoint",
                            f"{', '.join(ext)} — outside device allowlist", 30))
            chain.add("Command & Control")
        if internal_bad:
            add += 12
            signals.append(("Internal reconnaissance",
                            f"{len(internal_bad)} probes to unapproved internal hosts", 12))
            chain.add("Reconnaissance")
        if len({(r["dst"], r["port"]) for r in internal_bad}) >= 6:
            add += 22
            signals.append(("Port sweep", "6+ distinct host:port probes within one interval", 22))
            chain.add("Reconnaissance")
        if z > 3.5:
            if burst:
                add += 22
                signals.append(("Volume spike · vendor OTA",
                                f"{observed:.0f} B vs {expected:.0f} B expected (z={z:.1f}) — "
                                "destination is the approved update server", 22))
                benign_only = not ext and not internal_bad
            else:
                add += 22
                signals.append(("Traffic volume anomaly",
                                f"{observed:.0f} B vs {expected:.0f} B expected (z={z:.1f})", 22))
        if ext:
            track = S.agx_beacons.setdefault(did, {})
            for d in ext:
                lst = track.setdefault(d, [])
                lst.append(ts)
                if len(lst) > 40:
                    del lst[0]
                if len(lst) >= 4:
                    iv = [(lst[i] - lst[i - 1]).total_seconds() for i in range(1, len(lst))]
                    if pstdev(iv) <= max(0.6, 0.35 * mean(iv)):
                        add += 26
                        signals.append(("C2 beaconing pattern",
                                        f"{len(lst)} callbacks to {d} every ~{mean(iv):.0f}s "
                                        f"(jitter {pstdev(iv):.1f}s)", 26))
                        chain.add("Command & Control")
        if ext and observed > expected * 8:
            add += 28
            signals.append(("Data exfiltration pattern",
                            f"{observed:.0f} B staged to unapproved endpoint "
                            f"({observed / max(expected, 1):.0f}× baseline)", 28))
            chain.add("Exfiltration")

        dev["risk"] = min(100.0, dev["risk"] * 0.88 + add)
        if rr:
            dev["last_seen"] = ts

        if signals and add >= 12:
            kind = "notice" if benign_only else "campaign"
            inc = ensure_incident(S, dev, kind, ts)
            if inc:
                for (sname, sdetail, spts) in signals:
                    inc["events"].append({"ts": ts, "signal": sname, "detail": sdetail, "pts": spts})
                inc["events"] = inc["events"][-60:]
                inc["killchain"] = sorted(set(inc["killchain"]) | chain, key=KILLCHAIN.index)
                inc["iocs"] = sorted(set(inc["iocs"]) | set(ext))
                inc["updated"] = ts

                sev = severity_from_risk(dev["risk"]) if kind == "campaign" else "Notice"
                if SEV_ORDER.index(sev) > SEV_ORDER.index(inc["severity"]):
                    inc["severity"] = sev
                    feed(S, ts, "crit" if sev == "Critical" else "warn",
                         f"{inc['id']} escalated to {sev} · {did}")

                a = S.agx_attack
                if did == a["device"] and a["started_ts"] and a["first_detect_ts"] is None:
                    a["first_detect_ts"] = ts
                    S.agx_stats["mttd"] = max(0.0, (ts - a["started_ts"]).total_seconds())

                if ext and not inc["corr_done"]:
                    inc["corr_done"] = True
                    peers = sorted({r["device"] for r in S.agx_flows[-800:]
                                    if r["dst"] in ext and r["device"] != did})
                    inc["corr_note"] = (
                        f"IoC sweep across {len(S.agx_devices) - 1} peer devices: "
                        + (f"also seen from {', '.join(peers)} — possible lateral movement."
                           if peers else
                           "no other device contacted this endpoint. Lateral movement not observed."))
                    agent(S, ts, "TriageAgent", inc["corr_note"],
                          "Correlated endpoint IoC against fleet telemetry", 0.93)

                if any(s[0] == "C2 beaconing pattern" for s in signals) and not inc["beacon_logged"]:
                    inc["beacon_logged"] = True
                    agent(S, ts, "SentinelAgent",
                          f"Machine-regular callbacks from {did} to {ext[0]} — interval jitter ≈ 0s "
                          "is bot-like, not human or machine-telemetry driven.",
                          "Confirm C2 hypothesis; raise severity", 0.95)
                    inc["notes"].append(f"Beaconing confirmed to {ext[0]} (synthetic test endpoint).")

                if any(s[0] == "Data exfiltration pattern" for s in signals) and not inc["exfil_logged"]:
                    inc["exfil_logged"] = True
                    agent(S, ts, "ResponseAgent",
                          f"Outbound volume from {did} is {observed / max(expected, 1):.0f}× baseline "
                          "toward an unapproved endpoint. Hypothesis: staged exfiltration of farm "
                          "configuration/telemetry.",
                          "Recommend immediate quarantine + forensic snapshot", 0.92)
                    inc["notes"].append("ResponseAgent recommended quarantine (exfiltration pattern).")
                    feed(S, ts, "crit", f"Exfiltration pattern on {did} → {ext[0]}")

                if kind == "notice" and not inc["benign_logged"]:
                    inc["benign_logged"] = True
                    agent(S, ts, "TriageAgent",
                          f"{did} volume spike lands on the approved OTA endpoint inside a signed "
                          "update window. Likely firmware delivery, not an attack.",
                          "Classify as benign watch item; auto-close when window ends", 0.90)
                    inc["notes"].append("Matched signed vendor OTA window → classified benign.")

                if (auto and kind == "campaign" and inc["status"] == "Open"
                        and inc["severity"] in ("High", "Critical") and not dev["isolated"]):
                    contain_device(S, did, by="ResponseAgent (auto)")


def contain_device(S, dev_id, by="Operator"):
    dev = S.agx_devices.get(dev_id)
    if not dev:
        return f"Unknown device {dev_id}."
    if dev["isolated"]:
        return f"{dev_id} is already quarantined."
    ts = S.agx_now
    dev["isolated"] = True
    msg = f"{dev_id} quarantined to VLAN-99 (forensic-only). Actuation & east-west traffic blocked."
    for inc in S.agx_incidents.values():
        if inc["device"] == dev_id and inc["kind"] == "campaign" and inc["status"] == "Open":
            inc["status"] = "Contained"
            inc["updated"] = ts
            inc["notes"].append(f"Contained by {by}.")
            if S.agx_stats["mttc"] is None and inc.get("first_signal_ts"):
                S.agx_stats["mttc"] = max(0.0, (ts - inc["first_signal_ts"]).total_seconds())
    a = S.agx_attack
    if a["device"] == dev_id and a["stage"] not in ("idle", "contained"):
        a["stage"] = "contained"
    feed(S, ts, "ok", msg)
    agent(S, ts, "ResponseAgent",
          f"Containment executed by {by}. C2 channel severed; irrigation schedules for "
          f"{dev['zone']} fail over to manual/peer controller.",
          "Stage recovery playbook; preserve forensic image", 0.96)
    return msg


def start_recovery(S, dev_id):
    dev = S.agx_devices.get(dev_id)
    if not dev:
        return False, f"Unknown device {dev_id}."
    if not dev["isolated"]:
        return False, f"{dev_id} is not in quarantine. Contain it first (Incidents tab, or ask me to isolate it)."
    if S.agx_recovery and not S.agx_recovery["done"]:
        return False, "A recovery playbook is already running."
    ts = S.agx_now
    S.agx_recovery = {"device": dev_id, "stage": 0, "t": 0, "log": [],
                      "started": ts, "done": False, "completed": None}
    for inc in S.agx_incidents.values():
        if inc["device"] == dev_id and inc["kind"] == "campaign" and inc["status"] == "Contained":
            inc["status"] = "Recovering"
            inc["updated"] = ts
    feed(S, ts, "info", f"Recovery playbook started for {dev_id}")
    agent(S, ts, "RecoveryAgent",
          f"Playbook PB-IRR-01 engaged for {dev_id}: isolate → snapshot → signed reimage → "
          "golden config → credential rotation → staged reconnect → relearn.",
          "Execute stages with verification gates", 0.94)
    return True, f"Recovery playbook started for {dev_id}. Watch the 🧪 Recovery Lab."


def advance_recovery(S, ts):
    rec = S.agx_recovery
    if not rec or rec["done"]:
        return
    dev = S.agx_devices[rec["device"]]
    name, dur, detail = RECOVERY_STAGES[rec["stage"]]
    if rec["t"] == 0:
        rec["log"].append(f"[{ts.strftime('%H:%M:%S')}] ▶ {name} — {detail}")
    rec["t"] += 1
    if rec["t"] >= dur:
        rec["log"].append(f"[{ts.strftime('%H:%M:%S')}] ✔ {name} complete")
        rec["stage"] += 1
        rec["t"] = 0
        if rec["stage"] >= len(RECOVERY_STAGES):
            rec["done"] = True
            rec["completed"] = ts
            dev["isolated"] = False
            dev["risk"] = 8.0
            for inc in S.agx_incidents.values():
                if (inc["device"] == dev["id"] and inc["kind"] == "campaign"
                        and inc["status"] in ("Contained", "Recovering")):
                    inc["status"] = "Recovered"
                    inc["updated"] = ts
                    inc["notes"].append("Recovery verified; baseline relearning active (24h watch).")
                    if S.agx_stats["mttr"] is None:
                        S.agx_stats["mttr"] = max(0.0, (ts - inc["opened"]).total_seconds())
            feed(S, ts, "ok", f"{dev['id']} restored to service · telemetry verified · 24h heightened watch")
            agent(S, ts, "RecoveryAgent",
                  f"{dev['id']} rejoined production. Firmware signature verified, credentials "
                  "rotated, allowlist enforced. Residual risk: low.",
                  "Close incident; keep 24h heightened monitoring", 0.97)
            S.agx_celebrate = True
    rec["log"] = rec["log"][-40:]

# ────────────────────────────── simulation engine ──────────────────────────────

def advance_tick(S, dt=5):
    S.agx_tick += 1
    ts = S.agx_now + timedelta(seconds=dt)
    S.agx_now = ts
    rng = S.agx_rng
    tick = S.agx_tick

    b = S.agx_benign
    if tick == b["at"]:
        b["left"] = 3
        feed(S, ts, "info", "Approved OTA window opened for CAM-03 (vendor signature on file)")

    a = S.agx_attack
    if a["stage"] == "idle" and (a["manual"] or tick >= a["auto_at"]):
        a["stage"] = "recon"
        a["stage_tick"] = 0
        a["started_ts"] = ts - timedelta(seconds=dt)
        a["manual"] = False

    rows, totals = [], {}
    for dev in S.agx_devices.values():
        if dev["isolated"]:
            rows.append({"ts": ts, "device": dev["id"], "src": dev["ip"], "dst": "10.20.99.1",
                         "label": "Quarantine VLAN · forensic collector", "port": 6514,
                         "proto": "syslog-TLS", "bout": 96, "bin": 24,
                         "allowed": True, "susp": False, "sig": "quarantine"})
            totals[dev["id"]] = 96.0
            continue
        burst = dev["id"] == "CAM-03" and b["left"] > 0
        rr, tot = normal_device_tick(dev, dt, ts, rng, burst=burst)
        rows.extend(rr)
        totals[dev["id"]] = tot

    if a["stage"] in ("recon", "c2", "exfil", "persist"):
        ar = attack_flows(S, dt, ts)
        rows.extend(ar)
        totals[a["device"]] = totals.get(a["device"], 0.0) + sum(r["bout"] for r in ar)

    S.agx_flows.extend(rows)
    if len(S.agx_flows) > 6000:
        S.agx_flows = S.agx_flows[-6000:]

    detect(S, rows, totals, dt, ts)

    if b["left"] > 0:
        b["left"] -= 1
        if b["left"] == 0:
            iid = S.agx_inc_index.get(("CAM-03", "notice"))
            if iid:
                inc = S.agx_incidents[iid]
                if inc["status"] == "Open":
                    inc["status"] = "Resolved · benign"
                    inc["updated"] = ts
                    agent(S, ts, "TriageAgent",
                          "CAM-03 OTA window closed; transfer profile matched signed firmware "
                          "delivery. Closing watch item as benign.",
                          "Resolve notice; keep baseline", 0.91)
                    feed(S, ts, "ok", "CAM-03 volume watch resolved · benign OTA")

    if a["stage"] in ("recon", "c2", "exfil"):
        a["stage_tick"] += 1
        if a["stage_tick"] >= {"recon": 2, "c2": 6, "exfil": 4}[a["stage"]]:
            a["stage"] = {"recon": "c2", "c2": "exfil", "exfil": "persist"}[a["stage"]]
            a["stage_tick"] = 0
    elif a["stage"] == "persist":
        a["stage_tick"] += 1

    advance_recovery(S, ts)


def gen_history(S):
    rng = S.agx_rng
    start = S.agx_now
    for m in range(45, 0, -1):
        ts = start - timedelta(minutes=m)
        for dev in S.agx_devices.values():
            rr, _ = normal_device_tick(dev, 60, ts, rng)
            S.agx_flows.extend(rr)
            dev["last_seen"] = ts


def seed_history_incident(S):
    ts0 = S.agx_now - timedelta(minutes=38)
    ts1 = S.agx_now - timedelta(minutes=31)
    iid = f"INC-{S.agx_inc_seq}"
    S.agx_inc_seq += 1
    S.agx_incidents[iid] = {
        "id": iid, "device": "GW-01", "kind": "ops",
        "title": "DNS misconfiguration · Cellular Farm Gateway",
        "severity": "Medium", "status": "Resolved", "opened": ts0, "updated": ts1,
        "events": [
            {"ts": ts0, "signal": "Unapproved external endpoint",
             "detail": "198.51.100.9 (typo in NTP pool config) — blocked by allowlist", "pts": 30},
            {"ts": ts1, "signal": "Config correction",
             "detail": "NTP pool restored via signed config push", "pts": 0},
        ],
        "killchain": [], "iocs": ["198.51.100.9"],
        "corr_note": "Single-device misconfiguration; no lateral indicators.",
        "corr_done": True,
        "notes": ["TriageAgent: typo in NTP pool FQDN; corrected via config push. No compromise."],
        "beacon_logged": True, "exfil_logged": True, "benign_logged": True,
        "first_signal_ts": ts0,
    }
    feed(S, ts1, "ok", f"{iid} resolved · GW-01 DNS misconfiguration corrected")


def init_state(force=False):
    S = st.session_state
    if force:
        for k in list(S.keys()):
            if k.startswith("agx_") or k in ("speed_sel", "auto_contain_tgl"):
                del S[k]
    if S.get("agx_ready"):
        return
    rng = random.Random(42)
    S.agx_rng = rng
    S.agx_devices = build_devices(rng)
    S.agx_now = pd.Timestamp.now().floor("min")
    S.agx_tick = 0
    S.agx_running = True
    S.agx_flows = []
    S.agx_feed = []
    S.agx_agents = []
    S.agx_incidents = {}
    S.agx_inc_index = {}
    S.agx_inc_seq = 2401
    S.agx_attack = {"device": "IC-02", "stage": "idle", "stage_tick": 0, "auto_at": 12,
                    "manual": False, "started_ts": None, "first_detect_ts": None}
    S.agx_benign = {"at": 4, "left": 0}
    S.agx_recovery = None
    S.agx_beacons = {}
    S.agx_stats = {"mttd": None, "mttc": None, "mttr": None}
    S.agx_chat = [{"role": "assistant",
                   "content": "👋 I'm the AgriShield copilot. The farm is live — ask me things like "
                              "**\"Farm status\"**, **\"Why was IC-02 flagged?\"**, **\"Isolate IC-02\"**, "
                              "**\"Recover IC-02\"**, or **\"Generate incident report\"**."}]
    S.agx_pending_q = None
    S.agx_last_wall = 0.0
    S.agx_celebrate = False
    gen_history(S)
    seed_history_incident(S)
    feed(S, S.agx_now, "info",
         "Demo initialized · 45 min telemetry backfilled · 15 devices baselined · simulation running")
    agent(S, S.agx_now, "SentinelAgent",
          "Behavioral baselines trained (45 min) for 15 authorized devices; allowlists loaded; "
          "beacon-jitter and z-score gates armed.",
          "Begin continuous monitoring", 0.97)
    S.agx_ready = True

# ────────────────────────────── charts ──────────────────────────────

def traffic_fig(S):
    df = flows_df(S)
    fig = go.Figure()
    if not df.empty:
        win = df[df["ts"] >= S.agx_now - timedelta(minutes=30)].copy()
        if not win.empty:
            win["kb"] = win["bout"] / 1024.0
            g = win.groupby([pd.Grouper(key="ts", freq="1min"), "susp"])["kb"].sum().unstack(fill_value=0.0)
            for col in (False, True):
                if col not in g.columns:
                    g[col] = 0.0
            fig.add_trace(go.Scatter(x=g.index, y=g[False], name="Benign KB/min", mode="lines",
                                     stackgroup="one", line=dict(color="#22c55e", width=1.5),
                                     fillcolor="rgba(34,197,94,0.20)"))
            fig.add_trace(go.Scatter(x=g.index, y=g[True], name="Suspicious KB/min", mode="lines",
                                     stackgroup="one", line=dict(color="#ef4444", width=1.5),
                                     fillcolor="rgba(239,68,68,0.35)"))
    fig.update_layout(template="plotly_dark", height=260, margin=dict(l=10, r=10, t=30, b=10),
                      paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      legend=dict(orientation="h", y=1.15), hovermode="x unified",
                      title=dict(text="Network throughput · last 30 min", font=dict(size=13)))
    return fig


def risk_fig(S):
    devs = sorted(S.agx_devices.values(), key=lambda d: d["risk"], reverse=True)[:8]
    fig = go.Figure(go.Bar(
        x=[d["risk"] for d in devs],
        y=[f"{d['icon']} {d['id']}" for d in devs],
        orientation="h",
        marker_color=[STATUS_COLORS[status_of(S, d)] for d in devs],
        text=[f"{d['risk']:.0f}" for d in devs], textposition="auto",
    ))
    fig.update_layout(template="plotly_dark", height=260, margin=dict(l=10, r=10, t=30, b=10),
                      paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      xaxis=dict(range=[0, 100], title="Risk score"),
                      title=dict(text="Device risk · top 8", font=dict(size=13)))
    fig.update_yaxes(autorange="reversed")
    return fig


def device_fig(S, did):
    d = S.agx_devices[did]
    df = flows_df(S)
    fig = go.Figure()
    if not df.empty:
        win = df[(df["device"] == did) & (df["ts"] >= S.agx_now - timedelta(minutes=20))]
        if not win.empty:
            s = win.groupby(pd.Grouper(key="ts", freq="1min"))["bout"].sum() / 1024.0
            fig.add_trace(go.Scatter(x=s.index, y=s.values, mode="lines",
                                     name="Observed KB/min", line=dict(color="#38bdf8", width=2)))
    fig.add_hline(y=d["mean_bpm"] / 1024.0, line_dash="dash", line_color="#22c55e",
                  annotation_text="baseline mean")
    fig.update_layout(template="plotly_dark", height=240, margin=dict(l=10, r=10, t=30, b=10),
                      paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      title=dict(text=f"{did} · observed vs baseline (20 min)", font=dict(size=13)),
                      showlegend=False)
    return fig


def beacon_fig(S, did):
    track = S.agx_beacons.get(did) or {}
    if not track:
        return None
    dst = max(track, key=lambda k: len(track[k]))
    lst = track[dst]
    if len(lst) < 3:
        return None
    iv = [(lst[i] - lst[i - 1]).total_seconds() for i in range(1, len(lst))]
    fig = go.Figure(go.Scatter(x=lst[1:], y=iv, mode="lines+markers",
                               line=dict(color="#ef4444", width=2), marker=dict(size=6)))
    fig.update_layout(template="plotly_dark", height=190, margin=dict(l=10, r=10, t=30, b=10),
                      paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      title=dict(text=f"Callback intervals to {dst} · jitter ≈ {pstdev(iv):.1f}s (bot-like)",
                                 font=dict(size=12)),
                      yaxis_title="seconds", showlegend=False)
    return fig

# ────────────────────────────── NLP copilot ──────────────────────────────

def find_device(S, ql):
    m = re.search(r"\b(ic|gh|cam|sm|gw|wx|pu)[\s\-_]?0?(\d{1,2})\b", ql)
    if m:
        did = f"{m.group(1).upper()}-{int(m.group(2)):02d}"
        if did in S.agx_devices:
            return S.agx_devices[did]
    kw = [("irrigation", "IC"), ("camera", "CAM"), ("greenhouse", "GH"), ("climate", "GH"),
          ("gateway", "GW"), ("soil", "SM"), ("moisture", "SM"), ("weather", "WX"), ("pump", "PU")]
    for k, pref in kw:
        if k in ql:
            cands = [d for d in S.agx_devices.values() if d["id"].startswith(pref)]
            if not cands:
                continue
            if pref == "IC" and S.agx_attack["stage"] != "idle":
                return S.agx_devices[S.agx_attack["device"]]
            hot = [d for d in cands if d["risk"] >= 20 or d["isolated"]]
            return hot[0] if hot else cands[0]
    return None


def status_md(S):
    level, _ = threat(S)
    online = sum(1 for d in S.agx_devices.values() if not d["isolated"])
    opens = [i for i in S.agx_incidents.values() if i["status"] == "Open"]
    df = flows_df(S)
    nsusp = 0
    if not df.empty:
        nsusp = int(((df["ts"] >= S.agx_now - timedelta(minutes=5)) & df["susp"]).sum())
    lines = [f"**Threat level: {level}** · {online}/{len(S.agx_devices)} devices online · "
             f"{len(opens)} open incident(s) · {nsusp} suspicious flows in the last 5 sim-minutes."]
    camp = latest_campaign(S)
    if camp:
        chain = ", ".join(camp["killchain"]) or "triage"
        lines.append(f"Lead incident **{camp['id']}** ({camp['severity']}, {camp['status']}) on "
                     f"**{camp['device']}** — kill chain: {chain}.")
    if S.agx_stats["mttd"] is not None:
        lines.append(f"Detection speed so far: **MTTD {fmt_s(S.agx_stats['mttd'])}**.")
    lines.append("Ask **\"why was IC-02 flagged?\"** for the full evidence chain.")
    return "\n\n".join(lines)


def device_md(S, d):
    stt = status_of(S, d)
    eps = ", ".join(f"{e['dst']}:{e['port']}" for e in d["endpoints"])
    df = flows_df(S)
    n = 0
    if not df.empty:
        n = int(((df["device"] == d["id"]) & df["susp"]
                 & (df["ts"] >= S.agx_now - timedelta(minutes=5))).sum())
    incs = [i for i in S.agx_incidents.values() if i["device"] == d["id"] and i["status"] == "Open"]
    inc_line = (f"Open incident: **{incs[0]['id']}** ({incs[0]['severity']})" if incs
                else "No open incidents.")
    return (f"**{d['icon']} {d['id']} · {d['name']}**\n\n"
            f"- Status: **{stt}** · risk **{d['risk']:.0f}/100**\n"
            f"- Zone: {d['zone']} · IP `{d['ip']}` · firmware {d['fw']} ({d['vendor']})\n"
            f"- Baseline: {d['mean_bpm']} ± {d['std_bpm']} B/min, ~{d['cpm']:.1f} conns/min\n"
            f"- Allowlist: {eps}\n"
            f"- Suspicious flows (5 min): {n}\n"
            f"- {inc_line}")


def explain_md(S, d):
    incs = [i for i in S.agx_incidents.values() if i["device"] == d["id"] and i["kind"] == "campaign"]
    if not incs:
        return (f"**{d['id']}** has no security incident. Current risk **{d['risk']:.0f}/100** "
                f"({status_of(S, d)}). Detection gates: endpoint allowlist, volume z > 3.5σ, "
                "beacon-jitter analysis, and port-sweep detection.")
    inc = sorted(incs, key=lambda i: i["updated"], reverse=True)[0]
    uniq = {}
    for e in inc["events"]:
        uniq[e["signal"]] = e
    ev = "\n".join(f"- **{k}** — {v['detail']}" for k, v in uniq.items())
    chain = " → ".join(inc["killchain"]) or "triage"
    beacon_line = ""
    track = S.agx_beacons.get(d["id"]) or {}
    if track:
        dst = max(track, key=lambda k: len(track[k]))
        lst = track[dst]
        if len(lst) >= 3:
            iv = [(lst[i] - lst[i - 1]).total_seconds() for i in range(1, len(lst))]
            beacon_line = (f"\n\n**Beacon analysis:** {len(lst)} callbacks to `{dst}` every "
                           f"~{mean(iv):.0f}s with jitter {pstdev(iv):.1f}s — machine-regular, "
                           "a strong C2 indicator.")
    notes = "\n".join(f"- {n}" for n in inc["notes"][-4:]) or "- (triage in progress)"
    nxt = ("Contain the device (say **\"isolate " + d["id"] + "\"**), then run recovery."
           if inc["status"] == "Open" else
           "Run the 🧪 recovery playbook to restore the device." if inc["status"] == "Contained"
           else "Device restored — keep 24h heightened monitoring.")
    return (f"### Why {d['id']} was flagged — {inc['id']}\n\n"
            f"**Verdict:** {inc['severity']} severity · status **{inc['status']}** · "
            f"kill chain: **{chain}**\n\n**Evidence:**\n{ev}{beacon_line}\n\n"
            f"**Agent notes:**\n{notes}\n\n**Recommended next step:** {nxt}")


def endpoints_md(S):
    df = flows_df(S)
    if df.empty:
        return "No telemetry yet."
    bad = df[(df["allowed"] == False) & (df["dst"].str.startswith("10.") == False)]
    if bad.empty:
        return "✅ No unauthorized external endpoints in the retained telemetry window."
    rows = ["| Endpoint | Flows | Devices | Ports | First seen | Last seen |",
            "|---|---|---|---|---|---|"]
    for dst, grp in bad.groupby("dst"):
        devs = ", ".join(sorted(set(grp["device"])))
        ports = ", ".join(str(p) for p in sorted(set(grp["port"])))
        rows.append(f"| `{dst}` | {len(grp)} | {devs} | {ports} | "
                    f"{grp['ts'].min().strftime('%H:%M:%S')} | {grp['ts'].max().strftime('%H:%M:%S')} |")
    return ("**Unauthorized external destinations (IoCs):**\n\n" + "\n".join(rows) +
            "\n\n_`203.0.113.0/24` is RFC 5737 TEST-NET-3 — a documentation range used "
            "safely in this demo. In production, block these at the farm gateway egress._")


def incidents_md(S):
    incs = sorted(S.agx_incidents.values(), key=lambda i: i["updated"], reverse=True)
    if not incs:
        return "No incidents recorded."
    lines = []
    for i in incs:
        lines.append(f"- {SEV_DOT[i['severity']]} **{i['id']}** · {i['title']} · "
                     f"**{i['severity']}** · {i['status']} · updated {i['updated'].strftime('%H:%M:%S')}")
    return "**Incident queue:**\n\n" + "\n".join(lines) + \
        "\n\nOpen 🚨 **Incidents** for evidence tables, kill-chain view, and report downloads."


def baseline_md(S, d):
    eps = "\n".join(f"| `{e['dst']}` | {e['label']} | {e['port']} | {e['proto']} |"
                    for e in d["endpoints"])
    return (f"**Behavioral baseline · {d['icon']} {d['id']} ({d['name']})**\n\n"
            f"- Expected volume: **{d['mean_bpm']} ± {d['std_bpm']} B/min** "
            f"(anomaly gate: z > 3.5σ per interval)\n"
            f"- Expected connections: ~{d['cpm']:.1f}/min\n"
            f"- Beacon gate: callback-interval jitter ≤ 35% of mean flags machine-regular C2\n\n"
            f"**Allowed endpoints:**\n\n| Endpoint | Role | Port | Protocol |\n|---|---|---|---|\n{eps}")


def build_report(S, inc):
    d = S.agx_devices[inc["device"]]
    s = S.agx_stats
    chain = " → ".join(inc["killchain"]) if inc["killchain"] else "n/a"
    ev = inc["events"][-12:]
    table = ("| Sim time | Signal | Evidence | Score |\n|---|---|---|---|\n" +
             "\n".join(f"| {e['ts'].strftime('%H:%M:%S')} | {e['signal']} | {e['detail']} | +{e['pts']} |"
                       for e in ev)) if ev else "_No evidence rows._"
    iocs = ", ".join(f"`{x}`" for x in inc["iocs"]) or "none"
    notes = "\n".join(f"- {n}" for n in inc["notes"]) or "- (no agent notes yet)"
    if inc["status"] == "Open":
        recs = ("1. Quarantine the device (one click, or ask the copilot).\n"
                "2. Block the IoC at the farm gateway egress.\n"
                "3. Capture volatile evidence before any reimage.\n"
                "4. Rotate device credentials after containment.")
    elif inc["status"] in ("Contained", "Recovering"):
        recs = ("1. Run the recovery playbook (🧪 Recovery Lab).\n"
                "2. Verify firmware signature & golden config.\n"
                "3. Rotate MQTT certificates / API tokens.\n"
                "4. Relearn the behavioral baseline under 24h watch.")
    else:
        recs = ("1. Keep 24h heightened monitoring on the restored device.\n"
                "2. Enforce egress allowlists at the farm gateway.\n"
                "3. Segment OT (irrigation/PLC) from the camera VLAN.\n"
                "4. Schedule quarterly restore drills.")
    impact = ("No actuation anomalies observed; irrigation schedules verified against the historian. "
              "Impact stage of the kill chain was not reached."
              if inc["status"] in ("Contained", "Recovered", "Recovering")
              else "Impact assessment pending — contain the device to prevent operational disruption.")
    return f"""# 🌾 AgriShield Incident Report — {inc['id']}

## 1. Executive summary
- **Title:** {inc['title']}
- **Severity:** {inc['severity']} · **Status:** {inc['status']}
- **Opened:** {inc['opened'].strftime('%Y-%m-%d %H:%M:%S')} (sim) · **Last update:** {inc['updated'].strftime('%H:%M:%S')} (sim)
- **Kill chain observed:** {chain}

## 2. Affected asset
- **Device:** {d['icon']} {d['id']} — {d['name']}
- **Zone:** {d['zone']} · **IP:** `{d['ip']}` · **MAC:** `{d['mac']}`
- **Firmware:** {d['fw']} ({d['vendor']})
- **Baseline:** {d['mean_bpm']} ± {d['std_bpm']} B/min

## 3. Evidence timeline (latest {len(ev)} events)
{table}

## 4. Indicators of compromise
{iocs}

## 5. Correlation
{inc['corr_note'] or 'Correlation pending.'}

## 6. Agent narrative
{notes}

## 7. Impact assessment
{impact}

## 8. Resilience metrics
MTTD **{fmt_s(s['mttd'])}** · MTTC **{fmt_s(s['mttc'])}** · MTTR **{fmt_s(s['mttr'])}**

## 9. Recommended actions
{recs}

---
_Synthetic demo report. All telemetry is generated in-process; endpoints use RFC 5737
documentation ranges. AgriShield is an independent demo — not affiliated with Digi International._
"""


def copilot_answer(S, q):
    ql = q.lower().strip()
    dev = find_device(S, ql)

    if re.search(r"\b(help|what can you do|commands)\b", ql):
        return HELP_MD
    if re.search(r"\b(trigger|start|simulate|run|launch)\b", ql) and \
       re.search(r"\b(attack|scenario|demo|simulation)\b", ql):
        a = S.agx_attack
        if a["stage"] == "idle":
            a["manual"] = True
            return ("🚨 Scenario armed. Within a couple of ticks, **IC-02 (South Field irrigation "
                    "controller)** will begin reconnaissance, then beacon to an unauthorized test "
                    "endpoint. Watch **📡 Live SOC**.")
        return f"The scenario is already in phase **{a['stage']}**. Check 🚨 Incidents for live evidence."
    if re.search(r"\b(isolate|quarantine|contain|block|disconnect)\b", ql):
        target = dev or (S.agx_devices[S.agx_attack["device"]] if latest_campaign(S) else None)
        if not target:
            return "Which device should I isolate? Try **\"Isolate IC-02\"**."
        msg = contain_device(S, target["id"], by="Operator (via copilot)")
        return f"🛡️ {msg}\n\nNext: say **\"Recover {target['id']}\"** or open 🧪 Recovery Lab."
    if re.search(r"\b(recover|restore|reimage|rebuild|bring back)\b", ql):
        target = dev or (S.agx_devices[S.agx_recovery["device"]] if S.agx_recovery else None)
        if not target:
            return "Which device should I recover? Try **\"Recover IC-02\"** after containment."
        ok, msg = start_recovery(S, target["id"])
        return ("🧪 " if ok else "ℹ️ ") + msg
    if "report" in ql:
        inc = latest_campaign(S)
        if inc is None and S.agx_incidents:
            inc = sorted(S.agx_incidents.values(), key=lambda i: i["updated"], reverse=True)[0]
        if not inc:
            return "No incidents to report yet. Say **\"trigger the scenario\"** to generate one."
        return build_report(S, inc) + "\n\n_Also available as a download in 🚨 Incidents._"
    if re.search(r"\b(why|explain|flagged|anomaly|anomalies|reason)\b", ql):
        return explain_md(S, dev or S.agx_devices[S.agx_attack["device"]])
    if re.search(r"\b(suspicious|unauthorized|endpoint|ioc|external)\b", ql):
        return endpoints_md(S)
    if re.search(r"\b(incident|alert)s?\b", ql):
        return incidents_md(S)
    if re.search(r"\b(baseline|normal behavior|expected)\b", ql):
        return baseline_md(S, dev or S.agx_devices["IC-02"])
    if re.search(r"\b(status|summary|overview|health|threat|how is|how are)\b", ql):
        return status_md(S)
    if dev:
        return device_md(S, dev)
    return ("I can help with **farm status**, **device details** (e.g. \"IC-02\"), "
            "**\"why was IC-02 flagged?\"**, **suspicious endpoints**, **incident lists**, "
            "**isolate/recover commands**, and **incident reports**. Try a suggestion button below.")

# ────────────────────────────── UI rendering ──────────────────────────────

def render_header(S):
    level, color = threat(S)
    c1, c2 = st.columns([3, 1.4])
    c1.markdown("<h1 style='margin-bottom:0'>🌾 AgriShield "
                "<span style='font-size:16px;color:#94a3b8'>· Smart Farm Cyber Defense Console</span></h1>",
                unsafe_allow_html=True)
    c1.caption("Live synthetic telemetry · anomaly detection · agentic triage · NLP copilot · recovery simulation")
    run_icon = "▶" if S.agx_running else "⏸"
    c2.markdown(
        f"<div style='text-align:right'>"
        f"<span class='pill' style='background:{color}22;color:{color};border:1px solid {color}66'>"
        f"THREAT · {level}</span><br>"
        f"<span class='live-dot'></span><span class='small'>LIVE · {S.agx_now.strftime('%H:%M:%S')} sim · "
        f"tick {S.agx_tick} {run_icon}</span></div>", unsafe_allow_html=True)


def render_live(S):
    if S.get("agx_celebrate"):
        S.agx_celebrate = False
        try:
            st.balloons()
        except Exception:
            pass
    df = flows_df(S)
    now = S.agx_now
    online = sum(1 for d in S.agx_devices.values() if not d["isolated"])
    nflows = int((df["ts"] >= now - timedelta(minutes=1)).sum()) if not df.empty else 0
    nsusp = int(((df["ts"] >= now - timedelta(minutes=5)) & df["susp"]).sum()) if not df.empty else 0
    open_incs = [i for i in S.agx_incidents.values() if i["status"] == "Open"]
    level, _ = threat(S)

    k = st.columns(5)
    k[0].metric("📟 Devices online", f"{online}/{len(S.agx_devices)}")
    k[1].metric("🔁 Flows / min", nflows)
    k[2].metric("🚩 Suspicious · 5 min", nsusp)
    k[3].metric("🚨 Open incidents", len(open_incs))
    k[4].metric("🛡️ Threat level", level)

    camp = latest_campaign(S)
    if camp and camp["status"] == "Open":
        cA, cB = st.columns([5, 1])
        if cB.button("🛡️ Contain now", key="quick_contain"):
            contain_device(S, camp["device"])
            st.toast(f"{camp['device']} quarantined", icon="🛡️")
        if camp["status"] == "Open":
            chain = " → ".join(camp["killchain"]) or "triage"
            cA.error(f"🚨 {camp['id']} · {camp['title']} · severity **{camp['severity']}** · kill chain: {chain}")
        else:
            cA.success(f"🛡️ {camp['device']} contained. Open 🧪 Recovery Lab to restore it.")
    elif camp and camp["status"] in ("Contained", "Recovering"):
        st.info(f"🧪 {camp['id']} · {camp['device']} is {camp['status'].lower()} — "
                "recovery playbook available/running in the Recovery Lab.")
    elif S.agx_stats.get("mttr") is not None:
        s = S.agx_stats
        st.success(f"✅ Incident handled end-to-end · MTTD {fmt_s(s['mttd'])} · "
                   f"MTTC {fmt_s(s['mttc'])} · MTTR {fmt_s(s['mttr'])}")

    c1, c2 = st.columns([2, 1])
    c1.plotly_chart(traffic_fig(S), width="stretch", config={"displayModeBar": False})
    c2.plotly_chart(risk_fig(S), width="stretch", config={"displayModeBar": False})

    c3, c4 = st.columns([2, 1])
    with c3:
        st.markdown("**📜 Live event feed**")
        box = st.container(height=240)
        for e in reversed(S.agx_feed[-24:]):
            col = FEED_COLORS[e["level"]]
            box.markdown(
                f"<div class='feedline'><span style='color:#64748b'>{e['ts'].strftime('%H:%M:%S')}"
                f"</span> <span class='badge' style='background:{col}22;color:{col}'>"
                f"{e['level'].upper()}</span> {e['text']}</div>", unsafe_allow_html=True)
    with c4:
        st.markdown("**🧠 Agent activity**")
        box2 = st.container(height=240)
        for a in reversed(S.agx_agents[-8:]):
            box2.markdown(f"**{a['agent']}** · `{a['conf']:.0%}`  \n{a['thought']}  \n→ _{a['action']}_")


def render_devices(S):
    rows = []
    for d in S.agx_devices.values():
        rows.append({
            "Device": f"{d['icon']} {d['id']}", "Name": d["name"], "Type": d["type"],
            "Zone": d["zone"], "IP": d["ip"], "Firmware": d["fw"],
            "Risk": round(d["risk"]), "Status": status_of(S, d),
            "Baseline B/min": f"{d['mean_bpm']} ± {d['std_bpm']}",
            "Allowed endpoints": len(d["endpoints"]),
            "Last seen": d["last_seen"].strftime("%H:%M:%S") if d["last_seen"] else "—",
        })
    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True, height=430)

    opts = [f"{d['icon']} {d['id']} — {d['name']}" for d in S.agx_devices.values()]
    sel = st.selectbox("Inspect device", opts, key="dev_detail_sel")
    did = sel.split(" ")[1]
    d = S.agx_devices[did]

    c1, c2 = st.columns([2, 1])
    c1.plotly_chart(device_fig(S, did), width="stretch", config={"displayModeBar": False})
    c1.markdown("**Allowed endpoints (allowlist)**")
    c1.dataframe(pd.DataFrame([{"Endpoint": e["dst"], "Role": e["label"],
                                "Port": e["port"], "Protocol": e["proto"]}
                               for e in d["endpoints"]]), width="stretch", hide_index=True)
    with c2:
        stt = status_of(S, d)
        c2.markdown(badge(stt, STATUS_COLORS[stt]), unsafe_allow_html=True)
        c2.metric("Risk score", f"{d['risk']:.0f}/100")
        c2.markdown(f"**Zone:** {d['zone']}  \n**IP:** `{d['ip']}`  \n**MAC:** `{d['mac']}`  \n"
                    f"**Firmware:** {d['fw']}  \n**Vendor:** {d['vendor']}")
        if d["isolated"]:
            c2.info("Quarantined · VLAN-99 forensic-only")

    df = flows_df(S)
    recent = df[df["device"] == did].tail(8)
    if not recent.empty:
        show = recent[["ts", "dst", "label", "port", "proto", "bout", "susp"]].copy()
        show["ts"] = show["ts"].dt.strftime("%H:%M:%S")
        st.markdown("**Recent flows**")
        st.dataframe(show, width="stretch", hide_index=True)


def render_incidents(S):
    incs = sorted(S.agx_incidents.values(), key=lambda i: i["updated"], reverse=True)
    if not incs:
        st.info("No incidents recorded.")
        return
    latest_open = next((i["id"] for i in incs if i["status"] == "Open"), None)
    for inc in incs:
        label = f"{SEV_DOT[inc['severity']]} {inc['id']} · {inc['title']} · {inc['status']}"
        with st.expander(label, expanded=(inc["id"] == latest_open)):
            d = S.agx_devices[inc["device"]]
            top = st.columns([2, 1, 1])
            top[0].markdown(badge(inc["severity"], SEV_COLORS[inc["severity"]]) + " " +
                            badge(inc["status"], status_color(inc["status"])), unsafe_allow_html=True)
            top[1].caption(f"Opened {inc['opened'].strftime('%H:%M:%S')}")
            top[2].caption(f"Updated {inc['updated'].strftime('%H:%M:%S')}")

            if inc["kind"] == "campaign":
                chain_txt = " → ".join(inc["killchain"]) if inc["killchain"] else "triage"
                prevented = "  ·  Impact prevented ✅" if inc["status"] in ("Contained", "Recovered", "Recovering") else ""
                st.progress(len(inc["killchain"]) / 4.0, text=f"Kill chain: {chain_txt}{prevented}")

            ev = pd.DataFrame([{"Time": e["ts"].strftime("%H:%M:%S"), "Signal": e["signal"],
                                "Evidence": e["detail"], "Score": e["pts"]}
                               for e in inc["events"][-14:]])
            if not ev.empty:
                st.dataframe(ev, width="stretch", hide_index=True, height=240)
            if inc["iocs"]:
                st.markdown("**IoCs (synthetic test ranges):** " +
                            " ".join(f"`{x}`" for x in inc["iocs"]))
            if inc["corr_note"]:
                st.caption("🔗 " + inc["corr_note"])
            if inc["kind"] == "campaign":
                bf = beacon_fig(S, inc["device"])
                if bf is not None:
                    st.plotly_chart(bf, width="stretch", config={"displayModeBar": False})
            if inc["notes"]:
                st.markdown("**Agent notes**")
                for n in inc["notes"][-5:]:
                    st.markdown(f"- {n}")

            b = st.columns(4)
            if inc["status"] == "Open" and inc["kind"] == "campaign" and not d["isolated"]:
                if b[0].button("🛡️ Contain device", key=f"contain_{inc['id']}"):
                    contain_device(S, d["id"])
                    st.toast("Device quarantined", icon="🛡️")
            if inc["status"] == "Open" and inc["kind"] == "notice":
                if b[0].button("✅ Mark benign", key=f"benign_{inc['id']}"):
                    inc["status"] = "Dismissed · benign"
                    inc["updated"] = S.agx_now
                    agent(S, S.agx_now, "TriageAgent",
                          f"{inc['id']} dismissed by operator as benign.", "Close watch item", 0.90)
            if inc["status"] == "Contained":
                if b[1].button("🧪 Start recovery", key=f"rec_{inc['id']}"):
                    ok, msg = start_recovery(S, d["id"])
                    st.toast(msg, icon="🧪")
            b[3].download_button("⬇️ Report (.md)", data=build_report(S, inc),
                                 file_name=f"{inc['id']}_report.md", mime="text/markdown",
                                 key=f"dl_{inc['id']}")


def render_copilot(S):
    if S.get("agx_pending_q"):
        q = S.agx_pending_q
        S.agx_pending_q = None
        S.agx_chat.append({"role": "user", "content": q})
        S.agx_chat.append({"role": "assistant", "content": copilot_answer(S, q)})

    left, right = st.columns([2, 1])
    with left:
        box = st.container(height=440)
        with st.form("copilot_form", clear_on_submit=True):
            fc1, fc2 = st.columns([5, 1])
            q = fc1.text_input("Ask the copilot", key="copilot_q", label_visibility="collapsed",
                               placeholder='Try: "Why was IC-02 flagged?" or "Isolate IC-02"')
            go_btn = fc2.form_submit_button("Ask ➤")
        if go_btn and q and q.strip():
            S.agx_chat.append({"role": "user", "content": q.strip()})
            S.agx_chat.append({"role": "assistant", "content": copilot_answer(S, q.strip())})

        sug = ["Farm status", "Why was IC-02 flagged?", "Show suspicious endpoints",
               "Isolate IC-02", "Recover IC-02", "Generate incident report"]
        r1 = st.columns(3)
        r2 = st.columns(3)
        for i, s in enumerate(sug):
            row = r1 if i < 3 else r2
            if row[i % 3].button(s, key=f"sug_{i}"):
                S.agx_pending_q = s

        if len(S.agx_chat) > 60:
            S.agx_chat = S.agx_chat[-60:]
        for m in S.agx_chat[-30:]:
            with box:
                with st.chat_message(m["role"]):
                    st.markdown(m["content"])
    with right:
        st.markdown("**🧠 Autonomous agent brain**")
        brain = st.container(height=440)
        for a in reversed(S.agx_agents[-14:]):
            brain.markdown(f"`{a['ts'].strftime('%H:%M:%S')}` **{a['agent']}** · `{a['conf']:.0%}`  \n"
                           f"{a['thought']}  \n→ _{a['action']}_")
        with st.expander("ℹ️ How the agents work"):
            st.markdown("Deterministic, on-device reasoning loop (no external LLM / API calls): "
                        "**Sentinel** watches baselines → **Triage** correlates evidence & kill chain → "
                        "**Response** recommends/executes containment → **Recovery** runs the restore "
                        "playbook. Confidence values are heuristic.")


def render_recovery(S):
    left, right = st.columns([1, 1])
    with left:
        st.markdown("### 🧪 Recovery playbook")
        rec = S.agx_recovery
        if rec:
            d = S.agx_devices[rec["device"]]
            total = sum(x[1] for x in RECOVERY_STAGES)
            done_ticks = sum(x[1] for x in RECOVERY_STAGES[:rec["stage"]]) + (0 if rec["done"] else rec["t"])
            frac = 1.0 if rec["done"] else min(0.99, done_ticks / total)
            stage_label = "Completed ✅" if rec["done"] else RECOVERY_STAGES[rec["stage"]][0]
            st.markdown(f"**{d['icon']} {d['id']} · {d['name']}**")
            st.progress(frac, text=f"{int(frac * 100)}% · {stage_label}")
            lines = []
            for i, (name, dur, detail) in enumerate(RECOVERY_STAGES):
                icon = "✅" if (rec["done"] or i < rec["stage"]) else ("🔄" if i == rec["stage"] else "⬜")
                lines.append(f"{icon} **{name}** — <span class='small'>{detail}</span>")
            st.markdown("  \n".join(lines), unsafe_allow_html=True)
            logbox = st.container(height=200)
            for ln in rec["log"][-14:]:
                logbox.markdown(f"<div class='feedline'>{ln}</div>", unsafe_allow_html=True)
            if rec["done"]:
                st.success(f"{d['id']} restored · firmware verified · credentials rotated · 24h watch active")
        else:
            iso = [d for d in S.agx_devices.values() if d["isolated"]]
            if iso:
                opts = [f"{d['icon']} {d['id']} — {d['name']}" for d in iso]
                sel = st.selectbox("Device in quarantine", opts, key="rec_dev_sel")
                did = sel.split(" ")[1]
                if st.button("🧪 Run recovery playbook", key="rec_start"):
                    ok, msg = start_recovery(S, did)
                    st.toast(msg, icon="🧪")
            else:
                st.info("No devices in quarantine. Contain a device from 🚨 Incidents "
                        "(or ask the copilot to isolate one), then run the playbook here.")
        st.markdown("#### ⏱️ Resilience scorecard")
        m = st.columns(3)
        m[0].metric("MTTD", fmt_s(S.agx_stats["mttd"]))
        m[1].metric("MTTC", fmt_s(S.agx_stats["mttc"]))
        m[2].metric("MTTR", fmt_s(S.agx_stats["mttr"]))
    with right:
        st.markdown("### 🌱 What-if: operational impact")
        st.caption("Illustrative agronomic model — estimate crop impact of detection/containment delays.")
        zone = st.selectbox("Irrigation zone", list(ZONES.keys()), index=1, key="wi_zone")
        dd = st.slider("Time to detect (min)", 0, 30, 5, key="wi_detect")
        cc = st.slider("Time to contain (min)", 0, 60, 15, key="wi_contain")
        reimage = 20
        downtime = dd + cc + reimage
        acres = ZONES[zone]
        deficit = downtime * acres * 11
        risk_pct = min(35.0, round(downtime * 4.2 / 60.0, 1))
        revenue = acres * 5200 * risk_pct / 100.0
        mm = st.columns(3)
        mm[0].metric("Irrigation downtime", f"{downtime} min")
        mm[1].metric("Water deficit", f"{deficit:,.0f} L")
        mm[2].metric("Yield risk", f"{risk_pct:.1f}%")
        st.metric("Estimated revenue at risk", f"${revenue:,.0f}")
        xs = list(range(0, 181, 5))
        ys = [min(35.0, x * 4.2 / 60.0) for x in xs]
        f = go.Figure()
        f.add_trace(go.Scatter(x=xs, y=ys, mode="lines", line=dict(color="#38bdf8"), name="Yield risk %"))
        f.add_trace(go.Scatter(x=[downtime], y=[risk_pct], mode="markers",
                               marker=dict(size=12, color="#ef4444"), name="Current plan"))
        f.update_layout(template="plotly_dark", height=230, margin=dict(l=10, r=10, t=30, b=10),
                        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                        xaxis_title="Total downtime (min)", yaxis_title="Yield risk %",
                        title=dict(text="Downtime vs. yield risk", font=dict(size=13)),
                        legend=dict(orientation="h", y=1.15))
        st.plotly_chart(f, width="stretch", config={"displayModeBar": False})


@st.fragment(run_every=2)
def dashboard():
    S = st.session_state
    if S.agx_running and (time.time() - S.agx_last_wall) >= 1.5:
        mult = {"1×": 1, "2×": 2, "4×": 4}.get(S.get("speed_sel", "1×"), 1)
        for _ in range(mult):
            advance_tick(S)
        S.agx_last_wall = time.time()

    render_header(S)
    t1, t2, t3, t4, t5 = st.tabs(["📡 Live SOC", "🗂️ Device Inventory", "🚨 Incidents",
                                  "🤖 AI Copilot", "🧪 Recovery Lab"])
    with t1:
        render_live(S)
    with t2:
        render_devices(S)
    with t3:
        render_incidents(S)
    with t4:
        render_copilot(S)
    with t5:
        render_recovery(S)
    st.divider()
    st.caption("🌾 AgriShield · synthetic defensive demo · all IPs/domains are documentation ranges · "
               "inspired by connected-agriculture IoT (digi.com) · not affiliated with Digi International")


def main():
    st.set_page_config(page_title="AgriShield · Smart Farm Cyber Defense",
                       page_icon="🌾", layout="wide", initial_sidebar_state="expanded")
    st.markdown(CSS, unsafe_allow_html=True)
    init_state()
    S = st.session_state

    with st.sidebar:
        st.markdown("## 🌾 AgriShield")
        st.caption("Defensive security for connected agriculture · 100% synthetic demo")
        if st.button("⏸ Pause simulation" if S.agx_running else "▶️ Resume simulation", key="run_btn"):
            S.agx_running = not S.agx_running
        st.select_slider("Simulation speed (sim-time per tick)", options=["1×", "2×", "4×"],
                         value="1×", key="speed_sel")
        st.toggle("🤖 Agent auto-containment", value=False, key="auto_contain_tgl",
                  help="Let the ResponseAgent quarantine devices automatically at High/Critical severity.")
        can_trig = S.agx_attack["stage"] == "idle"
        if st.button("🚨 Trigger irrigation scenario now", key="trig_btn", disabled=not can_trig):
            S.agx_attack["manual"] = True
            st.toast("Scenario armed — watch Live SOC", icon="🚨")
        if st.button("♻️ Reset demo", key="reset_btn"):
            init_state(force=True)
            st.rerun()
        st.divider()
        with st.expander("🎬 Demo storyline"):
            st.markdown(
                "1. **t+~8s** — CAM-03 firmware OTA burst → benign watch item (false-positive handling)\n"
                "2. **t+~24s** — IC-02 internal port sweep → incident opens\n"
                "3. **t+~35s** — C2 beaconing to `203.0.113.77:4444` (test endpoint) → severity escalates\n"
                "4. **t+~50s** — exfiltration pattern → Critical; agent recommends containment\n"
                "5. **You** contain → run 🧪 recovery → incident recovered, resilience metrics computed")
        with st.expander("🛡️ Safety & scope"):
            st.markdown(
                "- All telemetry is **synthetically generated in-process**.\n"
                "- No real networks are scanned, contacted, or monitored.\n"
                "- Unauthorized endpoints use **RFC 5737 documentation IPs** (TEST-NET).\n"
                "- Defensive tooling only; no exploit code.\n"
                "- Independent demo inspired by connected-ag IoT ecosystems (e.g., digi.com). "
                "**Not affiliated with Digi International.**")
        st.caption("No API keys · no external services · Streamlit only")

    dashboard()


if __name__ == "__main__":
    main()