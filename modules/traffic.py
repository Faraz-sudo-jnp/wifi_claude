# PASTE THE ENTIRE TRAFFIC.PY CODE HERE
"""
modules/traffic.py — Passive Traffic Analysis Engine
====================================================
Sniffs all traffic on the interface passively (zero TX).
Builds a comprehensive network picture without a MitM position.

Capabilities:
  • Device fingerprinting from traffic patterns (OS, device type)
  • Protocol breakdown per host
  • Cleartext credential detection (HTTP, FTP, Telnet)
  • DNS query logging and suspicious domain detection
  • Session mapping (who talks to whom, on which ports)
  • Bandwidth tracking per host
  • ARP table reconstruction
  • mDNS/SSDP service discovery
  • Live interactive dashboard with per-host drilldown
"""

import os
import re
import time
import socket
import struct
import threading
from datetime import datetime
from collections import defaultdict

try:
    from scapy.all import (
        sniff, ARP, IP, TCP, UDP, ICMP, DNS, DNSQR,
        Ether, Raw, Dot11, Dot11ProbeReq
    )
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False

# ── ANSI ─────────────────────────────────────────────────────────────────────
R   = "\033[1;31m"
Y   = "\033[1;33m"
G   = "\033[1;32m"
C   = "\033[1;36m"
B   = "\033[0;34m"
DIM = "\033[2m"
RST = "\033[0m"
BLD = "\033[1m"

BANNER = f"""{C}
  ╔══════════════════════════════════════════════════════════════════════════╗
  ║   PASSIVE TRAFFIC ANALYSIS ENGINE  v2.0  — Zero TX · Full Visibility   ║
  ╚══════════════════════════════════════════════════════════════════════════╝{RST}"""

# ── Suspicious domain patterns ────────────────────────────────────────────────
_SUSPICIOUS_DOMAINS = re.compile(
    r"(pastebin\.|ngrok\.|\.ru$|\.cn$|\.tk$|\.xyz$|bit\.ly|t\.co|"
    r"dyn\.dns|no-ip\.|\.onion|tor2web|cobalt|covenant|empire|meterpreter)",
    re.IGNORECASE
)

# ── Port → service name map ───────────────────────────────────────────────────
_PORT_NAMES = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 111: "RPC", 123: "NTP",
    135: "DCOM", 137: "NetBIOS", 138: "NetBIOS", 139: "SMB",
    143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS",
    445: "SMB", 465: "SMTPS", 514: "Syslog", 587: "SMTP",
    631: "IPP", 636: "LDAPS", 993: "IMAPS", 995: "POP3S",
    1080: "SOCKS", 1194: "OpenVPN", 1433: "MSSQL", 1723: "PPTP",
    3306: "MySQL", 3389: "RDP", 4444: "Metasploit?",
    5355: "LLMNR", 5353: "mDNS", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8080: "HTTP-alt",
    8443: "HTTPS-alt", 9200: "Elasticsearch", 27017: "MongoDB",
}

# ── OS fingerprinting patterns ────────────────────────────────────────────────
_OS_PATTERNS = [
    (re.compile(r"Windows", re.I),              "Windows"),
    (re.compile(r"iPhone|iPad|iOS",  re.I),     "iOS"),
    (re.compile(r"Android",          re.I),     "Android"),
    (re.compile(r"Linux",            re.I),     "Linux"),
    (re.compile(r"macOS|Mac OS X|Darwin", re.I),"macOS"),
    (re.compile(r"Ubuntu|Debian|Fedora|CentOS", re.I), "Linux"),
    (re.compile(r"Nintendo",         re.I),     "Nintendo"),
    (re.compile(r"Sony|PlayStation", re.I),     "PlayStation"),
    (re.compile(r"Xbox",             re.I),     "Xbox"),
]


# ─────────────────────────────────────────────────────────────────────────────
# Host record
# ─────────────────────────────────────────────────────────────────────────────

class HostRecord:
    """Per-host statistics and metadata."""

    def __init__(self, ip: str):
        self.ip           = ip
        self.mac          = ""
        self.hostname     = ""
        self.os_guess     = "Unknown"
        self.device_type  = ""
        self.vendor       = ""

        self.bytes_sent   = 0
        self.bytes_recv   = 0
        self.pkt_sent     = 0
        self.pkt_recv     = 0

        self.ports_seen   = set()          # set of (port, proto, direction)
        self.protocols    = defaultdict(int)  # proto_name → pkt count
        self.peers        = defaultdict(int)  # peer_ip → byte count
        self.dns_queries  = []             # list of (ts, qname)
        self.credentials  = []             # list of cred dicts
        self.alerts       = []             # list of alert strings

        self.first_seen   = datetime.now()
        self.last_seen    = datetime.now()

    def touch(self):
        self.last_seen = datetime.now()

    def age_str(self) -> str:
        delta = datetime.now() - self.first_seen
        s = int(delta.total_seconds())
        if s < 60:
            return f"{s}s"
        if s < 3600:
            return f"{s//60}m{s%60}s"
        return f"{s//3600}h{(s%3600)//60}m"

    def bandwidth_str(self) -> str:
        total = self.bytes_sent + self.bytes_recv
        if total < 1024:
            return f"{total}B"
        if total < 1048576:
            return f"{total/1024:.1f}KB"
        return f"{total/1048576:.1f}MB"

    def top_peers(self, n: int = 3) -> list:
        return sorted(self.peers.items(), key=lambda x: x[1], reverse=True)[:n]

    def top_ports(self, n: int = 5) -> list:
        port_counts = defaultdict(int)
        for port, proto, direction in self.ports_seen:
            port_counts[(port, proto)] += 1
        return sorted(port_counts.items(), key=lambda x: x[1], reverse=True)[:n]


# ─────────────────────────────────────────────────────────────────────────────
# Credential extractor (lightweight, no state — for passive sniff only)
# ─────────────────────────────────────────────────────────────────────────────

_RE_HTTP_BASIC = re.compile(rb"Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)", re.I)
_RE_HTTP_FORM  = re.compile(
    rb"(?:user(?:name)?|email|login|pass(?:word)?|passwd|pwd)=([^&\r\n ]{1,128})", re.I)
_RE_FTP_CRED   = re.compile(rb"^(?:USER|PASS) ([^\r\n]+)", re.I | re.M)
_RE_TELNET     = re.compile(rb"(?:login|password):\s*([^\r\n\x00-\x1f]{3,32})", re.I)


def _extract_creds(payload: bytes, src_ip: str, dst_ip: str,
                   sport: int, dport: int) -> list:
    creds = []
    try:
        # HTTP basic
        for m in _RE_HTTP_BASIC.finditer(payload):
            import base64
            try:
                dec = base64.b64decode(m.group(1)).decode("utf-8", errors="replace")
                if ":" in dec:
                    u, p = dec.split(":", 1)
                    creds.append({"proto": "HTTP-Basic", "user": u, "pass": p,
                                  "host": dst_ip, "port": dport})
            except Exception:
                pass

        # HTTP form
        if b"POST" in payload or b"application/x-www-form-urlencoded" in payload:
            for m in _RE_HTTP_FORM.finditer(payload):
                field = m.group(0).split(b"=")[0].decode("utf-8", errors="replace")
                val   = m.group(1).decode("utf-8", errors="replace")
                try:
                    import urllib.parse
                    val = urllib.parse.unquote_plus(val)
                except Exception:
                    pass
                creds.append({"proto": "HTTP-Form", "user": field, "pass": val,
                              "host": dst_ip, "port": dport})

        # FTP
        if sport == 21 or dport == 21:
            for m in _RE_FTP_CRED.finditer(payload):
                cmd = m.group(0)[:4].upper()
                val = m.group(1).decode("utf-8", errors="replace").strip()
                kind = "user" if cmd == b"USER" else "pass"
                creds.append({"proto": "FTP", kind: val,
                              "host": dst_ip, "port": 21})

        # Telnet
        if sport == 23 or dport == 23:
            for m in _RE_TELNET.finditer(payload):
                val = m.group(1).decode("utf-8", errors="replace")
                creds.append({"proto": "Telnet", "user": "?", "pass": val,
                              "host": dst_ip, "port": 23})
    except Exception:
        pass
    return creds


# ─────────────────────────────────────────────────────────────────────────────
# Traffic engine
# ─────────────────────────────────────────────────────────────────────────────

class TrafficEngine:
    """
    Core passive sniffer. Processes every packet and populates host records.
    Thread-safe — multiple display threads can read state concurrently.
    """

    def __init__(self, iface: str):
        self.iface      = iface
        self._lock      = threading.RLock()
        self._stop      = threading.Event()
        self.hosts      = {}       # ip → HostRecord
        self.arp_table  = {}       # ip → mac
        self.alerts     = []       # global alert list
        self.pkt_total  = 0
        self.bytes_total = 0
        self.start_time = datetime.now()

    def _get_or_create(self, ip: str) -> HostRecord:
        if ip not in self.hosts:
            self.hosts[ip] = HostRecord(ip)
        return self.hosts[ip]

    def _guess_os(self, payload: bytes, host: HostRecord):
        """Try to identify OS from HTTP User-Agent or other headers."""
        ua_m = re.search(rb"User-Agent:\s*([^\r\n]+)", payload, re.I)
        if ua_m:
            ua = ua_m.group(1).decode("utf-8", errors="replace")
            for pattern, os_name in _OS_PATTERNS:
                if pattern.search(ua):
                    host.os_guess = os_name
                    break

    def _check_suspicious(self, host: HostRecord, qname: str):
        if _SUSPICIOUS_DOMAINS.search(qname):
            alert = f"[!] {host.ip} queried suspicious domain: {qname}"
            host.alerts.append(alert)
            with self._lock:
                self.alerts.append((datetime.now().strftime("%H:%M:%S"),
                                    host.ip, alert))

    def _handle(self, pkt):
        try:
            with self._lock:
                self.pkt_total  += 1
                self.bytes_total += len(pkt)

            # ── ARP — build ip→mac table ──────────────────────────────────
            if pkt.haslayer(ARP):
                arp = pkt[ARP]
                if arp.psrc and arp.hwsrc:
                    with self._lock:
                        self.arp_table[arp.psrc] = arp.hwsrc
                        h = self._get_or_create(arp.psrc)
                        h.mac = arp.hwsrc
                        h.touch()

            if not pkt.haslayer(IP):
                return

            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            plen   = len(pkt)

            # Skip multicast/broadcast for host tracking
            if dst_ip.startswith("224.") or dst_ip == "255.255.255.255":
                with self._lock:
                    h = self._get_or_create(src_ip)
                    h.bytes_sent += plen
                    h.pkt_sent   += 1
                    h.touch()
                return

            with self._lock:
                src_h = self._get_or_create(src_ip)
                dst_h = self._get_or_create(dst_ip)
                src_h.bytes_sent += plen
                src_h.pkt_sent   += 1
                src_h.peers[dst_ip] += plen
                dst_h.bytes_recv += plen
                dst_h.pkt_recv   += 1
                dst_h.peers[src_ip] += plen
                src_h.touch()
                dst_h.touch()

                # MAC from Ether layer
                if pkt.haslayer(Ether):
                    if not src_h.mac:
                        src_h.mac = pkt[Ether].src
                    if not dst_h.mac:
                        dst_h.mac = pkt[Ether].dst

                # ARP table cross-reference
                if src_ip in self.arp_table and not src_h.mac:
                    src_h.mac = self.arp_table[src_ip]

            # ── DNS ───────────────────────────────────────────────────────
            if pkt.haslayer(DNS):
                dns = pkt[DNS]
                if dns.qr == 0 and dns.qd:
                    try:
                        qname = dns.qd.qname.decode("utf-8", errors="replace").rstrip(".")
                        ts    = datetime.now().strftime("%H:%M:%S")
                        with self._lock:
                            h = self._get_or_create(src_ip)
                            h.dns_queries.append((ts, qname))
                            if len(h.dns_queries) > 100:
                                h.dns_queries = h.dns_queries[-100:]
                            self._check_suspicious(h, qname)
                            src_h.protocols["DNS"] += 1
                    except Exception:
                        pass

                # Reverse DNS from responses
                if dns.qr == 1 and dns.an:
                    try:
                        qname = dns.qd.qname.decode("utf-8", errors="replace").rstrip(".")
                        # Extract PTR records for hostname resolution
                        an = dns.an
                        while an:
                            if hasattr(an, "rdata") and isinstance(an.rdata, bytes):
                                hostname = an.rdata.decode("utf-8", errors="replace").rstrip(".")
                                # Map IP to hostname if it's an A record
                                pass
                            an = an.payload if hasattr(an, "payload") else None
                    except Exception:
                        pass

            # ── TCP ───────────────────────────────────────────────────────
            if pkt.haslayer(TCP):
                tcp   = pkt[TCP]
                sport = tcp.sport
                dport = tcp.dport

                proto_name = _PORT_NAMES.get(dport) or _PORT_NAMES.get(sport) or "TCP"

                with self._lock:
                    src_h.ports_seen.add((dport, "tcp", "out"))
                    dst_h.ports_seen.add((sport, "tcp", "in"))
                    src_h.protocols[proto_name] += 1

                # Payload analysis
                if pkt.haslayer(Raw):
                    payload = bytes(pkt[Raw].load)

                    # OS fingerprinting
                    with self._lock:
                        self._guess_os(payload, src_h)

                    # Credential extraction
                    creds = _extract_creds(payload, src_ip, dst_ip, sport, dport)
                    if creds:
                        with self._lock:
                            for c in creds:
                                src_h.credentials.append(c)
                                # Global alert
                                self.alerts.append((
                                    datetime.now().strftime("%H:%M:%S"),
                                    src_ip,
                                    f"CREDENTIAL [{c['proto']}] {c.get('user','?')} : {c.get('pass','?')}"
                                ))

            # ── UDP ───────────────────────────────────────────────────────
            elif pkt.haslayer(UDP):
                udp   = pkt[UDP]
                sport = udp.sport
                dport = udp.dport
                proto_name = _PORT_NAMES.get(dport) or _PORT_NAMES.get(sport) or "UDP"
                with self._lock:
                    src_h.protocols[proto_name] += 1
                    src_h.ports_seen.add((dport, "udp", "out"))

            # ── ICMP ──────────────────────────────────────────────────────
            elif pkt.haslayer(ICMP):
                with self._lock:
                    src_h.protocols["ICMP"] += 1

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
            name="traffic-engine"
        )
        self._thread.start()

    def stop(self):
        self._stop.set()

    def get_hosts_sorted(self, key: str = "bytes") -> list:
        with self._lock:
            hosts = list(self.hosts.values())
        if key == "bytes":
            return sorted(hosts, key=lambda h: h.bytes_sent + h.bytes_recv, reverse=True)
        if key == "pkts":
            return sorted(hosts, key=lambda h: h.pkt_sent + h.pkt_recv, reverse=True)
        if key == "alerts":
            return sorted(hosts, key=lambda h: len(h.alerts), reverse=True)
        return sorted(hosts, key=lambda h: h.last_seen, reverse=True)


# ─────────────────────────────────────────────────────────────────────────────
# Dashboard renderer
# ─────────────────────────────────────────────────────────────────────────────

class TrafficDashboard:

    VIEWS = ["hosts", "dns", "alerts", "creds", "sessions"]

    def __init__(self, engine: TrafficEngine):
        self.engine  = engine
        self._view   = "hosts"
        self._detail = None    # selected host IP for drilldown
        self._stop   = threading.Event()

    def _render_hosts(self, hosts: list):
        print(f"\n  {C}HOSTS  ({len(hosts)}){RST}")
        print(f"  {'IP':<18} {'MAC':<18} {'OS':<12} {'BW':<10} "
              f"{'PKTS':>8} {'PORTS':>6} {'ALERTS':>7} {'AGE':>6}")
        print(f"  {'─'*90}")
        for h in hosts[:20]:
            alert_col = R if h.alerts else ""
            print(f"  {h.ip:<18} {h.mac[:17]:<18} {h.os_guess[:11]:<12} "
                  f"{h.bandwidth_str():<10} "
                  f"{h.pkt_sent + h.pkt_recv:>8} "
                  f"{len(h.ports_seen):>6} "
                  f"{alert_col}{len(h.alerts):>7}{RST} "
                  f"{h.age_str():>6}")

    def _render_dns(self, hosts: list):
        print(f"\n  {C}DNS QUERIES{RST}")
        print(f"  {'TIME':<10} {'SRC IP':<18} QUERY")
        print(f"  {'─'*70}")
        rows = []
        for h in hosts:
            for ts, qname in h.dns_queries:
                rows.append((ts, h.ip, qname))
        rows.sort(key=lambda x: x[0], reverse=True)
        for ts, ip, qname in rows[:25]:
            col = R if _SUSPICIOUS_DOMAINS.search(qname) else ""
            flag = " ⚠" if _SUSPICIOUS_DOMAINS.search(qname) else ""
            print(f"  {DIM}{ts}{RST}  {ip:<18} {col}{qname}{flag}{RST}")

    def _render_alerts(self):
        with self.engine._lock:
            alerts = list(self.engine.alerts[-25:])
        print(f"\n  {R}ALERTS  ({len(self.engine.alerts)} total){RST}")
        print(f"  {'─'*74}")
        for ts, ip, msg in reversed(alerts):
            print(f"  {DIM}{ts}{RST}  {Y}{ip:<18}{RST}  {msg}")

    def _render_creds(self, hosts: list):
        print(f"\n  {R}CAPTURED CREDENTIALS{RST}")
        print(f"  {'─'*74}")
        found = 0
        for h in hosts:
            for c in h.credentials:
                found += 1
                print(f"  {C}[{c['proto']}]{RST}  host={c.get('host','?')}  "
                      f"user={G}{c.get('user','?')}{RST}  "
                      f"pass={R}{c.get('pass','?')}{RST}")
        if not found:
            print(f"  {DIM}No credentials captured yet.{RST}")

    def _render_sessions(self, hosts: list):
        print(f"\n  {C}ACTIVE SESSIONS{RST}")
        print(f"  {'─'*74}")
        for h in hosts[:10]:
            if h.peers:
                peers_str = "  ".join(f"{ip}({v/1024:.1f}KB)" for ip, v in h.top_peers(3))
                ports_str = " ".join(
                    f"{_PORT_NAMES.get(p,str(p))}/{r}" for (p,r), _ in h.top_ports(4)
                )
                print(f"  {h.ip:<18} → {peers_str}")
                print(f"  {'':<18}   protocols: {', '.join(list(h.protocols.keys())[:5])}")
                print(f"  {'':<18}   ports: {ports_str}")
                print()

    def _render_detail(self, ip: str):
        with self.engine._lock:
            h = self.engine.hosts.get(ip)
        if not h:
            print(f"  {R}Host {ip} not found.{RST}")
            return

        print(f"\n  {C}HOST DETAIL: {ip}{RST}")
        print(f"  {'─'*60}")
        print(f"  MAC        : {h.mac}")
        print(f"  Hostname   : {h.hostname or 'unknown'}")
        print(f"  OS         : {h.os_guess}")
        print(f"  First seen : {h.first_seen.strftime('%H:%M:%S')}")
        print(f"  Last seen  : {h.last_seen.strftime('%H:%M:%S')}")
        print(f"  Sent       : {h.bytes_sent/1024:.1f}KB  ({h.pkt_sent} pkts)")
        print(f"  Recv       : {h.bytes_recv/1024:.1f}KB  ({h.pkt_recv} pkts)")

        print(f"\n  Protocols:")
        for proto, count in sorted(h.protocols.items(), key=lambda x: x[1], reverse=True)[:8]:
            print(f"    {proto:<14} {count} pkts")

        print(f"\n  Top peers:")
        for peer, bts in h.top_peers(5):
            print(f"    {peer:<18} {bts/1024:.1f}KB")

        print(f"\n  Recent DNS queries:")
        for ts, qname in h.dns_queries[-8:]:
            print(f"    {DIM}{ts}{RST}  {qname}")

        if h.credentials:
            print(f"\n  {R}Credentials ({len(h.credentials)}):{RST}")
            for c in h.credentials[:5]:
                print(f"    [{c['proto']}] user={c.get('user','?')} pass={c.get('pass','?')}")

        if h.alerts:
            print(f"\n  {R}Alerts:{RST}")
            for a in h.alerts:
                print(f"    {a}")

    def render(self):
        os.system("clear")
        print(BANNER)

        with self.engine._lock:
            total_hosts  = len(self.engine.hosts)
            total_pkts   = self.engine.pkt_total
            total_bytes  = self.engine.bytes_total
            total_alerts = len(self.engine.alerts)

        elapsed = int((datetime.now() - self.engine.start_time).total_seconds())
        pps     = total_pkts / max(elapsed, 1)

        print(f"\n  {DIM}{'─'*74}{RST}")
        print(f"  Interface : {C}{self.engine.iface}{RST}   "
              f"Elapsed: {elapsed}s   "
              f"Hosts: {C}{total_hosts}{RST}   "
              f"Pkts: {total_pkts}   "
              f"Rate: {pps:.1f}pps   "
              f"Alerts: {R if total_alerts else G}{total_alerts}{RST}")
        print(f"  {DIM}{'─'*74}{RST}")

        view_bar = "  "
        for v in self.VIEWS:
            if v == self._view:
                view_bar += f"[{C}{v.upper()}{RST}] "
            else:
                view_bar += f"[{DIM}{v}{RST}] "
        view_bar += f"  [D]etail  [Q]uit"
        print(f"\n{view_bar}\n")

        hosts = self.engine.get_hosts_sorted()

        if self._detail:
            self._render_detail(self._detail)
        elif self._view == "hosts":
            self._render_hosts(hosts)
        elif self._view == "dns":
            self._render_dns(hosts)
        elif self._view == "alerts":
            self._render_alerts()
        elif self._view == "creds":
            self._render_creds(hosts)
        elif self._view == "sessions":
            self._render_sessions(hosts)

        print(f"\n  {DIM}Keys: H=Hosts  N=DNS  A=Alerts  C=Creds  S=Sessions  "
              f"D=Detail(enter IP)  Q=Quit{RST}")

    def run(self):
        """Main loop with keyboard input."""
        import sys
        import select
        import termios
        import tty

        try:
            tty_fd = open("/dev/tty", "r")
        except Exception:
            tty_fd = sys.stdin

        fd  = tty_fd.fileno()
        old = termios.tcgetattr(fd)

        def read_key(timeout=2.0):
            try:
                tty.setcbreak(fd)
                r, _, _ = select.select([tty_fd], [], [], timeout)
                if r:
                    return tty_fd.read(1).lower()
            except Exception:
                pass
            finally:
                try:
                    termios.tcsetattr(fd, termios.TCSADRAIN, old)
                except Exception:
                    pass
            return ""

        try:
            while not self._stop.is_set():
                try:
                    termios.tcsetattr(fd, termios.TCSADRAIN, old)
                except Exception:
                    pass
                self.render()

                key = read_key(timeout=2.0)

                if key == "q":
                    break
                elif key == "h":
                    self._view   = "hosts"
                    self._detail = None
                elif key == "n":
                    self._view   = "dns"
                    self._detail = None
                elif key == "a":
                    self._view   = "alerts"
                    self._detail = None
                elif key == "c":
                    self._view   = "creds"
                    self._detail = None
                elif key == "s":
                    self._view   = "sessions"
                    self._detail = None
                elif key == "d":
                    try:
                        termios.tcsetattr(fd, termios.TCSADRAIN, old)
                    except Exception:
                        pass
                    ip = input("\n  Enter host IP for detail: ").strip()
                    self._detail = ip if ip else None
        except KeyboardInterrupt:
            pass
        finally:
            try:
                termios.tcsetattr(fd, termios.TCSADRAIN, old)
            except Exception:
                pass
            self._stop.set()


# ─────────────────────────────────────────────────────────────────────────────
# Report export
# ─────────────────────────────────────────────────────────────────────────────

def _export_report(engine: TrafficEngine, path: str):
    import json
    report = {
        "generated":  datetime.now().isoformat(),
        "interface":  engine.iface,
        "duration_s": int((datetime.now() - engine.start_time).total_seconds()),
        "total_pkts": engine.pkt_total,
        "hosts": {}
    }
    with engine._lock:
        for ip, h in engine.hosts.items():
            report["hosts"][ip] = {
                "mac":        h.mac,
                "os":         h.os_guess,
                "bytes_sent": h.bytes_sent,
                "bytes_recv": h.bytes_recv,
                "protocols":  dict(h.protocols),
                "alerts":     h.alerts,
                "credentials": h.credentials,
                "dns_queries": [q for _, q in h.dns_queries[-20:]],
            }
    with open(path, "w") as f:
        json.dump(report, f, indent=2)


# ─────────────────────────────────────────────────────────────────────────────
# Public entry point
# ─────────────────────────────────────────────────────────────────────────────

def run_traffic(iface: str, target: dict = None):
    if not HAS_SCAPY:
        print(f"  {R}[!] scapy not installed.{RST}")
        input("\n  Press Enter...")
        return

    os.system("clear")
    print(BANNER)
    print()
    print(f"  Interface : {C}{iface}{RST}")
    print(f"  Mode      : Passive — zero TX — completely silent\n")
    print(f"  {DIM}Starting traffic engine...{RST}")

    engine    = TrafficEngine(iface)
    dashboard = TrafficDashboard(engine)

    engine.start()
    time.sleep(1)

    dashboard.run()

    engine.stop()
    time.sleep(0.5)

    # Export
    with engine._lock:
        n_hosts = len(engine.hosts)
        n_creds = sum(len(h.credentials) for h in engine.hosts.values())
        n_alerts = len(engine.alerts)

    print(f"\n  {G}Session summary:{RST}")
    print(f"  Hosts observed : {n_hosts}")
    print(f"  Credentials    : {n_creds}")
    print(f"  Alerts         : {n_alerts}")

    if n_hosts > 0:
        save = input("\n  Save JSON report? [y/N]: ").strip().lower()
        if save == "y":
            os.makedirs("/tmp/wifi_captures", exist_ok=True)
            path = f"/tmp/wifi_captures/traffic_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            _export_report(engine, path)
            print(f"  {G}[✓] Saved to {path}{RST}")

    input("\n  Press Enter to return to menu...")
