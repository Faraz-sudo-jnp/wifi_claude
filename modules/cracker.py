# PASTE THE ENTIRE CRACKER.PY CODE HERE
"""
modules/cracker.py — Advanced Cracking Pipeline
================================================
CPU-optimized multi-stage attack pipeline for WPA2, NTLMv2, PMKID hashes.
Automatically detects GPU availability and switches between hashcat (GPU)
and optimized CPU modes transparently.

Attack stages (in order):
  1. Known password list (fast, common passwords)
  2. Rule-based attack (best64 → d3ad0ne → dive)
  3. Combinator attack (wordlist × wordlist)
  4. PRINCE attack (probabilistic password generation)
  5. Mask attack (targeted patterns: ?d?d?d?d?d?d?d?d, date patterns, etc.)
  6. Markov-chain optimized brute force (CPU: aircrack-ng -S)

CPU vs GPU handling:
  • If NVIDIA/AMD GPU detected → hashcat with -d 1 (GPU device)
  • No GPU → hashcat with -d 2 (CPU OpenCL) or pure CPU tools
  • Ultimate fallback → aircrack-ng (always works, slower)

Hash types supported:
  • WPA2 EAPOL handshake (.cap) → hashcat -m 22000 or aircrack-ng
  • PMKID (.hc22000)            → hashcat -m 22000
  • NTLMv2                      → hashcat -m 5600
  • NetNTLMv1                   → hashcat -m 5500
  • MD5                         → hashcat -m 0
  • SHA1                        → hashcat -m 100
"""

import os
import sys
import time
import subprocess
import threading
import re
import shutil
from datetime import datetime
from collections import namedtuple

# ── ANSI ─────────────────────────────────────────────────────────────────────
R   = "\033[1;31m"
Y   = "\033[1;33m"
G   = "\033[1;32m"
C   = "\033[1;36m"
DIM = "\033[2m"
RST = "\033[0m"

BANNER = f"""{C}
  ╔══════════════════════════════════════════════════════════════════════════╗
  ║   ADVANCED CRACKING PIPELINE  v2.0  — CPU + GPU Adaptive               ║
  ║   WPA2 · PMKID · NTLMv2 · NetNTLMv1 · MD5 · SHA1                     ║
  ╚══════════════════════════════════════════════════════════════════════════╝{RST}"""

DEFAULT_WORDLIST  = "/home/franzkafka/wordlists/rockyou.txt"
CRACK_DIR         = "/tmp/wifi_captures/cracks"
RULES_DIR_HASHCAT = "/usr/share/hashcat/rules"
RULES_DIR_ALT     = "/usr/local/share/hashcat/rules"


# ─────────────────────────────────────────────────────────────────────────────
# System detection
# ─────────────────────────────────────────────────────────────────────────────

class SystemProfile:
    """Detect available hardware and tools once at startup."""

    def __init__(self):
        self.has_hashcat    = shutil.which("hashcat") is not None
        self.has_aircrack   = shutil.which("aircrack-ng") is not None
        self.has_hcxtools    = shutil.which("hcxpcapngtool") is not None
        self.has_john        = shutil.which("john") is not None
        self.has_pyrit       = shutil.which("pyrit") is not None
        self.cpu_count       = os.cpu_count() or 1
        self.gpu_devices     = self._detect_gpu()
        self.rules_dir       = self._find_rules_dir()
        self.hashcat_device  = self._pick_hashcat_device()

    def _detect_gpu(self) -> list:
        """Returns list of GPU descriptions, empty if none found."""
        gpus = []
        # NVIDIA
        r = subprocess.run("nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null",
                           shell=True, capture_output=True, text=True)
        if r.returncode == 0:
            for line in r.stdout.strip().splitlines():
                if line.strip():
                    gpus.append(("NVIDIA", line.strip()))
        # AMD
        r = subprocess.run("rocm-smi --showproductname 2>/dev/null",
                           shell=True, capture_output=True, text=True)
        if r.returncode == 0 and "GPU" in r.stdout:
            gpus.append(("AMD", "AMD GPU (ROCm)"))
        # Intel (via hashcat OpenCL)
        r = subprocess.run("clinfo 2>/dev/null | grep 'Device Name'",
                           shell=True, capture_output=True, text=True)
        for line in r.stdout.splitlines():
            if "Intel" in line and "Graphics" in line:
                name = line.split(":")[-1].strip()
                gpus.append(("Intel", name))
        return gpus

    def _find_rules_dir(self) -> str:
        for d in [RULES_DIR_HASHCAT, RULES_DIR_ALT,
                  "/usr/share/hashcat/rules", "/opt/hashcat/rules"]:
            if os.path.isdir(d):
                return d
        return ""

    def _pick_hashcat_device(self) -> str:
        """Return hashcat -D flag. GPU preferred, CPU fallback."""
        if self.gpu_devices:
            return "-D 1"   # GPU
        return "-D 2"       # CPU OpenCL

    def _rule_path(self, name: str) -> str:
        if not self.rules_dir:
            return ""
        path = os.path.join(self.rules_dir, name)
        return path if os.path.exists(path) else ""

    def summary(self) -> str:
        lines = []
        if self.gpu_devices:
            for vendor, name in self.gpu_devices:
                lines.append(f"  {G}GPU: [{vendor}] {name}{RST}")
        else:
            lines.append(f"  {Y}GPU: None detected — CPU mode active{RST}")
        lines.append(f"  CPU cores : {self.cpu_count}")
        lines.append(f"  hashcat   : {'✓' if self.has_hashcat else '✗  (sudo pacman -S hashcat)'}")
        lines.append(f"  aircrack  : {'✓' if self.has_aircrack else '✗'}")
        lines.append(f"  hcxtools  : {'✓' if self.has_hcxtools else '✗  (for PMKID conversion)'}")
        lines.append(f"  john      : {'✓' if self.has_john else '✗'}")
        lines.append(f"  Rules dir : {self.rules_dir or 'not found'}")
        return "\n".join(lines)


SYSPROFILE = None   # lazy-init


def _sysprofile() -> SystemProfile:
    global SYSPROFILE
    if SYSPROFILE is None:
        SYSPROFILE = SystemProfile()
    return SYSPROFILE


# ─────────────────────────────────────────────────────────────────────────────
# Hash type resolver
# ─────────────────────────────────────────────────────────────────────────────

HASH_TYPES = {
    "wpa2":     {"mode": 22000, "desc": "WPA2 EAPOL/PMKID (hcwpax format)"},
    "wpa2cap":  {"mode": 22000, "desc": "WPA2 .cap file (needs hcxpcapngtool)"},
    "pmkid":    {"mode": 22000, "desc": "PMKID (hc22000 format)"},
    "ntlmv2":   {"mode": 5600,  "desc": "NTLMv2 / NetNTLMv2"},
    "ntlmv1":   {"mode": 5500,  "desc": "NTLMv1 / NetNTLMv1"},
    "md5":      {"mode": 0,     "desc": "MD5"},
    "sha1":     {"mode": 100,   "desc": "SHA-1"},
    "sha256":   {"mode": 1400,  "desc": "SHA-256"},
    "bcrypt":   {"mode": 3200,  "desc": "bcrypt $2*$"},
    "sha512crypt": {"mode": 1800, "desc": "sha512crypt $6$"},
}


# ─────────────────────────────────────────────────────────────────────────────
# Attack stages
# ─────────────────────────────────────────────────────────────────────────────

AttackResult = namedtuple("AttackResult", ["found", "password", "stage", "elapsed"])


class AttackStage:
    """Base class for a single attack stage."""

    name = "base"

    def __init__(self, sp: SystemProfile, hash_file: str, hash_mode: int,
                 wordlist: str, potfile: str, status_cb):
        self.sp         = sp
        self.hash_file  = hash_file
        self.hash_mode  = hash_mode
        self.wordlist   = wordlist
        self.potfile    = potfile
        self.status     = status_cb   # callback(msg: str)
        self._stop      = threading.Event()

    def run(self) -> AttackResult:
        raise NotImplementedError

    def _run_hashcat(self, extra_args: str, desc: str) -> AttackResult:
        """Run hashcat with given extra args. Returns AttackResult."""
        if not self.sp.has_hashcat:
            return AttackResult(False, "", self.name, 0)

        cpu_threads = max(1, self.sp.cpu_count - 1)
        cmd = (
            f"hashcat -m {self.hash_mode} "
            f"--potfile-path={self.potfile} "
            f"--status --status-timer=5 "
            f"{self.sp.hashcat_device} "
            f"--cpu-affinity=1-{cpu_threads} "
            f"-w 3 "     # workload profile 3 = high
            f"--quiet "
            f"{extra_args} "
            f"{self.hash_file}"
        )
        self.status(f"  [{self.name}] {desc}")
        t0 = time.time()
        proc = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True)
        found = False
        password = ""
        try:
            for line in proc.stdout:
                if self._stop.is_set():
                    proc.terminate()
                    break
                line = line.strip()
                if line:
                    self.status(f"  {DIM}{line[:80]}{RST}")
                if "Cracked" in line or "Status.....: Cracked" in line:
                    found = True
            proc.wait(timeout=5)
        except Exception:
            pass

        # Check potfile for cracked result
        if os.path.exists(self.potfile):
            with open(self.potfile) as f:
                for line in f:
                    if ":" in line:
                        parts = line.strip().rsplit(":", 1)
                        if len(parts) == 2 and parts[1]:
                            found    = True
                            password = parts[1]
                            break

        return AttackResult(found, password, self.name, time.time() - t0)

    def stop(self):
        self._stop.set()


class Stage1_Wordlist(AttackStage):
    """Straight dictionary attack against the wordlist."""
    name = "Wordlist"

    def run(self) -> AttackResult:
        if not os.path.exists(self.wordlist):
            self.status(f"  {Y}[!] Wordlist not found: {self.wordlist}{RST}")
            return AttackResult(False, "", self.name, 0)

        wc = subprocess.run(f"wc -l < {self.wordlist}", shell=True,
                            capture_output=True, text=True).stdout.strip()
        self.status(f"  Wordlist: {self.wordlist} ({wc} words)")
        return self._run_hashcat(self.wordlist, "Straight wordlist")


class Stage2_Rules(AttackStage):
    """Rule-based attack: best64 → d3ad0ne → dive."""
    name = "Rules"

    RULE_FILES = ["best64.rule", "d3ad0ne.rule", "dive.rule",
                  "rockyou-30000.rule", "T0XlC.rule"]

    def run(self) -> AttackResult:
        if not os.path.exists(self.wordlist):
            return AttackResult(False, "", self.name, 0)

        for rule_name in self.RULE_FILES:
            if self._stop.is_set():
                break
            rule_path = os.path.join(self.sp.rules_dir, rule_name) if self.sp.rules_dir else ""
            if not rule_path or not os.path.exists(rule_path):
                continue
            r = self._run_hashcat(f"-r {rule_path} {self.wordlist}",
                                   f"Rules [{rule_name}]")
            if r.found:
                return r
        return AttackResult(False, "", self.name, 0)


class Stage3_Combinator(AttackStage):
    """
    Combinator attack: word1 + word2 from two wordlists.
    Use a smaller wordlist for both halves to keep runtime bounded.
    """
    name = "Combinator"

    def run(self) -> AttackResult:
        # Build mini wordlist (top 5000 words) for combinator
        mini = f"{CRACK_DIR}/mini_wordlist.txt"
        os.makedirs(CRACK_DIR, exist_ok=True)
        subprocess.run(f"head -5000 {self.wordlist} > {mini} 2>/dev/null",
                       shell=True)
        if not os.path.exists(mini):
            return AttackResult(False, "", self.name, 0)

        return self._run_hashcat(f"-a 1 {mini} {mini}", "Combinator (top-5000 × top-5000)")


class Stage4_PRINCE(AttackStage):
    """
    PRINCE (PRobability INfinite Chained Elements) attack.
    Requires: pp64 (princeprocessor) | hashcat built-in -a 6 approximation
    Falls back to hashcat -a 6 (hybrid wordlist + mask) if pp64 missing.
    """
    name = "PRINCE"

    def run(self) -> AttackResult:
        if shutil.which("pp64"):
            # Pipe pp64 output directly to hashcat stdin
            cmd = (f"pp64 --pw-min=8 --pw-max=16 {self.wordlist} | "
                   f"hashcat -m {self.hash_mode} "
                   f"--potfile-path={self.potfile} "
                   f"{self.sp.hashcat_device} "
                   f"-a 0 --quiet {self.hash_file}")
            self.status(f"  [PRINCE] pp64 → hashcat pipe")
            t0 = time.time()
            subprocess.run(cmd, shell=True, timeout=300)
        else:
            # Fallback: hybrid wordlist + digit mask
            return self._run_hashcat(
                f"-a 6 {self.wordlist} ?d?d?d?d",
                "Hybrid wordlist+mask (PRINCE fallback)"
            )

        # Check potfile
        password = ""
        if os.path.exists(self.potfile):
            with open(self.potfile) as f:
                for line in f:
                    if ":" in line:
                        parts = line.strip().rsplit(":", 1)
                        if len(parts) == 2 and parts[1]:
                            return AttackResult(True, parts[1], self.name, time.time() - t0)
        return AttackResult(False, "", self.name, 0)


class Stage5_Masks(AttackStage):
    """
    Targeted mask attack.
    Covers common real-world patterns:
      • 8 digits (phone numbers, dates)
      • 8-char lowercase
      • Uppercase + 7 lowercase
      • Word + 4 digits (password1234)
      • Date patterns (ddmmyyyy, mmddyyyy, yyyymmdd)
      • Common WiFi patterns (router defaults)
    """
    name = "Masks"

    MASKS = [
        ("8-digit",          "?d?d?d?d?d?d?d?d"),
        ("10-digit",         "?d?d?d?d?d?d?d?d?d?d"),
        ("8-lowercase",      "?l?l?l?l?l?l?l?l"),
        ("Cap+7lower",       "?u?l?l?l?l?l?l?l"),
        ("Lower+4digit",     "?l?l?l?l?l?l?l?l?d?d?d?d"),
        ("Upper+lower+3dig", "?u?l?l?l?l?l?l?d?d?d"),
        ("12-digit",         "?d?d?d?d?d?d?d?d?d?d?d?d"),
        ("8-alnum",          "?a?a?a?a?a?a?a?a"),
    ]

    def run(self) -> AttackResult:
        for mask_name, mask_pat in self.MASKS:
            if self._stop.is_set():
                break
            r = self._run_hashcat(f"-a 3 {mask_pat}", f"Mask [{mask_name}] {mask_pat}")
            if r.found:
                return r
        return AttackResult(False, "", self.name, 0)


class Stage6_CPUBrute(AttackStage):
    """
    Aircrack-ng CPU brute force — last resort when hashcat isn't available.
    Uses Markov optimisation (-S flag) and all available CPU cores.
    Only works for WPA2 cap files.
    """
    name = "CPU-Brute"

    def run(self) -> AttackResult:
        if not self.sp.has_aircrack:
            return AttackResult(False, "", self.name, 0)

        if not self.hash_file.endswith(".cap"):
            self.status(f"  {Y}[CPU-Brute] Aircrack only works with .cap files{RST}")
            return AttackResult(False, "", self.name, 0)

        if not os.path.exists(self.wordlist):
            return AttackResult(False, "", self.name, 0)

        self.status(f"  [CPU-Brute] aircrack-ng with Markov (-S) + {self.sp.cpu_count} cores")
        t0 = time.time()

        cmd = (f"aircrack-ng -S "     # Markov optimisation
               f"-p {self.sp.cpu_count} "
               f"-w {self.wordlist} "
               f"{self.hash_file}")

        proc = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True)
        found    = False
        password = ""
        try:
            for line in proc.stdout:
                if self._stop.is_set():
                    proc.terminate()
                    break
                line = line.strip()
                self.status(f"  {DIM}{line[:80]}{RST}")
                m = re.search(r"KEY FOUND!\s*\[\s*(.+?)\s*\]", line)
                if m:
                    found    = True
                    password = m.group(1)
                    proc.terminate()
                    break
            proc.wait(timeout=5)
        except Exception:
            pass

        return AttackResult(found, password, self.name, time.time() - t0)


# ─────────────────────────────────────────────────────────────────────────────
# Pipeline orchestrator
# ─────────────────────────────────────────────────────────────────────────────

class CrackingPipeline:
    """
    Runs attack stages sequentially.
    Stops as soon as any stage finds the password.
    Provides live progress display.
    """

    def __init__(self, hash_file: str, hash_type: str,
                 wordlist: str = DEFAULT_WORDLIST,
                 bssid: str = "", ssid: str = "",
                 stages: list = None):

        self.hash_file  = hash_file
        self.hash_type  = hash_type.lower()
        self.wordlist   = wordlist
        self.bssid      = bssid
        self.ssid       = ssid
        self.sp         = _sysprofile()
        self._stop      = threading.Event()

        os.makedirs(CRACK_DIR, exist_ok=True)
        self.potfile    = f"{CRACK_DIR}/{os.path.basename(hash_file)}.pot"
        self.log_path   = f"{CRACK_DIR}/crack_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"

        htype_info = HASH_TYPES.get(self.hash_type, {"mode": 22000})
        self.hash_mode  = htype_info["mode"]

        self._status_lines  = []
        self._status_lock   = threading.Lock()
        self._result        = None
        self._current_stage = ""

        all_stages = [
            Stage1_Wordlist, Stage2_Rules, Stage3_Combinator,
            Stage4_PRINCE, Stage5_Masks, Stage6_CPUBrute
        ]
        self._stage_classes = stages if stages else all_stages

    def _status_cb(self, msg: str):
        with self._status_lock:
            self._status_lines.append(f"{datetime.now().strftime('%H:%M:%S')} {msg}")
            if len(self._status_lines) > 30:
                self._status_lines = self._status_lines[-30:]
        # Write to log
        with open(self.log_path, "a") as f:
            f.write(msg.replace(RST,"").replace(G,"").replace(R,"").replace(C,"")
                    .replace(Y,"").replace(DIM,"") + "\n")
        print(msg)

    def _convert_cap_to_hc22000(self) -> str:
        """
        Convert .cap to hashcat 22000 format using hcxpcapngtool.
        Returns path to converted file, or original if conversion fails.
        """
        if not self.hash_file.endswith(".cap"):
            return self.hash_file
        if not self.sp.has_hcxtools:
            self._status_cb(f"  {Y}[!] hcxpcapngtool not found — using aircrack fallback{RST}")
            return self.hash_file

        out = self.hash_file.replace(".cap", ".hc22000")
        r = subprocess.run(
            f"hcxpcapngtool -o {out} {self.hash_file} 2>/dev/null",
            shell=True
        )
        if r.returncode == 0 and os.path.exists(out):
            self._status_cb(f"  {G}[✓] Converted to hc22000 format: {out}{RST}")
            return out
        return self.hash_file

    def _render_dashboard(self, elapsed: float, stage_name: str,
                          stages_done: int, total_stages: int):
        os.system("clear")
        print(BANNER)
        print()

        # System info
        gpu_str = " | ".join(f"{v}: {n}" for v, n in self.sp.gpu_devices) if self.sp.gpu_devices else "None (CPU mode)"
        print(f"  {DIM}{'─'*74}{RST}")
        print(f"  Target   : {C}{self.ssid or self.hash_file}{RST}")
        if self.bssid:
            print(f"  BSSID    : {self.bssid}")
        print(f"  Mode     : {self.hash_type.upper()}  (hashcat -m {self.hash_mode})")
        print(f"  GPU      : {gpu_str}")
        print(f"  Elapsed  : {elapsed:.0f}s   Stage: {stage_name}  ({stages_done}/{total_stages})")
        print(f"  Log      : {self.log_path}")
        print(f"  {DIM}{'─'*74}{RST}")

        # Progress bar for stage
        bar_len = 40
        prog    = stages_done / max(total_stages, 1)
        filled  = int(bar_len * prog)
        bar     = f"[{G}{'█'*filled}{'░'*(bar_len-filled)}{RST}]"
        print(f"\n  {bar}  {prog*100:.0f}%\n")

        # Recent status lines
        with self._status_lock:
            for line in self._status_lines[-12:]:
                print(f"  {line}")

        print(f"\n  {DIM}Ctrl+C to stop{RST}")

    def run(self) -> AttackResult:
        """Execute all stages. Returns first successful AttackResult."""

        self._status_cb(f"\n  {C}╔═══ CRACKING PIPELINE START ══════════════════════════════╗{RST}")
        self._status_cb(f"  {C}║ Target: {self.ssid or self.hash_file:<50}║{RST}")
        self._status_cb(f"  {C}╚══════════════════════════════════════════════════════════╝{RST}\n")
        self._status_cb(self.sp.summary())

        # Convert cap file if needed
        work_file = self.hash_file
        if self.hash_type in ("wpa2cap", "wpa2"):
            work_file = self._convert_cap_to_hc22000()
            # If conversion produced hc22000, switch hash type accordingly
            if work_file.endswith(".hc22000"):
                self.hash_type = "wpa2"

        t_start     = time.time()
        total       = len(self._stage_classes)
        stages_done = 0

        try:
            for StageClass in self._stage_classes:
                if self._stop.is_set():
                    break

                stage = StageClass(
                    self.sp, work_file, self.hash_mode,
                    self.wordlist, self.potfile, self._status_cb
                )
                self._current_stage = stage.name
                stages_done += 1

                self._render_dashboard(
                    time.time() - t_start,
                    stage.name, stages_done, total
                )

                result = stage.run()

                if result.found:
                    self._result = result
                    self._on_success(result)
                    return result

                self._status_cb(f"  {DIM}[{stage.name}] No result. Moving to next stage.{RST}")

        except KeyboardInterrupt:
            self._stop.set()

        self._on_failure(time.time() - t_start)
        return AttackResult(False, "", "pipeline", time.time() - t_start)

    def _on_success(self, result: AttackResult):
        os.system("clear")
        print(f"""
{G}
  ╔══════════════════════════════════════════════════════════════╗
  ║   ★  PASSWORD FOUND!                                        ║
  ╚══════════════════════════════════════════════════════════════╝{RST}

  Target   : {C}{self.ssid or self.hash_file}{RST}
  Password : {R}{result.password}{RST}
  Stage    : {result.stage}
  Time     : {result.elapsed:.1f}s
""")
        # Save result
        os.makedirs(CRACK_DIR, exist_ok=True)
        result_path = f"{CRACK_DIR}/FOUND_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        with open(result_path, "w") as f:
            f.write(f"Target  : {self.ssid or self.hash_file}\n")
            f.write(f"BSSID   : {self.bssid}\n")
            f.write(f"Password: {result.password}\n")
            f.write(f"Stage   : {result.stage}\n")
            f.write(f"Time    : {result.elapsed:.1f}s\n")
            f.write(f"Date    : {datetime.now()}\n")
        print(f"  {G}Result saved to: {result_path}{RST}\n")

    def _on_failure(self, elapsed: float):
        print(f"\n  {Y}[Pipeline complete] Password not found in {elapsed:.0f}s.{RST}")
        print(f"  Tips:")
        print(f"    • Add a larger wordlist (e.g. weakpass_2a, hashes.org top-1M)")
        print(f"    • Run hashcat with --increment on mask attack")
        print(f"    • Try PRINCE with a targeted wordlist for the network")
        print(f"    • With GPU: hashcat -m 22000 -a 3 hash.hc22000 ?a?a?a?a?a?a?a?a")


# ─────────────────────────────────────────────────────────────────────────────
# Interactive menu helpers
# ─────────────────────────────────────────────────────────────────────────────

def _select_hash_type() -> str:
    print(f"\n  Hash type:")
    items = list(HASH_TYPES.items())
    for i, (key, val) in enumerate(items):
        print(f"  [{i+1}] {key:<12} — {val['desc']}")
    ch = input("\n  Select [1-{0}, default=1]: ".format(len(items))).strip() or "1"
    try:
        idx = int(ch) - 1
        return items[max(0, min(idx, len(items)-1))][0]
    except Exception:
        return "wpa2cap"


def _select_stages() -> list:
    all_stages = [
        Stage1_Wordlist, Stage2_Rules, Stage3_Combinator,
        Stage4_PRINCE, Stage5_Masks, Stage6_CPUBrute
    ]
    print(f"\n  Attack stages to run:")
    for i, s in enumerate(all_stages):
        print(f"  [{i+1}] {s.name}")
    print(f"  [A] All stages (recommended)")
    ch = input("  Select [A or comma-sep numbers, default=A]: ").strip().upper() or "A"
    if ch == "A":
        return all_stages
    try:
        indices = [int(x.strip()) - 1 for x in ch.split(",")]
        return [all_stages[i] for i in indices if 0 <= i < len(all_stages)]
    except Exception:
        return all_stages


# ─────────────────────────────────────────────────────────────────────────────
# Public entry point
# ─────────────────────────────────────────────────────────────────────────────

def run_cracker(iface: str = None, cap_file: str = None,
                bssid: str = "", ssid: str = "",
                hash_type: str = None, auto: bool = False):
    """
    Entry point from wifi_suite menu.
    If cap_file provided, start pipeline immediately.
    Otherwise, prompt user for all options.
    """
    os.system("clear")
    print(BANNER)
    print()

    sp = _sysprofile()
    print(sp.summary())

    if not sp.has_hashcat and not sp.has_aircrack:
        print(f"\n  {R}[!] Neither hashcat nor aircrack-ng found.{RST}")
        print(f"      sudo pacman -S hashcat aircrack-ng")
        input("\n  Press Enter...")
        return

    print()

    # Hash file
    if not cap_file:
        cap_file = input(f"  Hash/cap file path: ").strip()
        if not cap_file or not os.path.exists(cap_file):
            print(f"  {R}[!] File not found.{RST}")
            input("\n  Press Enter...")
            return

    # Hash type
    if not hash_type:
        if cap_file.endswith(".cap"):
            hash_type = "wpa2cap"
        elif cap_file.endswith(".hc22000") or cap_file.endswith(".22000"):
            hash_type = "wpa2"
        else:
            hash_type = _select_hash_type()

    # Wordlist
    wl = input(f"  Wordlist [{DEFAULT_WORDLIST}]: ").strip() or DEFAULT_WORDLIST
    if not os.path.exists(wl):
        print(f"  {Y}[!] Wordlist not found. Continuing anyway (rules/mask stages will still run).{RST}")

    # Stages
    if not auto:
        stages = _select_stages()
    else:
        stages = None   # all

    print(f"\n  {G}[✓] Pipeline configured. Starting...{RST}\n")
    time.sleep(1)

    pipeline = CrackingPipeline(
        hash_file=cap_file,
        hash_type=hash_type,
        wordlist=wl,
        bssid=bssid,
        ssid=ssid,
        stages=stages,
    )
    pipeline.run()
    input("\n  Press Enter to return to menu...")
