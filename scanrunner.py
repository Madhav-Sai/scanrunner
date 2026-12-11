#!/usr/bin/env python3
"""
scanrunner.py — Automated Nmap wrapper  by madhav
"""

import os
import sys
import re
import csv
import json
import html
import ipaddress
import socket
import shutil
import shlex
import time
import select

# Live key controls during a scan (Space/Ctrl+X/Ctrl+C): POSIX reads raw
# bytes through tty/termios, Windows reads console keys through msvcrt.
if sys.platform != "win32":
    import tty
    import termios
    msvcrt = None
else:
    import msvcrt
    tty = None
    termios = None

RAW_MODE_SUPPORTED = sys.platform != "win32"
LIVE_KEYS_SUPPORTED = RAW_MODE_SUPPORTED or msvcrt is not None
import queue
import threading
import argparse
import subprocess
import tempfile
import contextlib
import xml.etree.ElementTree as ET
from collections import Counter, deque
from datetime import datetime
from urllib.parse import urlsplit
from concurrent.futures import ThreadPoolExecutor, as_completed

__version__ = "1.8.0"

# When an interactive run has at least this many pending targets, offer to
# split the work across separate terminal tabs (see offer_terminal_tabs()).
AUTO_TAB_PROMPT_THRESHOLD = 20

# Added to every Nmap scan that doesn't set its own --host-timeout.
DEFAULT_HOST_TIMEOUT = "15m"


SCAN_PROFILES = {
    "quick": ["-sV", "-T4", "--top-ports", "100"],
    "full": ["-sS", "-sV", "-O", "-T4", "-p-"],
    "web": ["-sV", "--script", "http-title,http-headers"],
    "udp": ["-sU", "-sV", "--top-ports", "100"],
    "vuln": ["-sV", "--script", "vuln"],
    "full-fast": ["-sV", "-A", "-Pn", "--min-rate", "200", "-p-"],
    "ssl-ciphers": ["-sV", "--script", "ssl-enum-ciphers"],
    "web-enum": ["-sV", "--script",
                 "http-title,http-headers,http-enum"],
    "smb-audit": ["-sV", "--script",
                  "smb-os-discovery,smb-protocols,smb-security-mode"],
    "rdp-audit": ["-sV", "--script",
                  "rdp-enum-encryption,rdp-ntlm-info"],
}

NXC_QUERY_CHOICES = {
    "os", "hostname", "smbv1", "smb-signing", "null-auth", "rdp-nla", "all"
}

HELP_BANNER = r"""
   _____                  ____
  / ___/________ _____   / __ \__  ______  ____  ___  _____
  \__ \/ ___/ __ `/ __ \ / /_/ / / / / __ \/ __ \/ _ \/ ___/
 ___/ / /__/ /_/ / / / // _, _/ /_/ / / / / / / /  __/ /
/____/\___/\__,_/_/ /_//_/ |_|\__,_/_/ /_/_/ /_/\___/_/

                     scanrunner by Madhav"""

TOP_LEVEL_HELP = HELP_BANNER + r"""
Automated Nmap and NetExec workflow for authorized assessments.

Usage:
  scanrunner <target> [mode/options]

Start here:
  scanrunner -f targets.txt -sV               Run Nmap with raw arguments
  scanrunner -i 10.10.10.10 --template quick  Run an Nmap template
  scanrunner -f targets.txt -A -p-            Any Nmap flags work (-A, -sC, --script ...)
  scanrunner -i 10.0.0.0/24 --pingme -sV      PingMe sweep first, scan only live hosts
  scanrunner -f targets.txt --rustscan -sV    RustScan finds open ports, Nmap scans them
  scanrunner -f targets.txt -nxc smb           Run NetExec SMB mode
  scanrunner -f targets.txt --split 3          Split a target file

Review results (no scanning):
  scanrunner --status [DIR]                    Summarise an output folder
  scanrunner --diff OLD_DIR NEW_DIR            Compare open ports between two runs

Focused help:
  scanrunner --nmap -h       Nmap workflow and options
  scanrunner --template -h   Nmap templates
  scanrunner -nxc -h         NetExec mode, queries, and examples
  scanrunner --pingme -h     PingMe host discovery
  scanrunner --rustscan -h   Port discovery engines (RustScan, naabu, masscan)
  scanrunner --split -h      Target splitting
  scanrunner --reports -h    Output and reporting

Version:
  scanrunner -v | --version

Use `scanrunner --help-all` only when you need the complete reference.
"""



class ScanrunnerHelpFormatter(argparse.RawTextHelpFormatter):
    def __init__(self, prog):
        super().__init__(prog, max_help_position=32, width=100)


# ═══════════════════════════════════════════════════════════════════════════════
#  COLORS
# ═══════════════════════════════════════════════════════════════════════════════

class C:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    ORANGE  = "\033[38;5;214m"

COLORS_ENABLED = True

def c(color, text):
    return f"{color}{text}{C.RESET}" if COLORS_ENABLED else text

def sep(color=C.DIM, char="─", width=70):
    print(c(color, char * width))

def banner():
    print(c(C.CYAN + C.BOLD, HELP_BANNER.rstrip()))
    print(c(C.DIM, "  Nmap • NetExec • Resume • Reports\n"))



# ═══════════════════════════════════════════════════════════════════════════════
#  TERMINAL SAFETY
# ═══════════════════════════════════════════════════════════════════════════════

_original_term_settings = None

def _save_terminal():
    global _original_term_settings
    if RAW_MODE_SUPPORTED and sys.stdin.isatty():
        try:
            _original_term_settings = termios.tcgetattr(sys.stdin.fileno())
        except Exception:
            pass

def restore_terminal():
    global _original_term_settings
    if RAW_MODE_SUPPORTED and _original_term_settings is not None:
        try:
            termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN,
                              _original_term_settings)
        except Exception:
            pass


# ═══════════════════════════════════════════════════════════════════════════════
#  HELPERS
# ═══════════════════════════════════════════════════════════════════════════════

def log_to_file(filename, data):
    # Tabs append to the same logs at once; on Windows appends are not atomic
    # across processes, so without the lock one tab's line can overwrite another's.
    with _FileLock(filename), open(filename, "a", encoding="utf-8") as f:
        f.write(f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | {data}\n")


class _FileLock:
    """Advisory lock for a shared file, based on atomic exclusive file creation.

    Several scanrunner processes (e.g. spawned terminal tabs) may write into
    the same output directory at once. Per-host report files never collide
    (each is named after its own IP), but files that get rewritten wholesale
    — the inventory CSV/JSON — need to be serialized so one process's write
    can't clobber another's. A stale lock from a crashed process is stolen
    after `timeout` seconds rather than blocking forever.
    """
    def __init__(self, path, timeout=30):
        self.lock_path = path + ".lock"
        self.timeout = timeout
        self._fd = None

    def __enter__(self):
        deadline = time.time() + self.timeout
        while True:
            try:
                self._fd = os.open(self.lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                return self
            except FileExistsError:
                if time.time() > deadline:
                    try:
                        os.remove(self.lock_path)
                    except OSError:
                        pass
                    continue
                time.sleep(0.05)

    def __exit__(self, *exc_info):
        if self._fd is not None:
            os.close(self._fd)
        try:
            os.remove(self.lock_path)
        except OSError:
            pass

LOG_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

# Audit logs that record a target's outcome, in tie-break priority order: if
# two outcomes share a timestamp (second resolution), the earlier one here wins.
OUTCOME_LOGS = (
    ("completed", "completed.txt"),
    ("skipped", "skipped.txt"),
    ("no_ping", "not-pingip.txt"),
    ("failed", "failed.txt"),
)


def run_start_time():
    """Timestamp to pass as `since` for outcomes logged from now on."""
    return datetime.now().replace(microsecond=0)


def read_log_entries(path):
    """Return (timestamp, target) pairs from an audit-log file, in file order.

    Lines whose timestamp can't be parsed get datetime.min, so they still
    count for "ever logged" but never for "logged during this run".
    """
    if not os.path.exists(path):
        return []
    entries = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.strip().split("|")
            if len(parts) < 2 or not parts[-1].strip():
                continue
            try:
                stamp = datetime.strptime(parts[0].strip(), LOG_TIME_FORMAT)
            except ValueError:
                stamp = datetime.min
            entries.append((stamp, parts[-1].strip()))
    return entries


def read_logged_ips(path, since=None):
    """Return the set of unique targets recorded in an audit-log file.

    With `since`, only entries logged at or after that time count.
    """
    return {target for stamp, target in read_log_entries(path)
            if since is None or stamp >= since}


def latest_outcomes(output_dir, since=None, log_paths=None):
    """Return {target: outcome} using each target's most recent outcome.

    A target that failed last week and completed today is "completed", not
    both. `log_paths` optionally overrides the {outcome: path} mapping.
    """
    paths = log_paths or {name: os.path.join(output_dir, filename)
                          for name, filename in OUTCOME_LOGS}
    priority = {name: rank for rank, (name, _) in enumerate(OUTCOME_LOGS)}
    best = {}
    for name, path in paths.items():
        for stamp, target in read_log_entries(path):
            if since is not None and stamp < since:
                continue
            key = (stamp, -priority[name])
            if target not in best or key > best[target][0]:
                best[target] = (key, name)
    return {target: name for target, (_, name) in best.items()}

def sanitize_filename(ip):
    return ip.replace(":", "_").replace("/", "_")

def check_nmap_installed():
    if shutil.which("nmap") is None:
        print(c(C.RED + C.BOLD, "\n  [!] nmap not found in PATH. Install nmap first."))
        sys.exit(1)

def find_nxc_binary():
    """Return the available NetExec launcher name."""
    return shutil.which("nxc") or shutil.which("netexec")


def check_nxc_installed():
    binary = find_nxc_binary()
    if binary is None:
        print(c(C.RED + C.BOLD,
                "\n  [!] NetExec not found. Expected `nxc` or `netexec` in PATH."))
        sys.exit(1)
    return binary

def safe_input(prompt):
    try:
        return input(prompt).strip()
    except (KeyboardInterrupt, EOFError):
        print(c(C.RED + C.BOLD, "\n\n  [!] Interrupted. Saving progress and exiting."))
        restore_terminal()
        sys.exit(0)

def strip_inline_comment(line):
    """
    Strip inline # comments from an IP line.
    '10.10.10.1  # dc' -> '10.10.10.1'
    Lines starting with # are ignored entirely in the caller.
    """
    return line.split("#")[0].strip()

def is_ipv6_target(target):
    """Return whether target is an IPv6 address or subnet."""
    try:
        return ipaddress.ip_network(target.split("%", 1)[0], strict=False).version == 6
    except ValueError:
        return False


def has_nmap_option(nmap_extra, option):
    """Return whether an option is present, including --option=value form."""
    return any(token == option or token.startswith(f"{option}=")
               for token in nmap_extra)


def redact_command(command):
    """Return a display-safe command without credential values."""
    sensitive_options = {"-p", "--password", "-H", "--hash", "--aesKey", "--key"}
    redacted = []
    hide_next = False
    for token in command:
        if hide_next:
            redacted.append("***")
            hide_next = False
        else:
            option, separator, _ = token.partition("=")
            redacted.append(f"{option}=***" if separator and option in sensitive_options else token)
            hide_next = token in sensitive_options
    return redacted

def is_network_target(target):
    """Return whether target covers several hosts (a CIDR or a 10.0.0.5-20
    range) that Nmap should discover itself."""
    return "/" in target or parse_last_octet_range(target) is not None

def load_metadata(path):
    if not path:
        return {}
    try:
        with open(path, newline="", encoding="utf-8-sig") as file:
            reader = csv.DictReader(file)
            if not reader.fieldnames or "target" not in reader.fieldnames:
                raise ValueError("CSV must include a target column")
            return {row["target"].strip(): row for row in reader if row.get("target", "").strip()}
    except (OSError, ValueError, csv.Error) as error:
        print(c(C.RED + C.BOLD, f"  [!] Invalid metadata CSV: {error}"))
        sys.exit(1)

def load_scope(path):
    if not path:
        return []
    try:
        with open(path, encoding="utf-8-sig") as file:
            return [cleaned for line in file if (cleaned := strip_inline_comment(line))]
    except OSError as error:
        print(c(C.RED + C.BOLD, f"  [!] Cannot read scope file: {error}"))
        sys.exit(1)

def _scope_networks(scope):
    """Return the IP/CIDR entries of a scope list as ip_network objects."""
    networks = []
    for item in scope:
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            pass   # hostname entry — matched by name, not by address
    return networks


def _address_in_scope(address, networks):
    return any(address.version == network.version and address in network
               for network in networks)


def parse_last_octet_range(target):
    """Return (first, last) addresses for an Nmap range like 10.0.0.5-20, else None."""
    match = re.fullmatch(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})", target)
    if not match:
        return None
    prefix, start, end = match.group(1), int(match.group(2)), int(match.group(3))
    if start > end:
        return None
    try:
        return ipaddress.ip_address(f"{prefix}{start}"), ipaddress.ip_address(f"{prefix}{end}")
    except ValueError:
        return None


def target_in_scope(target, scope, resolver=None):
    """Return whether a target is inside the authorized scope.

    IPs and CIDRs are checked against the scope's IP/CIDR entries. A last-octet
    range (10.0.0.5-20) must lie entirely inside scope. A hostname is in scope
    when it is listed by name, or when it resolves to an in-scope address;
    an unresolvable hostname is refused. Anything else is refused.
    """
    if not scope or target in scope:
        return True
    networks = _scope_networks(scope)
    try:
        network = ipaddress.ip_network(target, strict=False)
        return any(network.version == item.version and network.subnet_of(item)
                   for item in networks)
    except ValueError:
        pass

    octet_range = parse_last_octet_range(target)
    if octet_range:
        first, last = octet_range
        return all(_address_in_scope(ipaddress.ip_address(value), networks)
                   for value in range(int(first), int(last) + 1))

    if not re.fullmatch(r"[A-Za-z0-9._-]+", target):
        return False
    if target.lower() in {item.lower() for item in scope}:
        return True
    resolved, _ = (resolver or resolve_scan_target)(target, timeout=5)
    try:
        return _address_in_scope(ipaddress.ip_address(resolved), networks)
    except ValueError:
        return False


HELP_TOPICS = {
    "pingme": """PingMe host discovery help

PingMe (https://github.com/Madhav-Sai/PingMe) quickly finds which hosts are up.
With --pingme, scanrunner sweeps every target with PingMe first and then runs
Nmap (or NXC) only on the live hosts. A CIDR is replaced by its live hosts.

Usage:
  scanrunner -i 10.0.0.0/24 --pingme -sV          Sweep, then Nmap live hosts
  scanrunner -f targets.txt --pingme -A -p-       Any Nmap flags still work
  scanrunner -f targets.txt --pingme -nxc smb     Sweep, then NXC live hosts
  scanrunner -f targets.txt --pingme-only         Sweep only; save live list

Options:
  --pingme               Sweep with PingMe first, scan only live hosts
  --pingme-only          Only sweep; writes OUTPUT/pingme/live.txt
  --pingme-path PATH     pingme / pingme.py (or its folder)
  --pingme-args "ARGS"   Extra PingMe options, e.g. "--tcp-ports 22,445,3389"
                          (hosts that block ICMP but accept TCP count as live)

Finding PingMe (first match wins):
  --pingme-path, the PINGME_PATH environment variable, 'pingme' on PATH,
  then a PingMe folder next to scanrunner or in your home folder.

Results:
  OUTPUT/pingme/          PingMe's alive/dead/errors JSON and live.txt
  not-pingip.txt          Targets with no PingMe response (shown as Down/NoPing)
  Hosts whose probe errored are scanned anyway — unknown is not down.
""",
    "discovery": """Port discovery engines help

A fast port scanner finds each target's open TCP ports first, then Nmap scans
only those ports with your Nmap arguments (-sV, -sC, --script ...). Reports,
resume, tabs, inventory and reconciliation work exactly as with plain Nmap.

Usage:
  scanrunner -f targets.txt --rustscan -sV -sC     RustScan, then Nmap
  scanrunner -i 10.0.0.0/24 --naabu -sV            naabu, then Nmap
  sudo scanrunner -f targets.txt --masscan -sV     masscan (needs root), then Nmap
  scanrunner -f targets.txt --nmap -sV             Nmap only (the default)

Options:
  --nmap                 Nmap only; no discovery engine (the default)
  --rustscan             RustScan finds open ports, then Nmap
  --naabu                naabu finds open ports, then Nmap
  --masscan              masscan finds open ports, then Nmap (needs root)
  --discovery-args "ARGS"  Extra options for the engine, e.g. "-b 1000 -t 3000"

Ports:
  Without -p the engine checks all 65535 TCP ports. With -p it checks those
  (e.g. -p 1-10000). Nmap then gets -Pn and only the open ports it found. On a
  network target (CIDR or range) Nmap scans only the hosts that had open
  ports; --exclude/--exclude-file are honoured by the engine too.
  --top-ports, -F, -sn and UDP/SCTP scans can't be combined with an engine.

No open ports found:
  Nmap still runs a host-discovery-only scan (-sn) so the target gets a real
  report: up with no open ports (completed), or down (Down/NoPing).

Defaults scanrunner adds (anything in --discovery-args replaces them):
  rustscan   -g --no-config -b 2500 -t 1500 --tries 2 -u 5000
  naabu      -silent
  masscan    --rate 1000 --wait 3

Results:
  OUTPUT/discovery/       Each engine run's command and raw output
  An engine usage error (exit status 2) stops the run, like a fatal Nmap error.
  Engines are fast because they send many probes at once: on slow, filtered or
  VPN links they can miss ports. Lower the rate/batch size there.
""",
    "nxc": """NetExec (NXC) help

Usage:
  scanrunner -f targets.txt -nxc <protocol> [NXC options]
  scanrunner -i 10.10.10.10 -nxc <protocol> [NXC options]

Examples:
  scanrunner -f targets.txt -nxc smb --nxc-query os,hostname,smbv1
  scanrunner -f targets.txt -nxc smb --nxc-query null-auth
  scanrunner -f targets.txt -nxc rdp --nxc-query rdp-nla

scanrunner passes all remaining options to NetExec and saves raw output, CSV,
and JSON tables. For protocol-specific NetExec options, run: nxc <protocol> --help
Default table columns: IP, HOSTNAME, OS. Add --nxc-query to add fields —
SMBv1 enabled, signing disabled, RDP without NLA, and successful null auth
are highlighted in red as findings; their safe counterparts in green.
Focused table fields: os, hostname, smbv1, smb-signing, null-auth, rdp-nla, all.

SMB signing: --nxc-query smb-signing also lists hosts grouped by signing
(False = relay targets, True, no answer) with IP, hostname and OS, and saves
nxc-smb-signing-false-<time>.txt / -true-<time>.txt IP lists.
  scanrunner -f alive.txt -nxc smb --nxc-query hostname,os,smb-signing

CIDR targets are listed per responding host. Hostname targets are matched to
their resolved IP, so each host appears once.

NetExec module options: `-o KEY=VALUE ...` is passed to NetExec (any -o value
containing "=" is a module option). Plain `-o DIR` is still scanrunner's
output folder.
""",
    "templates": """Nmap templates help

Usage:
  scanrunner -f targets.txt --template <name> [extra Nmap arguments]

Aliases:
  --profile, --template, and --preset are equivalent.

Templates:
  quick, full, full-fast, web, web-enum, ssl-ciphers, smb-audit,
  rdp-audit, udp, vuln

Run --list-templates or --template -vv to view the exact arguments in each template.

Examples:
  scanrunner -f targets.txt --template ssl-ciphers
  scanrunner -f targets.txt --preset full-fast --host-timeout 10m

Templates are optional. You can always use raw Nmap arguments instead:
  scanrunner -f targets.txt -sV -A -Pn --min-rate 200 -p-

Nmap verbosity is passed through normally:
  scanrunner -f targets.txt --template full-fast -vv
""",
    "split": """Target splitting help

Two ways to split a target file — pick whichever is easier to reason about:

  --split N        Split into exactly N files (you choose the file count)
  --split-size N   Split into files of N targets each (you choose the group size;
                    the file count is worked out for you)

Usage:
  scanrunner -f targets.txt --split <number-of-files>
  scanrunner -f targets.txt --split-size <targets-per-file>

Examples:
  scanrunner -f targets.txt --split 3            # -> 3 files, balanced
  scanrunner -f targets.txt --split-size 50       # -> ceil(total/50) files, ~50 targets each

Creates balanced files such as targets_part_1.txt beside the source file.
The source is never modified. Blank lines, comments, and duplicate targets are
ignored. --split's N must be at least 1 and no greater than the number of
usable unique targets; --split-size's N must be at least 1 (the last file may
have fewer targets than the others). Use only one of --split / --split-size.

Note: you don't have to plan ahead. If you load a large target file directly
into a normal scan (no --split), scanrunner will offer to split the work
across separate terminal tabs interactively — see `scanrunner --nmap -h`.
""",
    "nmap": """Nmap scan help

Usage:
  scanrunner (-f targets.txt | -i target) [scanrunner options] [Nmap arguments]

Examples:
  scanrunner -f targets.txt -sV -A -Pn --min-rate 200 -p-
  scanrunner -i 10.10.10.10 -o results -sS -sV
  scanrunner -f targets.txt --template smb-audit
  scanrunner -f targets.txt -ok -sV -A

Ping decision helpers:
  -ok, --skip-no-ping     Skip and log wrapper ping failures without prompting
  --skip-ping             Do not perform scanrunner's wrapper ping check
  -Pn                     Nmap option: bypass host discovery and scan anyway

Large target lists:
  An interactive run with 20+ pending targets is offered a choice: split the
  work across separate terminal tabs/windows, or keep scanning them one at a
  time in this window. See --split -h for the offer's details, or --split /
  --split-size to prepare separate files yourself ahead of time.

All unrecognized arguments are passed directly to Nmap. Use nmap --help for
the complete current list of Nmap flags and NSE scripts. Use -v or -vv for
more verbose Nmap output.

Flags that overlap with scanrunner's own:
  -iL FILE                Accepted; treated as -f FILE
  -oN/-oX/-oG/-oA/-oS     Refused — scanrunner writes per-target .txt and .xml
                          reports itself; choose the folder with -o DIR
  -iR N                   Refused — random targets can't be scope-checked or tracked
  -f                      Always scanrunner's target file, never Nmap fragmentation

Pre-flight and failure handling:
  Scan types that need root (-sS, -sU, -O, ...) print a warning when not run as
  root. If Nmap stops with a fatal error (QUITTING!), for example a bad option or
  missing privileges, the run stops immediately instead of failing every host
  the same way. The remaining targets are reported as unaccounted.
""",
    "reports": """Reporting and automation help

Output options:
  -o DIR                 Save reports in DIR (default: results; current
                          directory when combined with -nxc)
  --html-report          Add an HTML open-port report
  --metadata-csv FILE    Add owner/environment fields to inventories

Automation options:
  --yes                  Non-interactive mode
  --resume               Skip targets with completed reports
  -ok, --skip-no-ping    Skip and log wrapper ping failures without prompting
  --parallel N           Run N non-interactive scans concurrently (requires --yes)
  --tabs N               Split targets across N terminal tabs right away, no
                          prompt, even below the 20-target auto-prompt threshold
  --no-auto-tabs         Never offer to split into tabs; always scan one host
                          at a time in this window
  --retries N            Retry failed scans N times
  --scope-file FILE      Refuse targets outside the authorized scope

Every run ends by reconciling the full target list against completed.txt,
skipped.txt, not-pingip.txt, and failed.txt. Only outcomes recorded during the
current run count, and each target is counted once, by its latest outcome.
Any target with no outcome recorded this run (e.g. an interrupted run) is
printed as a warning and saved to unaccounted.txt in the output directory —
check for this before reporting results as final.

Hosts Nmap reports as down ("0 hosts up") are logged in not-pingip.txt and are
not treated as completed, so --resume tries them again.

Inventory files (open-ports-inventory.csv/.json, open-ports-report.html) are
built from each target's Nmap XML, one row per discovered host and open port,
so CIDR targets are broken down by host. Columns: target, host, hostname,
owner, environment, port_service, version.

Reviewing results without scanning:
  scanrunner --status [DIR]           Outcome counts, incomplete reports, tab
                                      progress, and top open services (default DIR: results)
  scanrunner --diff OLD_DIR NEW_DIR   Ports opened/closed per host between two
                                      runs; also saved as NEW_DIR/scan-diff.json
""",
}

OPTION_HELP = {
    "file": "--file FILE\nRead IPs, hostnames, CIDRs, or ranges from FILE. Blank lines, # comments, and duplicates are ignored.\nExample: scanrunner -f targets.txt -sV",
    "ip": "--ip TARGET\nScan one IP address, hostname, or CIDR directly.\nExample: scanrunner -i 10.10.10.10 -sV",
    "output": "--output DIR\nWrite reports, logs, and inventories to DIR. Default: results (current directory when combined with -nxc).\nExample: scanrunner -f targets.txt -o client-assessment -sV",
    "exclude": "--exclude TARGET\nExclude one target or CIDR from an Nmap scan. Repeat for multiple exclusions.\nExample: scanrunner -f targets.txt --exclude 10.10.10.5 -sV",
    "exclude-file": "--exclude-file FILE\nPass FILE to Nmap as an exclusion list.\nExample: scanrunner -f targets.txt --exclude-file excluded.txt -sV",
    "nxc-query": "--nxc-query QUERY\nChoose NXC table fields: os, hostname, smbv1, smb-signing, null-auth, rdp-nla, all.\nExample: scanrunner -f targets.txt -nxc smb --nxc-query os,hostname,smbv1",
    "yes": "--yes\nRun non-interactively. Complete reports are skipped and incomplete reports are rescanned.\nExample: scanrunner -f targets.txt --yes --parallel 4 -sV",
    "resume": "--resume\nSkip targets with completed reports already in the output directory.\nExample: scanrunner -f targets.txt --resume -sV",
    "skip-ping": "--skip-ping\nSkip scanrunner's ping check. Nmap host discovery still runs unless you pass -Pn.\nExample: scanrunner -f targets.txt --skip-ping -sV",
    "no-color": "--no-color\nDisable terminal colors for CI logs or redirected output.\nExample: scanrunner -f targets.txt --no-color -sV",
    "scope-file": "--scope-file FILE\nAllowlist authorized hosts/CIDRs; targets outside it are refused.\nExample: scanrunner -f targets.txt --scope-file authorized.txt -sV",
    "retries": "--retries N\nRetry failed Nmap scans up to N additional times. Default: 0.\nExample: scanrunner -f targets.txt --retries 2 -sV",
    "parallel": "--parallel N\nRun up to N Nmap scans concurrently. Requires --yes.\nExample: scanrunner -f targets.txt --yes --parallel 4 -sV",
    "tabs": "--tabs N\nSplit targets across N terminal tabs immediately — skips the interactive prompt and works even below the 20-target auto-prompt threshold (e.g. a 5-target file). Mutually exclusive with --parallel and --no-auto-tabs.\nExample: scanrunner -f targets.txt --tabs 3 -sV",
    "no-auto-tabs": "--no-auto-tabs\nNever offer to split into terminal tabs, no matter how large the target list — always scan one host at a time in this window.\nExample: scanrunner -f targets.txt --no-auto-tabs -sV",
    "metadata-csv": "--metadata-csv FILE\nAdd owner/environment data to the CSV/JSON inventory; FILE needs a target column.\nExample: scanrunner -f targets.txt --metadata-csv assets.csv -sV",
    "html-report": "--html-report\nCreate open-ports-report.html (per-host table plus a by-service summary) in the output directory.\nExample: scanrunner -f targets.txt --html-report -sV",
    "status": "--status [DIR]\nSummarise an output folder without scanning: latest outcome per target, incomplete reports, tab progress, unaccounted targets, and top open services. Default DIR: results.\nExample: scanrunner --status client-assessment",
    "diff": "--diff OLD_DIR NEW_DIR\nCompare open ports per host between two output folders (e.g. an initial test and a retest). Prints opened/closed ports and new/missing hosts, and saves NEW_DIR/scan-diff.json.\nExample: scanrunner --diff results-june results-retest",
}

OPTION_ALIASES = {
    "-f": "file", "--file": "file", "file": "file", "-i": "ip", "--ip": "ip", "ip": "ip",
    "-o": "output", "--output": "output", "output": "output", "--exclude": "exclude", "exclude": "exclude",
    "--exclude-file": "exclude-file", "exclude-file": "exclude-file", "--nxc-query": "nxc-query", "nxc-query": "nxc-query",
    "--yes": "yes", "yes": "yes", "--resume": "resume", "resume": "resume", "--skip-ping": "skip-ping", "skip-ping": "skip-ping",
    "-ok": "skip-no-ping", "--skip-no-ping": "skip-no-ping", "skip-no-ping": "skip-no-ping",
    "--no-color": "no-color", "no-color": "no-color", "--scope-file": "scope-file", "scope-file": "scope-file",
    "--retries": "retries", "retries": "retries", "--parallel": "parallel", "parallel": "parallel",
    "--tabs": "tabs", "tabs": "tabs", "--no-auto-tabs": "no-auto-tabs", "no-auto-tabs": "no-auto-tabs",
    "--metadata-csv": "metadata-csv", "metadata-csv": "metadata-csv", "--html-report": "html-report", "html-report": "html-report",
    "--status": "status", "status": "status", "--diff": "diff", "diff": "diff",
}


def print_template_catalog():
    print("\nAvailable templates:\n")
    for name, options in sorted(SCAN_PROFILES.items()):
        print(f"  {name:<14} {' '.join(options)}")


def print_help_text(text):
    """Print help with colours on a terminal; plain when piped or --no-color.

    Banner cyan, headings yellow, commands/options green, descriptions plain.
    """
    if not COLORS_ENABLED:
        print(text)
        return
    lines = text.split("\n")
    in_banner = text.startswith(HELP_BANNER.strip("\n"))
    for index, line in enumerate(lines):
        stripped = line.strip()
        if in_banner:
            if stripped.startswith("scanrunner by"):
                print(c(C.MAGENTA + C.BOLD, line))
                in_banner = False
            else:
                print(c(C.CYAN + C.BOLD, line))
            continue
        if not stripped:
            print(line)
        elif index == 0 or (not line[0].isspace() and stripped.endswith(":")):
            print(c(C.YELLOW + C.BOLD, line))            # title / section heading
        elif line.startswith("Example:"):
            print(c(C.YELLOW, "Example:") + c(C.GREEN, line[len("Example:"):]))
        elif line[0].isspace() and (stripped.startswith("scanrunner")
                                    or (stripped.startswith("-") and re.search(r"\S\s{2,}\S", stripped))):
            # "  scanrunner ...   description" or "  --option ARG   description"
            match = re.match(r"(\s*\S.*?)(\s{2,}.*)?$", line)
            print(c(C.GREEN, match.group(1)) + (match.group(2) or ""))
        else:
            print(line)


def print_topic_help(topic):
    print_help_text(HELP_TOPICS[topic].strip())
    if topic == "templates":
        print_template_catalog()


def print_option_help(option):
    print_help_text(OPTION_HELP[option])


def print_all_option_help():
    for topic in ("split", "templates", "nxc", "nmap", "discovery", "reports"):
        print_topic_help(topic)
        print()
    for option in sorted(OPTION_HELP):
        print_option_help(option)
        print()



def completion_script(shell):
    """Return a lightweight native completion script for Bash or Zsh."""
    options = [
        "-h", "--help", "-v", "--version", "-f", "--file", "-i", "--ip",
        "--split", "--split-size", "--profile", "--template", "--preset", "--exclude",
        "--exclude-file", "-nxc", "--nxc", "--nxc-query", "--yes",
        "--resume", "--skip-ping", "-ok", "--skip-no-ping", "--no-color",
        "--scope-file", "--retries", "--parallel", "--tabs", "--no-auto-tabs", "-o", "--output",
        "--metadata-csv", "--html-report", "--list-templates", "--help-all",
        "--nmap", "--reports", "--nxc-native-help", "--completion",
        "--status", "--diff", "--pingme", "--pingme-only", "--pingme-path", "--pingme-args",
        "--rustscan", "--naabu", "--masscan", "--discovery-args",
    ]
    profiles = " ".join(sorted(SCAN_PROFILES))
    protocols = "smb rdp ldap winrm ssh ftp mssql wmi vnc nfs"
    queries = " ".join(sorted(NXC_QUERY_CHOICES))

    if shell == "bash":
        words = " ".join(options)
        return f"""_scanrunner_completion() {{
    local cur prev
    COMPREPLY=()
    cur="${{COMP_WORDS[COMP_CWORD]}}"
    prev="${{COMP_WORDS[COMP_CWORD-1]}}"
    case "$prev" in
        --profile|--template|--preset) COMPREPLY=( $(compgen -W "{profiles}" -- "$cur") ); return ;;
        -nxc|--nxc|--nxc-native-help) COMPREPLY=( $(compgen -W "{protocols}" -- "$cur") ); return ;;
        --nxc-query)
            local done="" part="$cur"
            [[ "$cur" == *,* ]] && done="${{cur%,*}}," && part="${{cur##*,}}"
            COMPREPLY=( $(compgen -P "$done" -W "{queries}" -- "$part") )
            compopt -o nospace 2>/dev/null; return ;;
        -f|--file|--exclude-file|--scope-file|--metadata-csv) COMPREPLY=( $(compgen -f -- "$cur") ); return ;;
        -o|--output|--status|--diff) COMPREPLY=( $(compgen -d -- "$cur") ); return ;;
    esac
    COMPREPLY=( $(compgen -W "{words}" -- "$cur") )
}}
complete -F _scanrunner_completion scanrunner
"""

    if shell == "zsh":
        return f"""#compdef scanrunner
_scanrunner() {{
  _arguments -C \\
    '(-f --file)'{{-f,--file}}'[target file]:file:_files' \\
    '(-i --ip)'{{-i,--ip}}'[single target]:target:' \\
    '--profile[profile]:profile:({profiles})' \\
    '--template[template]:template:({profiles})' \\
    '--preset[preset]:preset:({profiles})' \\
    '(-nxc --nxc)'{{-nxc,--nxc}}'[NetExec protocol]:protocol:({protocols})' \\
    '--nxc-query[NXC result fields, comma separated]:query:_values -s , query {queries}' \\
    '(-ok --skip-no-ping)'{{-ok,--skip-no-ping}}'[auto-skip wrapper ping failures]' \\
    '(-o --output)'{{-o,--output}}'[output directory]:directory:_directories' \\
    '--status[summarise an output folder]:directory:_directories' \\
    '--diff[compare two output folders]:old directory:_directories' \\
    '*:argument:'
}}
_scanrunner "$@"
"""
    raise ValueError("completion shell must be zsh or bash")


def handle_topic_help():
    """Route standalone version/help requests before argparse validation."""
    global COLORS_ENABLED
    COLORS_ENABLED = "--no-color" not in sys.argv[1:] and sys.stdout.isatty()
    arguments = [arg for arg in sys.argv[1:] if arg != "--no-color"]

    if len(arguments) == 2 and arguments[0] == "--completion":
        shell = arguments[1].lower()
        if shell not in {"zsh", "bash"}:
            print("scanrunner: error: --completion supports only zsh or bash",
                  file=sys.stderr)
            sys.exit(2)
        print(completion_script(shell), end="")
        sys.exit(0)

    # Standalone version commands must not require a target. Keep ``-v``
    # available to Nmap whenever a target was supplied.
    if arguments in (["-v"], ["--version"]):
        print(f"scanrunner {__version__}")
        sys.exit(0)

    if not arguments or arguments in (["-h"], ["--help"]):
        print_help_text(TOP_LEVEL_HELP.strip("\n"))
        sys.exit(0)

    # Any help request associated with NXC belongs to scanrunner's focused
    # NXC page. Do not forward -h to NetExec and do not start a scan.
    if any(arg in {"-nxc", "--nxc"} for arg in arguments) and any(
        arg in {"-h", "--help"} for arg in arguments
    ):
        print_topic_help("nxc")
        sys.exit(0)
    topic_aliases = {
        "nxc": "nxc", "netexec": "nxc", "template": "templates",
        "templates": "templates", "profile": "templates", "preset": "templates",
        "split": "split", "nmap": "nmap", "reports": "reports", "automation": "reports",
        "pingme": "pingme", "discovery": "discovery", "rustscan": "discovery",
        "naabu": "discovery", "masscan": "discovery", "engines": "discovery",
    }
    topic = None

    if len(arguments) == 2 and arguments[0] in {"-h", "--help"}:
        topic = topic_aliases.get(arguments[1].lower())
        option = OPTION_ALIASES.get(arguments[1].lower())
        if option:
            print_option_help(option)
            sys.exit(0)
    elif len(arguments) == 2 and arguments[1] in {"-h", "--help"}:
        option_topics = {
            "-nxc": "nxc", "--nxc": "nxc", "--split": "split", "--split-size": "split",
            "--profile": "templates", "--template": "templates", "--preset": "templates",
            "--nmap": "nmap", "--reports": "reports",
            "--pingme": "pingme", "--pingme-only": "pingme",
            "--rustscan": "discovery", "--naabu": "discovery", "--masscan": "discovery",
            "--discovery-args": "discovery",
        }
        topic = option_topics.get(arguments[0])
        option = OPTION_ALIASES.get(arguments[0])
        if option:
            print_option_help(option)
            sys.exit(0)
    elif len(arguments) == 2 and arguments[1] == "-vv":
        if arguments[0] in {"--profile", "--template", "--preset"}:
            print_template_catalog()
            sys.exit(0)
    elif len(arguments) == 1 and arguments[0].startswith("--") and arguments[0].endswith("-help"):
        topic = topic_aliases.get(arguments[0][2:-5].lower())
    elif arguments == ["--list-templates"]:
        print_template_catalog()
        sys.exit(0)
    elif arguments == ["--help-all"]:
        print_all_option_help()
        sys.exit(0)

    if topic:
        print_topic_help(topic)
        sys.exit(0)


# ═══════════════════════════════════════════════════════════════════════════════
#  ARGUMENT PARSING
# ═══════════════════════════════════════════════════════════════════════════════

# Nmap output flags. scanrunner always writes -oN/-oX itself (one report per
# target), so a user-supplied one would either collide with those or — since
# argparse reads "-oA" as "-o A" — silently change the output folder.
_NMAP_OUTPUT_FLAG = re.compile(r"^-o[NXGASM]")


def preprocess_argv(argv):
    """Resolve flags that Nmap/NetExec and scanrunner both claim.

    Returns (argv_for_argparse, passthrough_tokens, error_message). The
    passthrough tokens are appended to the scanner arguments unchanged.
    """
    nxc_mode = any(token in {"-nxc", "--nxc"} or token.startswith(("-nxc=", "--nxc="))
                   for token in argv)
    result, passthrough = [], []
    # argparse would silently keep only the last -i (or -f), dropping targets.
    for short, long in (("-i", "--ip"), ("-f", "--file")):
        if sum(token in {short, long} or token.startswith(long + "=") for token in argv) > 1:
            return argv, [], (f"{short} was given more than once — put several targets "
                              "in a file, one per line, and use -f FILE.")
    index = 0
    while index < len(argv):
        token = argv[index]
        # argparse rejects a value that looks like an option ("--fast"), so
        # bind the PingMe options string to its flag explicitly.
        if token in ("--pingme-args", "--discovery-args") and index + 1 < len(argv):
            result.append(token + "=" + argv[index + 1])
            index += 2
            continue
        # Python 3.10 argparse still abbreviates single-dash long options even
        # with allow_abbrev=False. Keep Nmap's -n out of argparse entirely.
        if token == "-n" and not nxc_mode:
            passthrough.append(token)
            index += 1
            continue
        if nxc_mode:
            # NetExec module options: -o KEY=VALUE [KEY=VALUE ...]
            if token == "-o" and index + 1 < len(argv) and "=" in argv[index + 1] \
                    and not argv[index + 1].startswith("-"):
                values = []
                index += 1
                while index < len(argv) and "=" in argv[index] and not argv[index].startswith("-"):
                    values.append(argv[index])
                    index += 1
                passthrough.extend(["-o", *values])
                continue
        else:
            if _NMAP_OUTPUT_FLAG.match(token):
                return argv, [], (
                    f"{token[:3]} is not needed: scanrunner writes a .txt and .xml "
                    "report per target itself. Remove it and use -o DIR to choose "
                    "the output folder.")
            if token == "-iR" or token.startswith("-iR"):
                return argv, [], ("-iR (random targets) is not supported: targets must "
                                  "come from -f/-i so they can be scope-checked and tracked.")
            if token.startswith("-iL") and any(
                    other in {"-f", "--file", "-i", "--ip"}
                    or other.startswith(("--file=", "--ip="))
                    for other in argv):
                # argparse would silently keep only the last -f, dropping a list.
                return argv, [], "-iL and -f/-i both give targets — use only one of them."
            if token == "-iL":
                if index + 1 >= len(argv):
                    return argv, [], "-iL requires a file name"
                result.extend(["-f", argv[index + 1]])
                index += 2
                continue
            if token.startswith("-iL"):
                result.extend(["-f", token[3:]])
                index += 1
                continue
        result.append(token)
        index += 1
    return result, passthrough, None


def parse_args():
    handle_topic_help()
    parser = argparse.ArgumentParser(
        prog="scanrunner",
        add_help=False,
        # Abbreviation matching would turn Nmap's -n into -nxc and similar;
        # every scanrunner option must be typed in full.
        allow_abbrev=False,
        formatter_class=ScanrunnerHelpFormatter,
        usage="scanrunner (-f FILE | -i TARGET) [mode/options] [scanner arguments]",
    )
    target_group = parser.add_argument_group("Target input (choose one)")
    src = target_group.add_mutually_exclusive_group(required=True)
    src.add_argument("-f", "--file",   metavar="FILE",
                     help="Text file with one IP/host per line")
    src.add_argument("-i", "--ip",     metavar="TARGET",
                     help="Single IP or CIDR subnet  (e.g. 10.0.0.0/24)")

    mode_group = parser.add_argument_group("Target preparation")
    mode_group.add_argument("--split", type=int, metavar="N",
                            help="Split --file into N balanced files and exit")
    mode_group.add_argument("--split-size", type=int, metavar="N",
                            help="Split --file into files of N targets each and exit")

    nmap_group = parser.add_argument_group("Nmap scan options")
    nmap_group.add_argument("--profile", "--template", "--preset", dest="profile",
                            choices=sorted(SCAN_PROFILES), metavar="NAME",
                            help="Use a named Nmap template (see --template -h)")
    nmap_group.add_argument("--exclude", action="append", default=[], metavar="TARGET",
                            help="Exclude target or CIDR (repeatable)")
    nmap_group.add_argument("--exclude-file", metavar="FILE",
                            help="File containing Nmap exclusions")

    engine_group = parser.add_argument_group("Port discovery engine (choose one)")
    engines = engine_group.add_mutually_exclusive_group()
    engines.add_argument("--nmap", dest="engine", action="store_const", const="nmap",
                         help="Nmap only (the default)")
    for name in DISCOVERY_ENGINES:
        engines.add_argument(f"--{name}", dest="engine", action="store_const", const=name,
                             help=f"{name} finds open TCP ports first; Nmap scans only those")
    engine_group.add_argument("--discovery-args", metavar="\"ARGS\"", default="",
                              help="Extra options for the discovery tool, e.g. \"-b 1000\"")

    nxc_group = parser.add_argument_group("NetExec (NXC) mode")
    nxc_group.add_argument("-nxc", "--nxc", metavar="PROTOCOL",
                           help="Run NXC protocol, e.g. smb, rdp, ldap")
    nxc_group.add_argument("--nxc-query", action="append", default=[], metavar="QUERY",
                           help="Table fields; see -nxc -h")

    pingme_group = parser.add_argument_group("PingMe host discovery")
    pingme_group.add_argument("--pingme", action="store_true",
                              help="Sweep targets with PingMe first; scan only live hosts")
    pingme_group.add_argument("--pingme-only", action="store_true",
                              help="Only run the PingMe sweep and save the live-host list")
    pingme_group.add_argument("--pingme-path", metavar="PATH",
                              help="pingme / pingme.py location (default: auto-detect)")
    pingme_group.add_argument("--pingme-args", metavar="\"ARGS\"", default="",
                              help="Extra PingMe options, e.g. \"--tcp-ports 22,445 --fast\"")

    workflow_group = parser.add_argument_group("Scan workflow")
    workflow_group.add_argument("--yes", action="store_true",
                        help="Run non-interactively; rescan incomplete reports")
    workflow_group.add_argument("--resume", action="store_true",
                        help="Skip targets with completed reports without prompting")
    workflow_group.add_argument("--skip-ping", action="store_true",
                        help="Skip wrapper ping checks; Nmap still performs discovery")
    workflow_group.add_argument("-ok", "--skip-no-ping", dest="skip_no_ping",
                        action="store_true",
                        help="Automatically skip and log targets that fail wrapper ping")
    workflow_group.add_argument("--no-color", action="store_true",
                        help="Disable ANSI color output")
    workflow_group.add_argument("--scope-file", metavar="FILE",
                        help="Allowlist file; refuse targets outside this scope")
    workflow_group.add_argument("--retries", type=int, default=0, metavar="N",
                        help="Retry failed scans up to N times")
    workflow_group.add_argument("--parallel", type=int, default=1, metavar="N",
                                help="Run up to N non-interactive scans concurrently")
    workflow_group.add_argument("--tabs", type=int, default=None, metavar="N",
                                help="Split targets across N terminal tabs immediately "
                                     "(skips the interactive prompt and the 20-target threshold)")
    workflow_group.add_argument("--no-auto-tabs", action="store_true",
                                help="Never offer to split into terminal tabs; always scan "
                                     "one host at a time in this window")

    report_group = parser.add_argument_group("Output and reporting")
    report_group.add_argument("-o", "--output", metavar="DIR", default=None,
                              help="Output folder (default: results; current dir for -nxc)")
    report_group.add_argument("--metadata-csv", metavar="FILE",
                        help="CSV with target,owner,environment columns")
    report_group.add_argument("--html-report", action="store_true",
                        help="Create an HTML open-port report")


    argv, passthrough, argv_error = preprocess_argv(sys.argv[1:])
    if argv_error:
        parser.error(argv_error)
    args, nmap_extra = parser.parse_known_args(argv)
    nmap_extra.extend(passthrough)
    # Keep the raw token list — do NOT join then re-split.
    # Joining then shlex.split-ing loses spaces inside quoted args
    # e.g. --script-args "user=admin pass=hi" becomes two broken tokens.
    if args.retries < 0 or args.parallel < 1:
        parser.error("--retries must be zero or greater and --parallel must be at least 1")
    if args.tabs is not None:
        if args.tabs < 2:
            parser.error("--tabs must be at least 2")
        if args.parallel > 1:
            parser.error("--tabs and --parallel are different concurrency modes — use only one")
        if args.no_auto_tabs:
            parser.error("--tabs and --no-auto-tabs contradict each other — use only one")
    if args.pingme_only:
        args.pingme = True
    if (args.pingme_path or args.pingme_args) and not args.pingme:
        parser.error("--pingme-path/--pingme-args need --pingme or --pingme-only")
    try:
        # Non-POSIX splitting keeps Windows backslash paths intact.
        args.pingme_extra = [token[1:-1] if len(token) > 1 and token[0] == token[-1] and token[0] in "\"'"
                             else token
                             for token in shlex.split(args.pingme_args, posix=os.name != "nt")]
    except ValueError as error:
        parser.error(f"--pingme-args: {error}")
    blocked = sorted({token.split("=", 1)[0] for token in args.pingme_extra} & PINGME_BLOCKED_ARGS)
    if blocked:
        parser.error("--pingme-args cannot use " + ", ".join(blocked) + ": scanrunner needs one "
                     "sweep that finishes and reports which targets are up")
    if "ask" in args.pingme_extra and "--ping-tool" in args.pingme_extra:
        parser.error("--pingme-args cannot use --ping-tool ask (PingMe runs without a prompt)")
    if args.split is not None and args.split_size is not None:
        parser.error("use only one of --split or --split-size")
    if args.split is not None:
        if not args.file:
            parser.error("--split requires --file")
        if args.split < 1:
            parser.error("--split must be at least 1")
        if args.nxc:
            parser.error("--split cannot be used with --nxc")
    if args.split_size is not None:
        if not args.file:
            parser.error("--split-size requires --file")
        if args.split_size < 1:
            parser.error("--split-size must be at least 1")
        if args.nxc:
            parser.error("--split-size cannot be used with --nxc")
    nxc_queries = []
    for value in args.nxc_query:
        nxc_queries.extend(query.strip().lower() for query in value.split(",") if query.strip())
    invalid_queries = set(nxc_queries) - NXC_QUERY_CHOICES
    if invalid_queries:
        parser.error("unknown --nxc-query value(s): " + ", ".join(sorted(invalid_queries)))
    if nxc_queries and not args.nxc:
        parser.error("--nxc-query requires --nxc")
    args.nxc_queries = list(dict.fromkeys(nxc_queries))
    if args.parallel > 1 and not args.yes:
        parser.error("--parallel requires --yes because interactive controls are unavailable")
    if args.nxc:
        unsupported_nxc_options = []
        if args.profile:
            unsupported_nxc_options.append("--profile/--template/--preset")
        if args.exclude:
            unsupported_nxc_options.append("--exclude")
        if args.exclude_file:
            unsupported_nxc_options.append("--exclude-file")
        if args.resume:
            unsupported_nxc_options.append("--resume")
        if args.skip_ping:
            unsupported_nxc_options.append("--skip-ping")
        if args.skip_no_ping:
            unsupported_nxc_options.append("-ok/--skip-no-ping")
        if args.retries:
            unsupported_nxc_options.append("--retries")
        if args.parallel > 1:
            unsupported_nxc_options.append("--parallel")
        if args.metadata_csv:
            unsupported_nxc_options.append("--metadata-csv")
        if args.html_report:
            unsupported_nxc_options.append("--html-report")
        if args.engine and args.engine != "nmap":
            unsupported_nxc_options.append(f"--{args.engine}")
        if unsupported_nxc_options:
            parser.error("NXC mode does not support: " + ", ".join(unsupported_nxc_options))
    if args.profile:
        nmap_extra = SCAN_PROFILES[args.profile] + nmap_extra
    if args.exclude:
        nmap_extra.extend(["--exclude", ",".join(args.exclude)])
    if args.exclude_file:
        nmap_extra.extend(["--excludefile", args.exclude_file])
    args.nmap_extra = nmap_extra   # list of strings, used directly in _build_nmap_command
    args.nmap_args  = " ".join(nmap_extra)   # human-readable display only
    try:
        args.discovery_extra = [token[1:-1] if len(token) > 1 and token[0] == token[-1] and token[0] in "\"'"
                                else token
                                for token in shlex.split(args.discovery_args, posix=os.name != "nt")]
    except ValueError as error:
        parser.error(f"--discovery-args: {error}")
    if args.discovery_extra and args.engine in (None, "nmap"):
        parser.error("--discovery-args needs --rustscan, --naabu or --masscan")
    if args.engine in DISCOVERY_ENGINES:
        engine = f"--{args.engine}"
        conflicts = discovery_conflicts(nmap_extra)
        if conflicts:
            parser.error(f"{engine} finds open TCP ports itself, so it can't be combined with "
                         + ", ".join(conflicts) + ". Give the ports to check with -p "
                         "(default: all 65535), or run without " + engine)
        port_spec, _ = split_port_option(nmap_extra)
        if port_spec:
            try:
                ranges = parse_port_ranges(port_spec)
            except ValueError as error:
                parser.error(f"-p {port_spec}: {error}")
            if args.engine == "rustscan" and len(ranges) > 1 and \
                    sum(high - low + 1 for low, high in ranges) > RUSTSCAN_MAX_PORT_LIST:
                parser.error(f"-p {port_spec}: RustScan needs one range (e.g. -p 1-65535) or a "
                             f"list of at most {RUSTSCAN_MAX_PORT_LIST} ports")
    if args.output is None:
        args.output = "." if args.nxc else "results"
    return args



def normalize_target(raw):
    """Normalize URLs/host:port input into a scanner-friendly host target."""
    target = str(raw).strip()
    if not target:
        return ""

    # Preserve CIDR targets exactly; ipaddress validates both IPv4 and IPv6.
    if "/" in target:
        try:
            ipaddress.ip_network(target, strict=False)
            return target
        except ValueError:
            pass

    # URL input: keep only the hostname.
    if "://" in target:
        try:
            parsed = urlsplit(target)
            if parsed.hostname:
                return parsed.hostname
        except ValueError:
            return target

    # Bracketed IPv6 with an optional port: [2001:db8::1]:443
    bracketed = re.fullmatch(r"\[([0-9A-Fa-f:]+)\](?::\d+)?", target)
    if bracketed:
        return bracketed.group(1)

    # host:port / IPv4:port. Avoid touching raw IPv6 literals containing
    # multiple colons.
    if target.count(":") == 1:
        host, port = target.rsplit(":", 1)
        if host and port.isdigit():
            return host

    return target


def resolve_scan_target(target, timeout=8):
    """Resolve a hostname with a bounded timeout.

    Returns (resolved_target, message). IP literals and CIDRs are returned
    unchanged. A failed/timeout lookup also returns the original hostname so
    Nmap can still apply its own resolver when appropriate.
    """
    target = normalize_target(target)

    try:
        if "/" in target:
            ipaddress.ip_network(target, strict=False)
            return target, "CIDR target; DNS resolution not required"
        if parse_last_octet_range(target):
            return target, "IP range target; DNS resolution not required"
        ipaddress.ip_address(target)
        return target, "IP target; DNS resolution not required"
    except ValueError:
        pass

    result = {}
    error = {}

    def _lookup():
        try:
            infos = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
            addresses = []
            for info in infos:
                address = info[4][0]
                if address not in addresses:
                    addresses.append(address)
            if addresses:
                result["address"] = addresses[0]
        except Exception as exc:
            error["error"] = exc

    worker = threading.Thread(target=_lookup, daemon=True)
    worker.start()
    worker.join(timeout)

    if worker.is_alive():
        return target, f"DNS resolution timed out after {timeout}s; using hostname"
    if "address" in result:
        return result["address"], f"{target} resolved to {result['address']}"
    if "error" in error:
        return target, f"DNS resolution failed for {target}: {error['error']}"
    return target, f"DNS resolution returned no address for {target}; using hostname"


def load_targets(path):
    """Load normalized unique targets, ignoring blank lines and comments."""
    try:
        with open(path, encoding="utf-8-sig") as file:
            raw_targets = []
            for line in file:
                cleaned = strip_inline_comment(line)
                if not cleaned:
                    continue
                normalized = normalize_target(cleaned)
                if normalized:
                    raw_targets.append(normalized)
    except OSError as error:
        print(c(C.RED + C.BOLD, f"  [!] Cannot read target file: {error}"))
        sys.exit(1)
    return list(dict.fromkeys(raw_targets))


def split_target_file(path, targets, parts):
    """Write balanced target-list parts beside the source file."""
    if parts > len(targets):
        print(c(C.RED + C.BOLD,
                f"  [!] Cannot split {len(targets)} unique target(s) into {parts} files."))
        print(c(C.YELLOW,
                f"      Choose a number from 1 to {len(targets)}, "
                "or use --split-size to split by group size instead "
                "(e.g. --split-size 50 for ~50 targets per file)."))
        sys.exit(1)

    source_path = os.path.abspath(path)
    directory, filename = os.path.split(source_path)
    stem, extension = os.path.splitext(filename)
    extension = extension or ".txt"
    base_size, remainder = divmod(len(targets), parts)
    offset = 0
    output_paths = []

    for index in range(1, parts + 1):
        size = base_size + (1 if index <= remainder else 0)
        output_path = os.path.join(directory, f"{stem}_part_{index}{extension}")
        with open(output_path, "w", encoding="utf-8") as file:
            file.write("\n".join(targets[offset:offset + size]) + "\n")
        output_paths.append(output_path)
        offset += size

    print(c(C.GREEN + C.BOLD,
            f"  [+] Target file split into {parts} file(s). Original file is unchanged."))
    for output_path in output_paths:
        print(c(C.CYAN, f"      {output_path}"))


def strip_ansi(value):
    return re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", value)


def _empty_nxc_row(target):
    return {"target": target, "port": "", "hostname": "", "os": "",
            "smbv1": "", "smb_signing": "", "null_auth": "",
            "rdp_nla": "", "details": ""}


def _is_ip_literal(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def parse_nxc_output(output, targets, null_auth_attempt=False, resolver=None):
    """Extract host facts from NetExec's human-readable protocol output.

    Every IP or hostname target gets a row, so hosts that never answered still
    show up (as blanks). CIDR and range targets get no row of their own; each
    host that responds within them shows up on its own row instead. A hostname
    target whose resolved IP appears in the output is merged into that IP's row
    rather than listed twice.
    """
    seeded = [target for target in targets
              if not is_network_target(target) and not parse_last_octet_range(target)]
    rows = {target: _empty_nxc_row(target) for target in seeded}
    # NetExec lines start with the protocol name: "SMB  10.0.0.5  445  DC01  [*] ..."
    line_pattern = re.compile(r"^([A-Z][A-Z0-9]*)\s+(\S+)\s+(\d+)\s+(\S+)\s+(.*)$")
    banner_seen = set()

    for raw_line in output.splitlines():
        line = strip_ansi(raw_line).strip()
        match = line_pattern.match(line)
        if not match:
            continue
        _, target, port, hostname, details = match.groups()
        row = rows.setdefault(target, _empty_nxc_row(target))
        row["port"] = port
        # NetExec puts the IP in the name column when it has no hostname (SSH, FTP).
        if hostname not in {"None", "(null)", "-", target}:
            row["hostname"] = hostname
        row["details"] = details

        name = re.search(r"\(name:([^)]*)\)", details, re.IGNORECASE)
        if name:
            row["hostname"] = name.group(1)
        # The OS comes from the host banner, the host's first "[*]" line
        # ("[*] Windows ... (name:DC01) ..."). Later lines (share listings,
        # "[*] Enumerated shares", module output) must not set it, even when
        # the banner had no OS (LDAP prints "None").
        if details.startswith("[*] ") and target not in banner_seen:
            banner_seen.add(target)
            operating_system = details[4:].split(" (name:", 1)[0].strip()
            if operating_system and operating_system not in {"None", "(null)"}:
                row["os"] = operating_system
        for field, pattern in (
            ("smbv1", r"SMBv1:(True|False|None)"),
            ("smb_signing", r"signing:(True|False|None)"),
            ("rdp_nla", r"NLA:(True|False|None)"),
        ):
            value = re.search(pattern, details, re.IGNORECASE)
            if value:
                row[field] = value.group(1)
        if null_auth_attempt and "[+]" in details:
            row["null_auth"] = "Success"

    # Fold hostname targets into the row of the IP they resolve to.
    for target in seeded:
        if _is_ip_literal(target) or rows[target]["port"]:
            continue
        resolved, _ = (resolver or resolve_scan_target)(target, timeout=3)
        if resolved != target and resolved in rows and rows[resolved]["port"]:
            if not rows[resolved]["hostname"]:
                rows[resolved]["hostname"] = target
            del rows[target]

    return list(rows.values())


def nxc_table_columns(protocol, queries):
    if not queries:
        return [("target", "IP"), ("hostname", "HOSTNAME"), ("os", "OS")]
    if "all" in queries:
        queries = ["os", "hostname", "smbv1", "smb-signing", "null-auth", "rdp-nla"]
    columns = [("target", "IP")]
    fields = {
        "os": ("os", "OS"), "hostname": ("hostname", "HOSTNAME"),
        "smbv1": ("smbv1", "SMBv1"), "smb-signing": ("smb_signing", "SMB Signing"),
        "null-auth": ("null_auth", "Null Auth"), "rdp-nla": ("rdp_nla", "RDP NLA"),
    }
    for query in queries:
        field = fields[query]
        if field not in columns:
            columns.append(field)
    return columns


# Per-field color, keyed by field name and (lowercased) cell value. "*" is the
# fallback color for a field when the value doesn't match a listed key. Fields
# not listed here fall back to plain white. True/False are colored by their
# security meaning rather than uniformly, since that's what a reader is
# actually scanning the table for: SMBv1 enabled or signing disabled is a
# finding (red), NLA enabled or signing enforced is not (green).
_NXC_CELL_COLORS = {
    "target":      {"*": C.CYAN + C.BOLD},
    "hostname":    {"*": C.WHITE},
    "os":          {"*": C.YELLOW},
    "smbv1":       {"true": C.RED + C.BOLD, "false": C.GREEN, "*": C.DIM},
    "smb_signing": {"true": C.GREEN, "false": C.RED + C.BOLD, "*": C.DIM},
    "rdp_nla":     {"true": C.GREEN, "false": C.RED + C.BOLD, "*": C.DIM},
    "null_auth":   {"success": C.RED + C.BOLD, "*": C.DIM},
}


def _nxc_cell_color(field, value):
    colors = _NXC_CELL_COLORS.get(field)
    if not colors:
        return C.WHITE
    return colors.get(str(value).strip().lower(), colors["*"])


# The "bad" value per security field — the one that should count as a finding
# in the summary line under the table. Absent/blank never counts (the field
# wasn't observed, not necessarily unsafe).
_NXC_FINDING_VALUE = {
    "smbv1": "true", "smb_signing": "false", "rdp_nla": "false", "null_auth": "success",
}


def print_nxc_table(rows, columns, protocol=None):
    if not rows:
        print(c(C.YELLOW, "  [!] No hosts responded — nothing to show."))
        return

    def cell_text(field, value):
        text = str(value).strip()
        return text if text else "-"

    widths = {field: max(len(title), *(len(cell_text(field, row.get(field, ""))) for row in rows))
              for field, title in columns}
    widths = {field: min(width, 46) for field, width in widths.items()}

    def format_cell(field, value):
        return cell_text(field, value)[:widths[field]].ljust(widths[field])

    content_width = sum(widths.values()) + 3 * (len(columns) - 1)
    title = "  NXC RESULTS"
    if protocol:
        title += f" — {protocol.upper()}"
    title += f"  ({len(rows)} host{'s' if len(rows) != 1 else ''})"

    print(c(C.CYAN + C.BOLD, title))
    print(c(C.DIM, "  ┌─" + "─" * content_width + "─┐"))
    header = " │ ".join(c(C.BOLD, format_cell(field, title)) for field, title in columns)
    print(c(C.DIM, "  │ ") + header + c(C.DIM, " │"))
    print(c(C.DIM, "  ├─" + "─" * content_width + "─┤"))
    findings = 0
    for row in rows:
        cells = [c(_nxc_cell_color(field, row.get(field, "")), format_cell(field, row.get(field, "")))
                 for field, _ in columns]
        print(c(C.DIM, "  │ ") + " │ ".join(cells) + c(C.DIM, " │"))
        for field, _ in columns:
            if str(row.get(field, "")).strip().lower() == _NXC_FINDING_VALUE.get(field):
                findings += 1
    print(c(C.DIM, "  └─" + "─" * content_width + "─┘"))

    finding_fields = {field for field, _ in columns} & set(_NXC_FINDING_VALUE)
    if finding_fields:
        color = C.RED + C.BOLD if findings else C.GREEN
        plural = "s" if findings != 1 else ""
        print(c(color, f"  {findings} finding{plural} across {len(rows)} host(s).") +
              c(C.DIM, "  (red = finding, green = safe)"))


def print_nxc_signing_lists(rows, output_dir, protocol, timestamp):
    """Group hosts by SMB signing: not required (relay targets), required, no answer.

    Prints each group with IP, hostname and OS, and saves the IPs of the first
    two groups one per line, ready for ntlmrelayx -tf. Returns the saved paths.
    """
    groups = {"false": [], "true": [], "": []}
    for row in rows:
        value = str(row.get("smb_signing", "")).strip().lower()
        groups[value if value in groups else ""].append(row)

    sections = (
        ("false", C.RED + C.BOLD, "SMB SIGNING NOT REQUIRED (signing:False) — relay targets"),
        ("true", C.GREEN + C.BOLD, "SMB SIGNING REQUIRED (signing:True)"),
        ("", C.DIM, "NO SIGNING RESULT (no SMB answer)"),
    )
    width = {field: max([len(title)] + [len(str(row.get(field, "")) or "-") for row in rows])
             for field, title in (("target", "IP"), ("hostname", "HOSTNAME"))}
    print()
    for key, color, title in sections:
        hosts = groups[key]
        print(c(color, f"  {title}: {len(hosts)}"))
        if not hosts:
            continue
        if key == "":
            print(c(C.DIM, "    " + ", ".join(row["target"] for row in hosts)))
            continue
        print(c(C.BOLD, "    " + "IP".ljust(width["target"]) + "  "
                + "HOSTNAME".ljust(width["hostname"]) + "  OS"))
        for row in hosts:
            print("    " + c(C.CYAN, row["target"].ljust(width["target"])) + "  "
                  + (row.get("hostname") or "-").ljust(width["hostname"]) + "  "
                  + c(C.YELLOW, row.get("os") or "-"))

    saved = []
    for key in ("false", "true"):
        if not groups[key]:
            continue
        path = os.path.join(output_dir,
                            f"nxc-{sanitize_filename(protocol)}-signing-{key}-{timestamp}.txt")
        with open(path, "w", encoding="utf-8") as file:
            file.write("".join(row["target"] + "\n" for row in groups[key]))
        saved.append(path)
    return saved


def uses_anonymous_nxc_credentials(options):
    """Return whether NXC was explicitly invoked with empty user and password values."""
    values = {}
    for index, option in enumerate(options[:-1]):
        if option in {"-u", "--username"}:
            values["username"] = options[index + 1]
        elif option in {"-p", "--password"}:
            values["password"] = options[index + 1]
    for option in options:
        if option.startswith("--username="):
            values["username"] = option.split("=", 1)[1]
        elif option.startswith("--password="):
            values["password"] = option.split("=", 1)[1]
    return values.get("username") == "" and values.get("password") == ""


def run_nxc(binary, protocol, target_source, targets, nxc_extra, queries, output_dir):
    """Run NetExec with live output, then build table exports."""
    if queries and protocol.lower() not in {"smb", "rdp"}:
        print(c(C.YELLOW,
                "  [!] Focused queries are currently parsed only from SMB/RDP output."))

    effective_extra = list(nxc_extra)
    credential_supplied = any(
        token in {"-u", "--username", "-p", "--password"}
        or token.startswith(("--username=", "--password="))
        for token in effective_extra)
    if ("null-auth" in queries or "all" in queries) and not credential_supplied:
        effective_extra.extend(["-u", "", "-p", ""])

    command = [binary, protocol, target_source, *effective_extra]
    print(c(C.DIM, "  Command : " + " ".join(part or "''" for part in redact_command(command))))
    print(c(C.DIM, "─" * 70))

    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace",
            bufsize=1,
        )
    except FileNotFoundError:
        print(c(C.RED, f"  [!] NetExec binary not found: {binary}"))
        return False

    captured = []
    assert process.stdout is not None
    for line in process.stdout:
        captured.append(line)
        print(line, end="")
    process.wait()
    output = "".join(captured)

    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    raw_path = os.path.join(output_dir, f"nxc-{sanitize_filename(protocol)}-{timestamp}.txt")
    with open(raw_path, "w", encoding="utf-8") as file:
        file.write(output)

    print(c(C.DIM, "─" * 70))
    rows = parse_nxc_output(
        output, targets,
        null_auth_attempt=uses_anonymous_nxc_credentials(effective_extra),
    )
    columns = nxc_table_columns(protocol, queries)
    print_nxc_table(rows, columns, protocol=protocol)

    fieldnames = [field for field, _ in columns]
    csv_path = os.path.join(output_dir, f"nxc-{sanitize_filename(protocol)}-{timestamp}.csv")
    json_path = os.path.join(output_dir, f"nxc-{sanitize_filename(protocol)}-{timestamp}.json")
    with open(csv_path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows({field: row.get(field, "") for field in fieldnames} for row in rows)
    with open(json_path, "w", encoding="utf-8") as file:
        json.dump([{field: row.get(field, "") for field in fieldnames} for row in rows], file, indent=2)

    signing_files = []
    if protocol.lower() == "smb" and "smb_signing" in fieldnames:
        signing_files = print_nxc_signing_lists(rows, output_dir, protocol, timestamp)

    print(c(C.GREEN, f"  [+] Saved NXC output: {raw_path}"))
    print(c(C.GREEN, f"  [+] Saved table data: {csv_path}, {json_path}"))
    for path in signing_files:
        label = "Relay targets (signing:False)" if "-signing-false-" in path else "Signing required (signing:True)"
        print(c(C.GREEN, f"  [+] {label}: {path}"))
    if process.returncode != 0:
        print(c(C.RED, f"  [!] NetExec exited with status {process.returncode}. See raw output above."))
    return process.returncode == 0



# ═══════════════════════════════════════════════════════════════════════════════
#  PING
# ═══════════════════════════════════════════════════════════════════════════════

def tool_path(name):
    """Full path of a tool on PATH (honours PATHEXT, so .cmd/.bat wrappers work)."""
    return shutil.which(name) or name


def ping_host(ip):
    # Two echo requests, so one lost packet doesn't mark a live host as down.
    if sys.platform == "win32":
        cmd = [tool_path("ping"), "-n", "2", "-w", "2000", ip]
    elif sys.platform == "darwin":
        cmd = [tool_path("ping"), "-c", "2", "-i", "0.2", "-W", "2000", ip]
    else:
        cmd = [tool_path("ping"), "-c", "2", "-i", "0.2", "-W", "2", ip]
    if sys.platform != "win32":
        r = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return r.returncode == 0
    # Windows ping exits 0 on "Destination host/net unreachable" from a router
    # or this PC, so only a real echo reply counts: "TTL=64" (IPv4) or
    # "time<1ms"/"time=5ms" (IPv6 replies have no TTL; any language).
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                       text=True, encoding="utf-8", errors="replace")
    return r.returncode == 0 and bool(re.search(r"TTL=\d+|[=<]\d+ ?ms\b", r.stdout or "", re.I))


# ═══════════════════════════════════════════════════════════════════════════════
#  PINGME  (optional fast host discovery before Nmap/NXC)
#
#  --pingme sweeps every target with PingMe (https://github.com/Madhav-Sai/PingMe)
#  first. Only live hosts are scanned; a CIDR is replaced by its live hosts, so
#  a /24 sweep turns into one Nmap scan per live IP. Hosts with no response are
#  logged to not-pingip.txt like any other no-ping target.
# ═══════════════════════════════════════════════════════════════════════════════

# PingMe options that never finish (--watch/--serve) or switch PingMe away from
# a one-shot sweep of the given targets, so scanrunner would get no usable result.
PINGME_BLOCKED_ARGS = {"--watch", "--serve", "--wol", "--wol-broadcast", "--discover6",
                       "--sub", "--reverse"}


def _pingme_command(path):
    """Return the argv prefix that runs PingMe at path, or None if missing."""
    if not path:
        return None
    path = os.path.expanduser(path)
    if os.path.isdir(path):
        path = os.path.join(path, "pingme.py")
    if not os.path.isfile(path):
        found = shutil.which(path)
        if not found:
            return None
        path = found
    if path.lower().endswith(".py"):
        return [sys.executable, path]
    return [path]


def find_pingme(explicit=None):
    """Locate PingMe: --pingme-path, $PINGME_PATH, PATH, then common folders."""
    if explicit:
        return _pingme_command(explicit)
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = [os.environ.get("PINGME_PATH"), shutil.which("pingme"),
                  os.path.join(here, "pingme.py"),
                  os.path.join(here, "PingMe"), os.path.join(os.path.dirname(here), "PingMe"),
                  os.path.join(os.path.dirname(here), "pingme"),
                  os.path.join(os.path.expanduser("~"), "PingMe")]
    for candidate in candidates:
        command = _pingme_command(candidate)
        if command:
            return command
    return None


def run_pingme(command_prefix, targets, work_dir, extra=(), no_color=False):
    """Run PingMe over targets with live output; return its parsed results.

    Returns {"alive": [...], "dead": [...], "errors": [...]} (PingMe JSON rows)
    or None when PingMe could not complete the sweep.
    """
    os.makedirs(work_dir, exist_ok=True)
    # PingMe reads only single hosts from a targets file: CIDRs go on its
    # command line, and last-octet ranges (which it doesn't know) are
    # expanded to their addresses.
    networks, hosts = [], []
    for target in targets:
        octet_range = parse_last_octet_range(target)
        if octet_range:
            first, last = (int(address) for address in octet_range)
            hosts.extend(str(ipaddress.ip_address(value)) for value in range(first, last + 1))
        elif is_network_target(target):
            networks.append(target)
        else:
            hosts.append(target)
    targets_file = os.path.join(work_dir, "targets.txt")
    with open(targets_file, "w", encoding="utf-8") as file:
        file.write("".join(host + "\n" for host in hosts))
    files = {name: os.path.join(work_dir, f"{name}.json") for name in ("alive", "dead", "errors")}
    for path in files.values():
        if os.path.exists(path):
            os.remove(path)
    # Keep PingMe's history/resume state with the results, not in the cwd,
    # unless the user chose a --data-dir themselves.
    data_dir = [] if "--data-dir" in extra else ["--data-dir", os.path.join(work_dir, "data")]
    # User options first; scanrunner's output options last so they win.
    command = [*command_prefix, *([targets_file] if hosts else []), *networks, *data_dir, *extra,
               "--out-format", "json",
               "--alive-out", files["alive"], "--dead-out", files["dead"],
               "--error-out", files["errors"],
               "--hostnames-out", os.path.join(work_dir, "hostnames.txt"),
               "--no-banner"]
    if no_color:
        command.extend(["--color", "never"])
    print(c(C.DIM, "  Command : " + " ".join(command)))
    print(c(C.DIM, "─" * 70), flush=True)
    try:
        returncode = subprocess.run(command, stdin=subprocess.DEVNULL).returncode
    except OSError as error:
        print(c(C.RED, f"  [!] Could not start PingMe: {error}"))
        return None
    print(c(C.DIM, "─" * 70))
    if returncode not in (0, 1, 4) or not os.path.exists(files["alive"]):
        print(c(C.RED, f"  [!] PingMe did not finish the sweep (exit status {returncode})."))
        return None
    results = {}
    for name, path in files.items():
        try:
            with open(path, encoding="utf-8") as file:
                rows = json.load(file)
        except (OSError, ValueError):
            rows = []
        results[name] = [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []
    return results


def _ip_or_none(value):
    try:
        return ipaddress.ip_address(str(value).split("%", 1)[0])
    except ValueError:
        return None


def filter_live_targets(targets, results):
    """Split targets into (live, dead) using PingMe results.

    A CIDR or last-octet range becomes the list of its live host IPs. Hosts
    whose probe errored are kept (unknown is not the same as down) so nothing
    is silently dropped.
    """
    keep_rows = results.get("alive", []) + results.get("errors", [])
    live_ips = {ip for ip in (_ip_or_none(row.get("ip")) for row in keep_rows) if ip}
    live_names = {str(row.get("hostname", "")).lower().rstrip(".") for row in keep_rows}
    live_names.discard("")
    live, dead = [], []
    for target in targets:
        octet_range = parse_last_octet_range(target)
        network = None
        if "/" in target:
            try:
                network = ipaddress.ip_network(target, strict=False)
            except ValueError:
                pass
        if octet_range or network is not None:
            if octet_range:
                hits = sorted(ip for ip in live_ips if ip.version == 4
                              and octet_range[0] <= ip <= octet_range[1])
            else:
                hits = sorted(ip for ip in live_ips if ip.version == network.version and ip in network)
            if hits:
                live.extend(str(ip) for ip in hits)
            else:
                dead.append(target)
            continue
        address = _ip_or_none(target)
        if address is None:
            resolved, _ = resolve_scan_target(target)
            address = _ip_or_none(resolved)
        if (address is not None and address in live_ips) or target.lower().rstrip(".") in live_names:
            live.append(target)
        else:
            dead.append(target)
    return list(dict.fromkeys(live)), dead


def pingme_sweep(args, targets, output_dir):
    """Run the --pingme sweep. Returns (live, dead) or exits on a setup error."""
    command = find_pingme(args.pingme_path)
    if command is None:
        where = f" at {args.pingme_path}" if args.pingme_path else ""
        print(c(C.RED + C.BOLD, f"  [!] PingMe not found{where}."))
        print(c(C.YELLOW, "      Install it from https://github.com/Madhav-Sai/PingMe, then either\n"
                          "      put 'pingme' on PATH, set PINGME_PATH, or pass --pingme-path PATH/pingme.py"))
        sys.exit(1)
    work_dir = os.path.join(output_dir, "pingme")
    print(c(C.CYAN + C.BOLD, f"\n  [*] PingMe sweep of {len(targets)} target(s) before scanning..."))
    results = run_pingme(command, targets, work_dir, args.pingme_extra, args.no_color)
    if results is None:
        print(c(C.YELLOW, "      Fix the PingMe problem above, or run without --pingme."))
        sys.exit(1)
    live, dead = filter_live_targets(targets, results)
    live_file = os.path.join(work_dir, "live.txt")
    with open(live_file, "w", encoding="utf-8") as file:
        file.write("".join(target + "\n" for target in live))
    errors = len(results.get("errors", []))
    print(c(C.GREEN + C.BOLD, f"  [+] PingMe: {len(live)} live host(s) to scan, "
                              f"{len(dead)} target(s) with no response"))
    if errors:
        print(c(C.YELLOW, f"  [~] {errors} probe error(s) — those hosts are scanned anyway"))
    print(c(C.CYAN, f"  [i] Live hosts saved: {live_file}\n"))
    return live, dead


# ═══════════════════════════════════════════════════════════════════════════════
#  PORT DISCOVERY ENGINES  (--rustscan / --naabu / --masscan)
#
#  A fast port scanner finds the open TCP ports of each target first; Nmap then
#  scans only those ports, with the user's own Nmap arguments (-sV, -sC, ...),
#  and writes the usual per-target reports. Everything after that — resume,
#  tabs, inventory, reconciliation — is unchanged. To add another tool, add an
#  entry to DISCOVERY_ENGINES plus its _<name>_command/_parse_<name> pair.
#
#  Without -p the engine checks all 65535 TCP ports; with -p it checks those.
#  The raw output of every discovery run is kept in OUTPUT/discovery/.
# ═══════════════════════════════════════════════════════════════════════════════

ALL_TCP_PORTS = [(1, 65535)]
DISCOVERY_MAX_HOSTS = 65536            # largest network expanded into a host list
RUSTSCAN_MAX_PORT_LIST = 10000         # RustScan -p takes a list; ranges need -r


def _rustscan_command(binary, target_arg, ranges, extra, out_file):
    command = [binary, "-a", target_arg, "-g"]
    if len(ranges) == 1:
        command += ["-r", f"{ranges[0][0]}-{ranges[0][1]}"]
    else:
        command += ["-p", ",".join(str(port) for low, high in ranges
                                   for port in range(low, high + 1))]
    return command


def _parse_rustscan(text):
    found = {}
    for line in text.splitlines():
        match = re.match(r"^\s*(\S+)\s+->\s+\[([\d,\s]*)\]", line)
        if match:
            ports = {int(port) for port in match.group(2).split(",") if port.strip()}
            found.setdefault(match.group(1), set()).update(ports)
    return found


def _naabu_command(binary, target_arg, ranges, extra, out_file):
    target_option = "-list" if os.path.isfile(target_arg) else "-host"
    return [binary, target_option, target_arg, "-p", _port_spec(ranges), "-silent"]


def _parse_naabu(text):
    found = {}
    for line in text.splitlines():
        match = re.match(r"^\s*\[?([^\s\]]+?)\]?:(\d+)\s*$", line)
        if match:
            found.setdefault(match.group(1), set()).add(int(match.group(2)))
    return found


def _masscan_command(binary, target_arg, ranges, extra, out_file):
    target_option = ["-iL", target_arg] if os.path.isfile(target_arg) else [target_arg]
    return [binary, *target_option, "-p", _port_spec(ranges), "-oL", out_file]


def _parse_masscan(text):
    found = {}
    for line in text.splitlines():
        parts = line.split()
        # "open tcp 80 10.0.0.1 1700000000"
        if len(parts) >= 4 and parts[0] == "open" and parts[1] == "tcp" and parts[2].isdigit():
            found.setdefault(parts[3], set()).add(int(parts[2]))
    return found


# name: binary, command builder, parser, whether results come from a file
# (otherwise stdout), default options as {(aliases...): value}, whether it
# needs root, whether it accepts hostnames, and an install hint.
DISCOVERY_ENGINES = {
    "rustscan": {
        "binary": "rustscan", "command": _rustscan_command, "parse": _parse_rustscan,
        "output_file": False,
        "defaults": {("-b", "--batch-size"): "2500", ("-t", "--timeout"): "1500",
                     ("--tries",): "2", ("-u", "--ulimit"): "5000",
                     ("--no-config", "-n", "-c", "--config-path"): None},
        "root": False, "hostnames": True,
        "install": "sudo apt install rustscan   (or: cargo install rustscan)",
    },
    "naabu": {
        "binary": "naabu", "command": _naabu_command, "parse": _parse_naabu,
        "output_file": False, "defaults": {},
        "root": False, "hostnames": True,
        "install": "sudo apt install naabu   (or: go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest)",
    },
    "masscan": {
        "binary": "masscan", "command": _masscan_command, "parse": _parse_masscan,
        "output_file": True,
        "defaults": {("--rate", "--max-rate"): "1000", ("--wait",): "3"},
        "root": True, "hostnames": False,
        "install": "sudo apt install masscan",
    },
}

# Nmap options that select ports some other way, or a scan that is not a TCP
# port scan: they can't be combined with a discovery engine.
_DISCOVERY_CONFLICTS = {
    "--top-ports": "--top-ports", "-F": "-F", "--port-ratio": "--port-ratio",
    "-sn": "-sn (no port scan)", "-sU": "-sU (UDP)", "-sY": "-sY (SCTP)",
    "-sZ": "-sZ (SCTP)", "-sO": "-sO (IP protocol scan)",
}


def _port_spec(ranges):
    return ",".join(str(low) if low == high else f"{low}-{high}" for low, high in ranges)


def parse_port_ranges(spec):
    """Turn an Nmap TCP port spec ("22,80,1000-2000", "-", "-1024") into
    sorted, merged (low, high) ranges. Raises ValueError for anything a
    discovery engine can't scan, such as service names or U:/S: ports."""
    ranges = []
    for part in spec.split(","):
        part = part.strip()
        if part.upper().startswith("T:"):
            part = part[2:]
        if not part:
            continue
        match = re.fullmatch(r"(\d*)-(\d*)|(\d+)", part)
        if not match:
            raise ValueError(f"unsupported port '{part}' (use numbers and ranges, TCP only)")
        if match.group(3):
            low = high = int(match.group(3))
        else:
            low = int(match.group(1) or 1)
            high = int(match.group(2) or 65535)
        if not 0 <= low <= high <= 65535:
            raise ValueError(f"bad port range '{part}'")
        ranges.append((max(low, 1), high))
    if not ranges:
        raise ValueError("no ports given")
    ranges.sort()
    merged = [ranges[0]]
    for low, high in ranges[1:]:
        if low <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], high))
        else:
            merged.append((low, high))
    return merged


def split_port_option(nmap_extra):
    """Return (port spec or None, nmap_extra without -p)."""
    spec, rest, index = None, [], 0
    while index < len(nmap_extra):
        token = nmap_extra[index]
        if token == "-p" and index + 1 < len(nmap_extra):
            spec = nmap_extra[index + 1]
            index += 2
            continue
        if token.startswith("-p") and len(token) > 2 and not token.startswith("-Pn"):
            spec = token[2:]
            index += 1
            continue
        rest.append(token)
        index += 1
    return spec, rest


def discovery_conflicts(nmap_extra):
    """Return the Nmap options in nmap_extra that a discovery engine can't honour."""
    found = []
    for token in nmap_extra:
        option = token.split("=", 1)[0]
        if option in _DISCOVERY_CONFLICTS:
            found.append(_DISCOVERY_CONFLICTS[option])
    return list(dict.fromkeys(found))


def _nmap_exclusions(nmap_extra):
    """Return the --exclude/--excludefile entries in nmap_extra as strings."""
    entries, index = [], 0
    while index < len(nmap_extra):
        option, separator, value = nmap_extra[index].partition("=")
        if option in ("--exclude", "--excludefile"):
            if not separator:
                index += 1
                value = nmap_extra[index] if index < len(nmap_extra) else ""
            if option == "--exclude":
                entries.extend(item.strip() for item in value.split(",") if item.strip())
            else:
                try:
                    with open(value, encoding="utf-8-sig") as file:
                        for line in file:
                            entries.extend(line.split("#", 1)[0].split())
                except OSError:
                    pass
        index += 1
    return entries


def _excluded_addresses(entries):
    """Return (set of excluded addresses, list of excluded networks)."""
    addresses, networks = set(), []
    for entry in entries:
        octet_range = parse_last_octet_range(entry)
        if octet_range:
            addresses.update(ipaddress.ip_address(value)
                             for value in range(int(octet_range[0]), int(octet_range[1]) + 1))
            continue
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
            continue
        except ValueError:
            pass
        resolved, _ = resolve_scan_target(entry, timeout=5)
        address = _ip_or_none(resolved)
        if address is not None:
            addresses.add(address)
    return addresses, networks


def discovery_hosts(target, nmap_extra):
    """Return the host list a discovery engine should probe for a network
    target (CIDR or last-octet range), without Nmap's exclusions. Returns
    None for a single host. Raises ValueError for a network that is too big."""
    octet_range = parse_last_octet_range(target)
    if octet_range:
        candidates = [ipaddress.ip_address(value)
                      for value in range(int(octet_range[0]), int(octet_range[1]) + 1)]
    elif "/" in target:
        network = ipaddress.ip_network(target.split("%", 1)[0], strict=False)
        if network.num_addresses > DISCOVERY_MAX_HOSTS:
            raise ValueError(f"{target} has {network.num_addresses} addresses; split it into "
                             f"networks of at most {DISCOVERY_MAX_HOSTS} (a /16)")
        candidates = list(network.hosts()) if network.num_addresses > 2 else list(network)
    else:
        return None
    addresses, networks = _excluded_addresses(_nmap_exclusions(nmap_extra))
    return [str(address) for address in candidates
            if address not in addresses
            and not any(address.version == net.version and address in net for net in networks)]


class Discovery:
    """A configured discovery engine for one run."""

    def __init__(self, engine, extra, port_ranges, log_dir):
        self.engine = engine
        self.spec = DISCOVERY_ENGINES[engine]
        self.extra = list(extra)
        self.ranges = port_ranges
        self.log_dir = log_dir

    def binary(self):
        return shutil.which(self.spec["binary"])

    def _defaults(self):
        """Default options the user didn't set in --discovery-args (a value
        of None is a flag). Tools refuse an option given twice."""
        present = {token.split("=", 1)[0] for token in self.extra}
        options = []
        for aliases, value in self.spec["defaults"].items():
            if not present & set(aliases):
                options += [aliases[0]] if value is None else [aliases[0], value]
        return options

    def command(self, target_arg, out_file):
        command = self.spec["command"](tool_path(self.spec["binary"]), target_arg,
                                       self.ranges, self.extra, out_file)
        return command + self._defaults() + self.extra

    def run(self, target, nmap_extra, show=print):
        """Probe one target. Returns (status, {host: set(ports)}, detail):
        status is OK, FAILED or FATAL (a usage error that would hit every host)."""
        os.makedirs(self.log_dir, exist_ok=True)
        base = os.path.join(self.log_dir, f"{sanitize_filename(target)}.{self.engine}")
        log_path, out_file = base + ".txt", base + ".out"
        try:
            hosts = discovery_hosts(target, nmap_extra)
        except ValueError as error:
            return "FATAL", {}, str(error)
        if hosts is not None:
            if not hosts:
                return "OK", {}, ""
            target_arg = base + ".targets"
            with open(target_arg, "w", encoding="utf-8") as file:
                file.write("".join(host + "\n" for host in hosts))
        else:
            target_arg = target
            if not self.spec["hostnames"] and _ip_or_none(target) is None:
                resolved, _ = resolve_scan_target(target, timeout=5)
                if _ip_or_none(resolved) is None:
                    return "FAILED", {}, f"could not resolve {target} for {self.engine}"
                target_arg = resolved
        command = self.command(target_arg, out_file)
        show(c(C.DIM, f"  Ports   : {' '.join(command)}"))
        if os.path.exists(out_file):
            os.remove(out_file)
        started = time.time()
        try:
            result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                                    errors="replace", check=False)
        except OSError as error:
            return "FATAL", {}, f"could not start {self.engine}: {error}"
        output = result.stdout or ""
        if self.spec["output_file"]:
            try:
                with open(out_file, encoding="utf-8", errors="replace") as file:
                    parsed_text = file.read()
            except OSError:
                parsed_text = ""
        else:
            parsed_text = output
        with open(log_path, "w", encoding="utf-8") as file:
            file.write("$ " + " ".join(command) + "\n" + output
                       + (("\n" + parsed_text) if self.spec["output_file"] else ""))
        if result.returncode != 0:
            last = [line for line in output.splitlines() if line.strip()][-3:]
            detail = (f"{self.engine} exited with status {result.returncode}"
                      + (": " + " | ".join(last) if last else "") + f"; log: {log_path}")
            # Exit status 2 is a command-line usage error (bad --discovery-args).
            return ("FATAL" if result.returncode == 2 else "FAILED"), {}, detail
        found = self.spec["parse"](parsed_text)
        ports = sorted({port for host_ports in found.values() for port in host_ports})
        took = round(time.time() - started, 2)
        if ports:
            show(c(C.GREEN, f"  [+] {self.engine} found {len(ports)} open TCP port(s) on "
                            f"{len(found)} host(s) in {took}s: {_port_spec([(p, p) for p in ports])}"))
        else:
            show(c(C.DIM, f"  [i] {self.engine} found no open TCP ports in {took}s"))
        return "OK", found, ""


# Nmap options kept for the host-discovery-only run that records a target on
# which the engine found no open ports (other options would clash with -sn).
_SN_KEEP_FLAGS = {"-Pn", "-n", "-R", "-6", "--system-dns", "--reason", "-v", "-vv", "-d"}
_SN_KEEP_WITH_VALUE = {"--host-timeout", "-e", "--dns-servers", "-S", "--source-port", "-g",
                       "--max-retries", "--min-rate", "--max-rate", "--exclude", "--excludefile",
                       "--ttl", "--data-length", "--initial-rtt-timeout", "--max-rtt-timeout"}


def _host_discovery_args(nmap_extra):
    kept, index = ["-sn"], 0
    while index < len(nmap_extra):
        token = nmap_extra[index]
        option = token.split("=", 1)[0]
        if token in _SN_KEEP_FLAGS or re.fullmatch(r"-T[0-5]", token):
            kept.append(token)
        elif option in _SN_KEEP_WITH_VALUE:
            kept.append(token)
            if "=" not in token and index + 1 < len(nmap_extra):
                index += 1
                kept.append(nmap_extra[index])
        index += 1
    return kept


def discovery_plan(discovery, target, nmap_extra, show=print):
    """Run the discovery engine for target and work out the Nmap run.

    Returns (status, nmap_extra, scan_targets, detail). With open ports, Nmap
    gets -p <found ports> -Pn (the engine proved the host is up) and, for a
    network target, only the hosts that had open ports. With none, Nmap does a
    host-discovery-only run (-sn) so the target still gets a real report.
    """
    status, found, detail = discovery.run(target, nmap_extra, show)
    if status != "OK":
        return status, nmap_extra, None, detail
    _, without_ports = split_port_option(nmap_extra)
    ports = sorted({port for host_ports in found.values() for port in host_ports})
    if not ports:
        return "OK", _host_discovery_args(without_ports), None, ""
    extra = list(without_ports)
    if not has_nmap_option(extra, "-Pn"):
        extra.append("-Pn")
    extra += ["-p", _port_spec([(port, port) for port in ports])]
    scan_targets = None
    if is_network_target(target):
        scan_targets = sorted(found, key=lambda host: (_ip_or_none(host) is None,
                                                       _ip_or_none(host) or ipaddress.ip_address(0), host))
    return "OK", extra, scan_targets, ""


def make_discovery(args, output_dir):
    """Return a Discovery for this run, or None for plain Nmap. Exits on a setup error."""
    if not args.engine or args.engine == "nmap":
        return None
    spec = DISCOVERY_ENGINES[args.engine]
    if shutil.which(spec["binary"]) is None:
        print(c(C.RED + C.BOLD, f"\n  [!] {spec['binary']} not found in PATH."))
        print(c(C.YELLOW, f"      Install it: {spec['install']}"))
        sys.exit(1)
    if spec["root"] and hasattr(os, "geteuid") and os.geteuid() != 0:
        print(c(C.RED + C.BOLD, f"\n  [!] {args.engine} needs root (raw packets). Re-run with sudo."))
        sys.exit(1)
    port_spec, _ = split_port_option(args.nmap_extra)
    ranges = parse_port_ranges(port_spec) if port_spec else ALL_TCP_PORTS
    return Discovery(args.engine, args.discovery_extra, ranges, os.path.join(output_dir, "discovery"))


# ═══════════════════════════════════════════════════════════════════════════════
#  SCAN FILE INSPECTION
# ═══════════════════════════════════════════════════════════════════════════════

def get_file_status(filepath):
    """Classify an Nmap normal-output report.

    COMPLETE    finished, results are whole
    DOWN        finished, but Nmap found 0 hosts up
    TIMEOUT     finished, but a host hit --host-timeout (results are partial)
    UNRESOLVED  finished, but the target never resolved (0 IP addresses)
    INCOMPLETE  no "Nmap done" line — interrupted or still running
    UNKNOWN     unreadable / missing
    """
    try:
        with open(filepath, "rb") as f:
            content = f.read().decode(errors="ignore")
    except Exception:
        return "UNKNOWN"
    tail = content[-4096:]
    if "Nmap done" not in tail:
        return "INCOMPLETE"
    if re.search(r"Nmap done.*\b0 IP addresses\b", tail):
        return "UNRESOLVED"
    if "due to host timeout" in content:
        return "TIMEOUT"
    if re.search(r"\(0 hosts? up\)", tail):
        return "DOWN"
    return "COMPLETE"


REPORT_STATUS_PROBLEMS = {
    "TIMEOUT": "Nmap hit --host-timeout before finishing (partial results kept); "
               "raise --host-timeout and rescan",
    "UNRESOLVED": "Nmap could not resolve the target (0 IP addresses scanned)",
    "INCOMPLETE": "Nmap exited without finishing the report",
    "UNKNOWN": "Nmap produced no report file",
}

def show_last_lines(filepath, lines=15):
    try:
        with open(filepath, "r", errors="ignore") as f:
            content = f.readlines()
        sep()
        print(c(C.CYAN, f"  Last {lines} lines"))
        sep()
        for line in content[-lines:]:
            print(c(C.DIM, "  " + line.rstrip()))
        sep()
    except Exception as e:
        print(c(C.RED, f"  [!] Error reading file: {e}"))

def display_existing_scan(filepath):
    status       = get_file_status(filepath)
    stat         = os.stat(filepath)
    modified     = datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
    size_kb      = round(stat.st_size / 1024, 2)
    status_color = {"COMPLETE": C.GREEN, "DOWN": C.ORANGE}.get(status, C.YELLOW)
    if status == "DOWN":
        status += " (Nmap finished, 0 hosts up)"
    elif status in {"TIMEOUT", "UNRESOLVED"}:
        status += f" ({REPORT_STATUS_PROBLEMS[status]})"

    print(c(C.BLUE + C.BOLD, "\n  ╔══ Existing Scan Found " + "═" * 44))
    print(c(C.BLUE + C.BOLD, "  ║"))
    print(c(C.BLUE + C.BOLD, "  ║  ") + f"Status   : {c(status_color + C.BOLD, status)}")
    print(c(C.BLUE + C.BOLD, "  ║  ") + f"Modified : {c(C.WHITE, modified)}")
    print(c(C.BLUE + C.BOLD, "  ║  ") + f"Size     : {c(C.WHITE, str(size_kb) + ' KB')}")
    print(c(C.BLUE + C.BOLD, "  ╚" + "═" * 66))
    show_last_lines(filepath)

def view_full_report(filepath):
    pager = "less" if shutil.which("less") else "cat"
    subprocess.run([pager, filepath])


# ═══════════════════════════════════════════════════════════════════════════════
#  OPEN PORTS PARSER
#
#  Every scan writes <target>.txt (-oN) and <target>.xml (-oX). The XML is the
#  authoritative source — it separates hosts (a CIDR target covers many) and
#  carries product/version data. The normal output is the fallback for
#  interrupted scans (whose XML is truncated) and reports written by older
#  versions that had no XML.
# ═══════════════════════════════════════════════════════════════════════════════

def _xml_report_path(report_path):
    return f"{os.path.splitext(report_path)[0]}.xml"


def _hosts_from_xml(xml_path):
    root = ET.parse(xml_path).getroot()
    if root.tag != "nmaprun":
        raise ValueError("not an Nmap XML report")
    hosts = []
    for host in root.findall("host"):
        status = host.find("status")
        addresses = {addr.get("addrtype"): addr.get("addr") for addr in host.findall("address")}
        hostname = host.find("hostnames/hostname")
        entry = {
            "address": addresses.get("ipv4") or addresses.get("ipv6") or "",
            "hostname": hostname.get("name", "") if hostname is not None else "",
            "status": status.get("state", "unknown") if status is not None else "unknown",
            "ports": [],
        }
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            name = version = ""
            if service is not None:
                name = service.get("name", "")
                version = " ".join(part for part in (service.get("product", ""),
                                                     service.get("version", ""),
                                                     service.get("extrainfo", "")) if part)
            entry["ports"].append({
                "port": f"{port.get('portid')}/{port.get('protocol')}",
                "service": name or "unknown",
                "version": version,
            })
        hosts.append(entry)
    return hosts


_REPORT_HEADER = re.compile(r"^Nmap scan report for (?:(\S+) \(([^)]+)\)|(\S+))")
_PORT_LINE = re.compile(r"^\s*(\d+/\w+)\s+open\s+(\S+)(?:\s+(.*\S))?\s*$")


def _hosts_from_normal_output(report_path):
    hosts = []
    current = None
    with open(report_path, "r", errors="ignore") as f:
        for line in f:
            header = _REPORT_HEADER.match(line)
            if header:
                name, address, bare = header.groups()
                current = {"address": address or bare, "hostname": name or "",
                           "status": "up", "ports": []}
                hosts.append(current)
                continue
            if current is None:
                continue
            if line.startswith("Host seems down") or "host down" in line.lower():
                current["status"] = "down"
            port = _PORT_LINE.match(line)
            if port:
                current["ports"].append({"port": port.group(1), "service": port.group(2),
                                         "version": port.group(3) or ""})
    return hosts


def parse_nmap_hosts(report_path):
    """Return per-host results for a target's report.

    Each host is {"address", "hostname", "status", "ports": [{"port",
    "service", "version"}]}; only open ports are listed. Returns [] when the
    report doesn't exist.
    """
    xml_path = _xml_report_path(report_path)
    if os.path.exists(xml_path):
        try:
            return _hosts_from_xml(xml_path)
        except (ET.ParseError, ValueError, OSError):
            pass   # truncated XML from an interrupted scan — use the text report
    if not os.path.exists(report_path):
        return []
    try:
        return _hosts_from_normal_output(report_path)
    except OSError:
        return []


def port_label(port):
    return f"{port['port']}/{port['service']}"


def parse_open_ports(filepath):
    """Return 'port/proto/service' strings for every open port in a report."""
    return [port_label(port) for host in parse_nmap_hosts(filepath) for port in host["ports"]]


def host_label(target, host):
    """Label a discovered host for display, relative to the target that found it.

    CIDR/range targets: "10.0.0.5 (10.0.0.0/24)"; hostname targets:
    "web.lab (10.0.0.5)"; otherwise just the address.
    """
    if not host or host == target:
        return target
    if is_network_target(target) or parse_last_octet_range(target):
        return f"{host} ({target})"
    return f"{target} ({host})"


def hosts_with_open_ports(report_path):
    """Return [(host_label, [port labels])] for hosts in a report that have open ports."""
    result = []
    for host in parse_nmap_hosts(report_path):
        if host["ports"]:
            label = host["address"] or host["hostname"]
            result.append((label, [port_label(port) for port in host["ports"]]))
    return result


# ═══════════════════════════════════════════════════════════════════════════════
#  PROGRESS BAR
#  FIX: progress_bar(current, total) called with current=idx BEFORE scanning.
#  Now uses 0-based pre-scan index so 100% only shows when all done.
# ═══════════════════════════════════════════════════════════════════════════════

def progress_bar(done, total):
    """done = number of IPs fully processed so far (before current scan)."""
    percent = (done / total) * 100
    filled  = int(40 * done / total)
    bar     = "█" * filled + "░" * (40 - filled)
    print()
    print(
        c(C.BOLD, "  Progress  [") + c(C.CYAN, bar) + c(C.BOLD, "]  ") +
        c(C.YELLOW + C.BOLD, f"{percent:.1f}%") +
        c(C.DIM,             f"  ({done}/{total})  {total - done} remaining")
    )
    print()


# ═══════════════════════════════════════════════════════════════════════════════
#  NMAP — BUILD COMMAND
# ═══════════════════════════════════════════════════════════════════════════════

def _build_nmap_command(target, output_file, nmap_extra, use_pn=False, scan_targets=None):
    """scan_targets: the hosts to give Nmap instead of target (a port
    discovery engine narrowed a network target to the hosts with open ports)."""
    cmd = [tool_path("nmap")]

    # Show Nmap progress every 15 seconds
    if not has_nmap_option(nmap_extra, "--stats-every"):
        cmd.extend(["--stats-every", "15s"])

    if use_pn and not has_nmap_option(nmap_extra, "-Pn"):
        cmd.append("-Pn")

    # Nmap refuses an IPv6 address or subnet without -6.
    if is_ipv6_target(target) and "-6" not in nmap_extra:
        cmd.append("-6")

    if nmap_extra:
        cmd.extend(nmap_extra)

    xml_file = f"{os.path.splitext(output_file)[0]}.xml"
    cmd.extend(["-oN", output_file, "-oX", xml_file, "--", *(scan_targets or [target])])

    return cmd
   


# ═══════════════════════════════════════════════════════════════════════════════
#  RAW-SAFE OUTPUT
#
#  When the key-watcher calls tty.setraw(), the terminal stops translating
#  \n → \r\n for ALL threads including main.  Every print() then starts from
#  wherever the cursor already is, scattering lines across the screen.
#
#  Fix: all output inside run_nmap_scan uses rprint() which writes \r\n
#  explicitly, guaranteeing every line starts at column 0 regardless of
#  terminal mode.
# ═══════════════════════════════════════════════════════════════════════════════

def _rprint(text=""):
    """Print with \r\n so output is always column-0 even in raw tty mode."""
    sys.stdout.write(text + "\r\n")
    sys.stdout.flush()

def _rticker(text):
    """Overwrite current line in-place (for live timer). No newline.

    Skipped when stdout isn't a terminal: in a log file or pipe each redraw
    would pile up as another copy of the line.
    """
    if not sys.stdout.isatty():
        return
    sys.stdout.write("\r" + text + "  ")
    sys.stdout.flush()

def _rclear():
    """Clear the current ticker line before printing real output."""
    if not sys.stdout.isatty():
        return
    sys.stdout.write("\r" + " " * 72 + "\r")
    sys.stdout.flush()


def run_nmap_scan(target, output_file, nmap_extra, use_pn=False, scan_targets=None):
    cmd = _build_nmap_command(target, output_file, nmap_extra, use_pn, scan_targets)

    _rprint(c(C.DIM, "  Command : " + " ".join(cmd)))
    _rprint(c(C.DIM, "─" * 70))

    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace",
            bufsize=1
        )
    except FileNotFoundError:
        _rprint(c(C.RED, "  [!] nmap binary not found."))
        return False

    skip_flag        = threading.Event()
    abort_flag       = threading.Event()
    status_requested = threading.Event()
    _proc_done       = threading.Event()

    line_queue    = queue.Queue()
    stdin_is_tty  = sys.stdin.isatty()
    open_ports    = []   # track open ports found so far for Space status
    recent_lines  = deque(maxlen=NMAP_FATAL_CONTEXT_LINES)   # for fatal-error reporting

    # ── stdout reader thread ──────────────────────────────────────────────────
    def _read_stdout():
        try:
            for raw in proc.stdout:
                line_queue.put(raw)
        except Exception:
            pass
        finally:
            line_queue.put(None)

    reader = threading.Thread(target=_read_stdout, daemon=True)
    reader.start()

    # ── key watcher thread ────────────────────────────────────────────────────
    # Runs in raw mode — catches Space / Ctrl+X / Ctrl+C as raw bytes.
    def _handle_key(ch):
        """Return True when the watcher should stop."""
        if ch == "\x18":       # Ctrl+X — skip host
            skip_flag.set()
            return True
        if ch == "\x03":       # Ctrl+C — full abort
            abort_flag.set()
            return True
        if ch == " ":          # Space — scanrunner's status block
            status_requested.set()
        return False

    def _watch_keys_windows():
        try:
            while not skip_flag.is_set() and not _proc_done.is_set() \
                    and not abort_flag.is_set():
                if not msvcrt.kbhit():
                    time.sleep(0.1)
                    continue
                ch = msvcrt.getwch()
                if ch in ("\x00", "\xe0"):   # arrow/function key: drop its 2nd code
                    msvcrt.getwch()
                    continue
                if _handle_key(ch):
                    break
        except Exception:
            pass

    def _watch_keys():
        if not stdin_is_tty or not LIVE_KEYS_SUPPORTED:
            return
        if not RAW_MODE_SUPPORTED:
            _watch_keys_windows()
            return
        fd = sys.stdin.fileno()
        try:
            tty.setraw(fd)
            while not skip_flag.is_set() and not _proc_done.is_set() \
                    and not abort_flag.is_set():
                ready, _, _ = select.select([sys.stdin], [], [], 0.2)
                if ready and _handle_key(sys.stdin.read(1)):
                    break
        except Exception:
            pass
        finally:
            restore_terminal()

    watcher    = threading.Thread(target=_watch_keys, daemon=True)
    scan_start = time.time()
    watcher.start()

    # ── terminal width ────────────────────────────────────────────────────────
    try:
        term_width = shutil.get_terminal_size(fallback=(120, 24)).columns
    except Exception:
        term_width = 120
    PREFIX_LEN = 10   # "  [MM:SS] " without ANSI codes

    # ── main output loop ──────────────────────────────────────────────────────
    while True:
        if skip_flag.is_set() or abort_flag.is_set():
            break

        # ── Space: print clean status block ──────────────────────────────────
        if status_requested.is_set():
            elapsed  = int(time.time() - scan_start)
            mins, secs = divmod(elapsed, 60)
            _rclear()
            _rprint()
            _rprint(c(C.CYAN + C.BOLD,  "  ┌─ STATUS " + "─" * 40))
            _rprint(c(C.CYAN + C.BOLD,  f"  │  Target  : ") + c(C.WHITE, target))
            _rprint(c(C.CYAN + C.BOLD,  f"  │  Elapsed : ") + c(C.YELLOW + C.BOLD, f"{mins:02d}:{secs:02d}"))
            _rprint(c(C.CYAN + C.BOLD,  f"  │  PID     : ") + c(C.WHITE, str(proc.pid)))
            if open_ports:
                _rprint(c(C.CYAN + C.BOLD, f"  │  Open    : ") +
                        c(C.GREEN, "  ".join(open_ports)))
            else:
                _rprint(c(C.CYAN + C.BOLD, f"  │  Open    : ") + c(C.DIM, "none yet"))
            _rprint(c(C.CYAN + C.BOLD,  "  └" + "─" * 50))
            _rprint()
            status_requested.clear()

        # ── Try to get a line from nmap ───────────────────────────────────────
        try:
            raw_line = line_queue.get(timeout=0.2)
        except queue.Empty:
            if proc.poll() is not None and line_queue.empty():
                break
            # No nmap output right now — update live timer in place
            elapsed = int(time.time() - scan_start)
            mins, secs = divmod(elapsed, 60)
            _rticker(
                c(C.DIM, f"  [{mins:02d}:{secs:02d}]") +
                c(C.DIM,  f"  scanning {target}") +
                (c(C.GREEN, f"  |  {len(open_ports)} open") if open_ports else "") +
                (c(C.DIM, "   Space=status  Ctrl+X=skip  Ctrl+C=exit")
                 if stdin_is_tty and LIVE_KEYS_SUPPORTED else "")
            )
            continue

        if raw_line is None:   # sentinel
            break

        # ── Got a line — clear ticker, then print ─────────────────────────────
        _rclear()

        line    = raw_line.rstrip()
        if line.strip():
            recent_lines.append(line)
        elapsed = int(time.time() - scan_start)
        mins, secs = divmod(elapsed, 60)
        ts      = c(C.DIM, f"  [{mins:02d}:{secs:02d}] ")

        max_content = term_width - PREFIX_LEN - 1
        if len(line) > max_content:
            line = line[:max_content - 3] + "..."

        if not line.strip():
            continue
        elif re.search(r'\bopen\b', line) or "Discovered" in line:
            # Track for Space status
            m = re.match(r"^\s*(\d+/\w+)\s+open\s+(\S+)", line)
            if m:
                entry = f"{m.group(1)}/{m.group(2)}"
                if entry not in open_ports:
                    open_ports.append(entry)
            _rprint(ts + c(C.GREEN, line))
        elif re.search(r'\b(closed|filtered)\b', line):
            _rprint(ts + c(C.DIM, line))
        elif any(x in line for x in ["WARNING", "WARN", "failed", "Failed"]):
            _rprint(ts + c(C.YELLOW, line))
        elif line.startswith("Nmap scan report") or line.startswith("Host is"):
            _rprint(ts + c(C.CYAN + C.BOLD, line))
        elif line.startswith("Nmap done"):
            _rprint(ts + c(C.GREEN + C.BOLD, line))
        elif (
    	     line.startswith("Stats:")
    	     or "Timing:" in line
    	     or ("%" in line and "remaining" in line)
         ):
            _rprint(ts + c(C.CYAN + C.BOLD, line))
        else:
            _rprint(ts + c(C.WHITE, line))

    # ── cleanup ───────────────────────────────────────────────────────────────
    _rclear()   # erase any live timer line before printing final output

    if skip_flag.is_set() or abort_flag.is_set():
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        _proc_done.set()
        reader.join(timeout=2)
        watcher.join(timeout=1)
        restore_terminal()
        try:
            proc.stdout.close()
        except Exception:
            pass

        if abort_flag.is_set():
            raise KeyboardInterrupt

        _rprint(c(C.YELLOW, "─" * 70))
        _rprint(c(C.YELLOW + C.BOLD, f"  [~] Skipped {target}."))
        return "SKIPPED"

    # Natural exit
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass

    elapsed = int(time.time() - scan_start)
    mins, secs = divmod(elapsed, 60)

    _proc_done.set()
    reader.join(timeout=2)
    watcher.join(timeout=1)
    restore_terminal()

    _rprint(c(C.DIM, "─" * 70))

    fatal = nmap_fatal_reason(recent_lines)
    if fatal:
        _rprint(c(C.RED + C.BOLD, "  [x] Nmap stopped with a fatal error:"))
        for reason_line in fatal.splitlines():
            _rprint(c(C.RED, f"      {reason_line}"))
        return "FATAL"

    # If Nmap printed output and produced a report file, treat as success
    if proc.returncode is None:
        return False

    return proc.returncode == 0


# Nmap refuses to run at all for configuration errors — a scan type that needs
# root, a bad port spec, a missing NSE script ("... QUITTING!"), or an unknown
# or incomplete option ("See the output of nmap -h ..."). Those fail
# identically for every host, so the run stops instead of burning through the
# whole list.
NMAP_FATAL_CONTEXT_LINES = 6
_NMAP_FATAL_MARKERS = ("QUITTING!", "See the output of nmap -h")


def nmap_fatal_reason(lines):
    """Return the lines explaining a fatal Nmap error, or None."""
    lines = [line for line in lines if line.strip()]
    if not any(marker in line for line in lines for marker in _NMAP_FATAL_MARKERS):
        return None
    return "\n".join(lines[-NMAP_FATAL_CONTEXT_LINES:])


def run_nmap_quiet(target, output_file, nmap_extra, use_pn, retries, discovery=None):
    """Run a non-interactive scan.

    Returns (status, attempts, detail): status is COMPLETE, DOWN, FAILED or
    FATAL. For FAILED/FATAL, Nmap's console output is saved beside the report
    as <target>.error.log; detail explains the failure and names that log
    (FATAL: Nmap's error lines). With a discovery engine, it runs first on
    every attempt and Nmap scans only the ports it found.
    """
    error_log = f"{os.path.splitext(output_file)[0]}.error.log"
    output = ""
    reason = ""
    for attempt in range(1, retries + 2):
        scan_args, scan_targets = nmap_extra, None
        if discovery:
            status, scan_args, scan_targets, detail = discovery_plan(
                discovery, target, nmap_extra, show=lambda text: None)
            if status == "FATAL":
                return "FATAL", attempt, detail
            if status != "OK":
                reason = detail
                output = detail + "\n"
                continue
        result = subprocess.run(
            _build_nmap_command(target, output_file, scan_args, use_pn, scan_targets),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace",
            check=False,
        )
        output = result.stdout or ""
        fatal = nmap_fatal_reason(output.splitlines())
        if fatal:
            with open(error_log, "w", encoding="utf-8") as file:
                file.write(output)
            return "FATAL", attempt, fatal
        status = get_file_status(output_file)
        if result.returncode == 0 and status in {"COMPLETE", "DOWN"}:
            if os.path.exists(error_log):
                os.remove(error_log)   # stale log from an earlier failed run
            return status, attempt, ""
        reason = (REPORT_STATUS_PROBLEMS.get(status) if result.returncode == 0
                  else f"Nmap exited with status {result.returncode}")
    with open(error_log, "w", encoding="utf-8") as file:
        file.write(output)
    return "FAILED", retries + 1, f"{reason}; console output: {error_log}"


# ═══════════════════════════════════════════════════════════════════════════════
#  OPEN PORTS ONE-LINER  (shown after each completed scan)
# ═══════════════════════════════════════════════════════════════════════════════

def print_open_ports_oneliner(ip, filepath):
    hosts = hosts_with_open_ports(filepath)
    if not hosts:
        print(c(C.DIM, "  No open ports found."))
        return []
    if len(hosts) == 1 and not is_network_target(ip) and not parse_last_octet_range(ip):
        print(c(C.GREEN + C.BOLD, "  Open  →  ") + c(C.WHITE, "  ".join(hosts[0][1])))
    else:
        for host, ports in hosts:
            print(c(C.GREEN + C.BOLD, f"  Open  →  {host:<16} ") + c(C.WHITE, "  ".join(ports)))
    return [port for _, ports in hosts for port in ports]


INVENTORY_FIELDS = ["target", "host", "hostname", "owner", "environment", "port_service", "version"]


def inventory_rows_for_target(output_dir, target, metadata):
    details = metadata.get(target, {})
    report = os.path.join(output_dir, f"{sanitize_filename(target)}.txt")
    rows = []
    for host in parse_nmap_hosts(report):
        for port in host["ports"]:
            rows.append({
                "target": target,
                "host": host["address"],
                "hostname": host["hostname"],
                "owner": details.get("owner", ""),
                "environment": details.get("environment", ""),
                "port_service": port_label(port),
                "version": port["version"],
            })
    return rows


def render_html_report(rows):
    """Return a standalone HTML page: per-host open ports plus a by-service summary."""
    esc = lambda value: html.escape(str(value or ""))
    hosts = sorted({(row.get("host") or row.get("target", "")) for row in rows})
    by_service = {}
    for row in rows:
        by_service.setdefault(row.get("port_service", ""), set()).add(
            row.get("host") or row.get("target", ""))

    host_rows = "\n".join(
        "<tr>" + "".join(f"<td>{esc(row.get(field))}</td>" for field in INVENTORY_FIELDS) + "</tr>"
        for row in rows
    ) or f"<tr><td colspan=\"{len(INVENTORY_FIELDS)}\">No open ports found.</td></tr>"
    service_rows = "\n".join(
        f"<tr><td>{esc(service)}</td><td>{len(service_hosts)}</td>"
        f"<td>{esc(', '.join(sorted(service_hosts)))}</td></tr>"
        for service, service_hosts in sorted(by_service.items(),
                                             key=lambda item: (-len(item[1]), item[0]))
    ) or "<tr><td colspan=\"3\">No open ports found.</td></tr>"
    headers = "".join(f"<th>{esc(field.replace('_', ' ').title())}</th>" for field in INVENTORY_FIELDS)
    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return (
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<title>Scanrunner Inventory</title>"
        "<style>:root{color-scheme:light dark}body{font-family:system-ui,sans-serif;margin:2rem;"
        "line-height:1.4}table{border-collapse:collapse;margin-bottom:2rem;width:100%}"
        "th,td{border:1px solid #8886;padding:.4rem .6rem;text-align:left;vertical-align:top}"
        "th{background:#8882}.meta{opacity:.75}</style>"
        "<h1>Scanrunner Open-Port Inventory</h1>"
        f"<p class=\"meta\">Generated {esc(generated)} · {len(hosts)} host(s) with open ports · "
        f"{len(rows)} open port(s) · {len(by_service)} distinct service(s)</p>"
        f"<h2>By service</h2><table><tr><th>Port / Service</th><th>Hosts</th><th>Host list</th></tr>"
        f"{service_rows}</table>"
        f"<h2>By host</h2><table><tr>{headers}</tr>{host_rows}</table></html>"
    )


def write_inventory(output_dir, targets, metadata, write_html):
    """Write machine-readable port inventory files from completed normal output.

    Merges into any existing inventory rather than overwriting it outright:
    when several scanrunner processes (spawned terminal tabs) share one
    output directory, each only knows its own slice of targets, so a plain
    overwrite would erase whatever the other processes already wrote.
    """
    new_rows = []
    for target in targets:
        new_rows.extend(inventory_rows_for_target(output_dir, target, metadata))

    csv_path = os.path.join(output_dir, "open-ports-inventory.csv")
    json_path = os.path.join(output_dir, "open-ports-inventory.json")
    targets_set = set(targets)

    with _FileLock(csv_path):
        rows = []
        if os.path.exists(json_path):
            try:
                with open(json_path, encoding="utf-8") as file:
                    rows = json.load(file)
            except (json.JSONDecodeError, OSError):
                rows = []
        rows = [row for row in rows if row.get("target") not in targets_set]
        rows.extend(new_rows)

        # Rows written by older versions lack host/hostname/version; fill blanks
        # so every row has the same shape.
        rows = [{field: row.get(field, "") for field in INVENTORY_FIELDS} for row in rows]
        with open(csv_path, "w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=INVENTORY_FIELDS)
            writer.writeheader()
            writer.writerows(rows)
        with open(json_path, "w", encoding="utf-8") as file:
            json.dump(rows, file, indent=2)

        if write_html:
            with open(os.path.join(output_dir, "open-ports-report.html"), "w", encoding="utf-8") as file:
                file.write(render_html_report(rows))


# ═══════════════════════════════════════════════════════════════════════════════
#  SUMMARY BOX + OPEN PORTS TABLE
# ═══════════════════════════════════════════════════════════════════════════════

def print_summary(ips, completed_file, skipped_file, rescanned_file,
                  not_ping_file, failed_file, output_dir, since=None):
    """Print outcome counts, reconcile every target, and list open ports.

    Counts cover only this target list, one outcome per target (its latest).
    With `since` (the run's start time), only outcomes logged during this run
    count — an outcome left over from an earlier run can't hide a target
    this run never reached.
    """
    targets = set(ips)
    outcomes = latest_outcomes(output_dir, since=since, log_paths={
        "completed": completed_file, "skipped": skipped_file,
        "no_ping": not_ping_file, "failed": failed_file,
    })
    outcomes = {target: outcome for target, outcome in outcomes.items() if target in targets}

    def with_outcome(name):
        return {target for target, outcome in outcomes.items() if outcome == name}

    completed_ips = with_outcome("completed")
    skipped_ips   = with_outcome("skipped")
    no_ping_ips   = with_outcome("no_ping")
    failed_ips    = with_outcome("failed")
    rescanned_ips = read_logged_ips(rescanned_file, since=since) & targets

    print()
    print(c(C.BOLD, "  ╔══════════════════════════════╗"))
    print(c(C.BOLD, "  ║       SCAN SUMMARY           ║"))
    print(c(C.BOLD, "  ╠══════════════════════════════╣"))
    print(c(C.BOLD, "  ║  ") + c(C.GREEN  + C.BOLD, f"  Completed : {len(completed_ips):<5}") + c(C.BOLD, "         ║"))
    print(c(C.BOLD, "  ║  ") + c(C.YELLOW + C.BOLD, f"  Skipped   : {len(skipped_ips):<5}")   + c(C.BOLD, "         ║"))
    print(c(C.BOLD, "  ║  ") + c(C.CYAN   + C.BOLD, f"  Rescanned : {len(rescanned_ips):<5}") + c(C.BOLD, "         ║"))
    print(c(C.BOLD, "  ║  ") + c(C.ORANGE + C.BOLD, f"  Down/NoPing: {len(no_ping_ips):<5}") + c(C.BOLD, "        ║"))
    print(c(C.BOLD, "  ║  ") + c(C.RED    + C.BOLD, f"  Failed    : {len(failed_ips):<5}")    + c(C.BOLD, "         ║"))
    print(c(C.BOLD, "  ╚══════════════════════════════╝"))

    # ── Reconciliation — every input target must land in some audit log ───────
    # This is the safety net: a target that isn't completed, skipped, logged as
    # unreachable, or logged as failed has NO recorded outcome at all (e.g. the
    # run was interrupted before reaching it). That must never pass silently.
    unaccounted = [ip for ip in ips if ip not in outcomes]
    print()
    if unaccounted:
        unaccounted_path = os.path.join(output_dir, "unaccounted.txt")
        with _FileLock(unaccounted_path):
            existing = set()
            if os.path.exists(unaccounted_path):
                with open(unaccounted_path, encoding="utf-8") as f:
                    existing = {line.strip() for line in f if line.strip()}
            with open(unaccounted_path, "w", encoding="utf-8") as f:
                f.write("\n".join(sorted(existing | set(unaccounted))) + "\n")
        sep(C.RED, "!")
        print(c(C.RED + C.BOLD,
                f"  [!] WARNING: {len(unaccounted)} target(s) have NO recorded outcome "
                "(scan likely interrupted before reaching them):"))
        for ip in unaccounted:
            print(c(C.RED, f"      {ip}"))
        print(c(C.RED, f"  [!] Saved to: {unaccounted_path}"))
        print(c(C.RED, "  [!] Re-run with --resume to pick these up, or investigate before reporting results."))
        sep(C.RED, "!")
    else:
        print(c(C.GREEN, f"  [+] Reconciliation OK — all {len(ips)} input target(s) are accounted for."))

    # ── Open ports table across this list's completed targets ─────────────────
    # A target counts if it was ever completed (not just this run) so a
    # resumed run still shows the full picture; CIDR targets list each host.
    ever_completed = read_logged_ips(completed_file)
    host_ports = []
    for ip in ips:
        if ip not in ever_completed:
            continue
        report = os.path.join(output_dir, f"{sanitize_filename(ip)}.txt")
        for host, ports in hosts_with_open_ports(report):
            host_ports.append((host_label(ip, host), ports))

    if host_ports:
        print()
        sep(C.CYAN, "═")
        print(c(C.CYAN + C.BOLD, "  OPEN PORTS SUMMARY"))
        sep(C.CYAN, "═")
        col = max(20, *(len(label) for label, _ in host_ports))
        print(c(C.BOLD, f"  {'HOST':<{col}}  OPEN PORTS"))
        sep()
        for label, ports in host_ports:
            ports_str = "  ".join(ports)
            print(c(C.WHITE, f"  {label:<{col}}") + "  " + c(C.GREEN, ports_str))
        sep()

    print()
    print(c(C.GREEN + C.BOLD, "  All done.\n"))


# ═══════════════════════════════════════════════════════════════════════════════
#  TERMINAL TAB SPLITTING
#
#  When an interactive run has a large pending target list, offer to split it
#  across separate terminal tabs/windows instead of scanning everything, one
#  host at a time, in this single window. Each tab gets its own target file
#  (under output_dir/tabs/) but all tabs write their scan reports straight
#  into the shared output_dir, since per-host filenames are unique by IP and
#  never collide. The files that get rewritten wholesale instead of appended
#  (the inventory CSV/JSON, unaccounted.txt) are merged under a file lock
#  (see _FileLock) so one tab finishing can't clobber another's results. A
#  manifest mapping every target to its tab is always written to disk for
#  the audit trail.
# ═══════════════════════════════════════════════════════════════════════════════

def _build_tab_command(args):
    """Rebuild the scanrunner invocation used for a spawned tab.

    args.nmap_extra already has --profile/--exclude/--exclude-file folded in
    by parse_args(), so passing it through covers all raw Nmap arguments.
    Every remaining scanrunner-level flag that should carry over to the tab
    is re-added explicitly. --yes is forced because prompts cannot sensibly
    be answered across several independent windows; --no-auto-tabs prevents
    a spawned tab from re-triggering this same prompt on its own sub-list.
    """
    cmd = [sys.executable, os.path.abspath(__file__)]
    cmd.extend(args.nmap_extra)
    if args.retries:
        cmd.extend(["--retries", str(args.retries)])
    if args.skip_ping:
        cmd.append("--skip-ping")
    if args.skip_no_ping:
        cmd.append("-ok")
    if args.no_color:
        cmd.append("--no-color")
    if args.scope_file:
        cmd.extend(["--scope-file", args.scope_file])
    if args.metadata_csv:
        cmd.extend(["--metadata-csv", args.metadata_csv])
    if args.html_report:
        cmd.append("--html-report")
    engine = getattr(args, "engine", None)
    if engine in DISCOVERY_ENGINES:
        cmd.append(f"--{engine}")
        if getattr(args, "discovery_args", ""):
            cmd.extend(["--discovery-args", args.discovery_args])
    cmd.extend(["--yes", "--no-auto-tabs"])
    return cmd


def _spawn_windows_terminal(command, title, cwd):
    wt = shutil.which("wt.exe") or shutil.which("wt")
    if wt:
        try:
            # wt splits its command line on ";" even after "--"; "\;" is a literal ";".
            subprocess.Popen([wt, "new-tab", "--title", title, "-d", cwd, "--",
                              *(part.replace(";", "\\;") for part in command)])
            return True
        except OSError:
            pass
    try:
        # cmd /c closes the window once the scan finishes cleanly; "|| pause"
        # holds it open on an error. (Windows Terminal above does the same by
        # default: its closeOnExit "automatic" closes only on exit code 0.)
        # start opens it as a separate window (best effort when Windows
        # Terminal itself is unavailable).
        quoted = subprocess.list2cmdline(command)
        subprocess.Popen(f'start "{title}" cmd /c "{quoted} || pause"', cwd=cwd, shell=True)
        return True
    except OSError:
        return False


def _spawn_macos_terminal(command, title, cwd):
    # "&& exit" ends the shell after a clean finish so the window can close
    # (Terminal closes it if the profile's "When the shell exits" allows).
    shell_command = (f"cd {shlex.quote(cwd)} && "
                     + " ".join(shlex.quote(part) for part in command) + " && exit")
    # Escape for an AppleScript string literal, or a " or \ in an argument
    # (e.g. --script-args 'ua="x"') would end the string early.
    escaped = shell_command.replace("\\", "\\\\").replace('"', '\\"')
    apple_script = f'tell application "Terminal" to do script "{escaped}"'
    try:
        subprocess.Popen(["osascript", "-e", apple_script])
        return True
    except OSError:
        return False


def _terminal_failed_to_start(process, grace=0.5):
    """Return whether a just-launched terminal exited with an error right away.

    Popen succeeding only means the terminal binary started; without a usable
    display it exits moments later and the tab's targets would never run.
    """
    try:
        return process.wait(timeout=grace) != 0
    except subprocess.TimeoutExpired:
        return False   # still running — the window is up


# A tab closes by itself once its part finishes cleanly (the launching window
# shows the combined summary); it stays open only when scanrunner fails, so
# the error is still readable. Appended after the command as "cmd || ...".
_TAB_FAILED = ('{ printf "\\n  [scanrunner] This tab stopped with an error. '
               'Press Enter to close it. "; read _; }')


def _tab_script(command):
    """Write command to a self-deleting sh script for terminals that take
    "-e STRING". qterminal (Kali's default) splits that string itself and
    breaks shell quoting such as an argument containing an apostrophe."""
    handle, path = tempfile.mkstemp(prefix="scanrunner-tab-", suffix=".sh")
    with os.fdopen(handle, "w", encoding="utf-8") as script:
        script.write('rm -f -- "$0"\n' + " ".join(shlex.quote(part) for part in command)
                     + " || " + _TAB_FAILED + "\n")
    return path


def _spawn_linux_terminal(command, title, cwd):
    # Close the tab when its part finishes cleanly; hold it open on an error.
    original_command = command
    command = ["sh", "-c", '"$@" || ' + _TAB_FAILED, "scanrunner-tab", *command]
    if os.environ.get("TMUX"):
        try:
            process = subprocess.Popen(["tmux", "new-window", "-n", title, "-c", cwd, *command])
            if not _terminal_failed_to_start(process):
                return True
        except OSError:
            pass
    # GUI terminals need an X11/Wayland display (not available over plain SSH).
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return False
    candidates = []
    for terminal in ("x-terminal-emulator", "gnome-terminal", "konsole", "xfce4-terminal"):
        path = shutil.which(terminal)
        if not path:
            continue
        if terminal == "gnome-terminal":
            candidates.append(([path, "--title", title, "--working-directory", cwd, "--", *command], None))
        else:
            script = _tab_script(original_command)
            candidates.append(([path, "-e", "sh " + shlex.quote(script)], script))
    xterm = shutil.which("xterm")
    if xterm:
        candidates.append(([xterm, "-T", title, "-e", *command], None))
    launched = False
    for candidate, _ in candidates:
        try:
            # Own session: closing the launching window must not hang up the tabs.
            process = subprocess.Popen(candidate, cwd=cwd, start_new_session=True)
        except OSError:
            continue
        if not _terminal_failed_to_start(process):
            launched = candidate
            break
    # Scripts of terminals that were not used (the used one deletes its own).
    for candidate, script in candidates:
        if script and candidate is not launched:
            with contextlib.suppress(OSError):
                os.remove(script)
    return bool(launched)


def _spawn_background(command, cwd, log_path):
    """Last-resort fallback when no terminal emulator can be opened.

    Never silently drops a batch of targets: if we can't give it a visible
    tab, it still runs, in the background, with its own log file to watch.
    """
    with open(log_path, "w", encoding="utf-8") as log_file:
        # Own session (POSIX): closing the launching window must not kill it.
        subprocess.Popen(command, cwd=cwd, stdout=log_file, stderr=subprocess.STDOUT,
                         stdin=subprocess.DEVNULL, start_new_session=True)


def offer_terminal_tabs(args, pending_ips, output_dir, on_finished=None):
    """Offer to split a large pending list across separate terminal tabs.

    Returns True if tabs were launched (caller should stop; this window does
    not scan anything itself), False if the caller should continue normally.
    Use --tabs N instead to split without this prompt, at any list size, and
    --no-auto-tabs to make sure this prompt never fires (e.g. a big list you
    always want to run one host at a time in this window).
    """
    if (args.no_auto_tabs or args.yes or not sys.stdin.isatty()
            or args.parallel > 1 or len(pending_ips) < AUTO_TAB_PROMPT_THRESHOLD):
        return False

    print(c(C.CYAN + C.BOLD,
            f"\n  [*] Large target list detected: {len(pending_ips)} targets pending."))
    answer = safe_input(
        c(C.CYAN, f"  Split across separate terminal tabs? Enter number of tabs "
                   f"(2-{len(pending_ips)}), or press Enter to continue in this window: ")
    )
    if not answer:
        return False
    try:
        tab_count = int(answer)
    except ValueError:
        print(c(C.RED, "  [!] Not a number — continuing in this window.\n"))
        return False
    if tab_count < 2 or tab_count > len(pending_ips):
        print(c(C.RED,
                f"  [!] Enter a number from 2 to {len(pending_ips)} — continuing in this window.\n"))
        return False

    return _launch_tabs(args, pending_ips, output_dir, tab_count, on_finished)


def _launch_tabs(args, pending_ips, output_dir, tab_count, on_finished=None):
    """Split pending_ips into tab_count parts and spawn a scanrunner tab for each.

    Shared by the interactive prompt (offer_terminal_tabs) and the explicit
    --tabs N flag. Caller is responsible for validating tab_count first.
    Once every tab has finished, on_finished() runs in this window: each tab
    window may close as soon as its own part is done, so this is where the
    whole list gets its summary and reconciliation.
    """
    tabs_dir = os.path.join(output_dir, "tabs")
    os.makedirs(tabs_dir, exist_ok=True)
    launched_at = run_start_time()
    base_size, remainder = divmod(len(pending_ips), tab_count)
    base_command = _build_tab_command(args)
    cwd = os.getcwd()
    manifest_lines = []
    spawned = backgrounded = 0
    offset = 0

    for index in range(1, tab_count + 1):
        size = base_size + (1 if index <= remainder else 0)
        part_targets = pending_ips[offset:offset + size]
        offset += size
        if not part_targets:
            continue

        part_file = os.path.join(tabs_dir, f"tab_{index}_targets.txt")
        with open(part_file, "w", encoding="utf-8") as f:
            f.write("\n".join(part_targets) + "\n")

        command = [*base_command, "-f", part_file, "-o", output_dir]
        title = f"scanrunner tab {index}/{tab_count}"

        if os.environ.get("SCANRUNNER_BACKGROUND_TABS") == "1":
            launched = False   # tests/CI: never open real terminal windows
        elif sys.platform == "win32":
            launched = _spawn_windows_terminal(command, title, cwd)
        elif sys.platform == "darwin":
            launched = _spawn_macos_terminal(command, title, cwd)
        else:
            launched = _spawn_linux_terminal(command, title, cwd)

        if launched:
            spawned += 1
        else:
            log_path = os.path.join(tabs_dir, f"tab_{index}_console.log")
            _spawn_background(command, cwd, log_path)
            backgrounded += 1
            print(c(C.YELLOW,
                    f"  [~] No terminal emulator found for tab {index}; "
                    f"running in background instead. Watch: {log_path}"))

        manifest_lines.append(f"tab_{index}\t{output_dir}\t{','.join(part_targets)}")

    manifest_path = os.path.join(output_dir, "tab-manifest.txt")
    with open(manifest_path, "w", encoding="utf-8") as f:
        f.write("\n".join(manifest_lines) + "\n")
    # --status measures tab progress from the manifest's mtime; pin it to the
    # launch time, since fast tabs may log outcomes before this file is written.
    launch_epoch = launched_at.timestamp()
    os.utime(manifest_path, (launch_epoch, launch_epoch))

    print(c(C.GREEN + C.BOLD,
            f"\n  [+] Launched {tab_count} tab(s): {spawned} in terminal windows, "
            f"{backgrounded} running in background."))
    print(c(C.CYAN, f"  [i] All tabs write their reports directly into {output_dir}/."))
    print(c(C.CYAN, f"  [i] Target-to-tab manifest saved: {manifest_path}"))

    if _watch_tab_progress(output_dir, pending_ips, since=launched_at) and on_finished:
        on_finished()
    return True


def _watch_tab_progress(output_dir, pending_ips, poll_interval=3, since=None):
    """Live-poll the shared output files and render an aggregate dashboard.

    All spawned tabs write completed.txt/skipped.txt/failed.txt/etc. and per-
    host reports into the same output_dir this window already knows about, so
    overall progress can be read back without any inter-process signaling.
    Redraws in place; Ctrl+C detaches (the tabs keep scanning) rather than
    killing anything. Only outcomes logged at or after `since` (the launch
    time) count, so leftovers from an earlier run don't show as progress.
    Returns True when every target is accounted for, False if not watched.
    """
    if not sys.stdout.isatty():
        print(c(C.YELLOW,
                "  [!] Not an interactive terminal — not tracking tab progress here. "
                f"Check {output_dir}/unaccounted.txt and the open-ports inventory when done.\n"))
        return False

    retry_file     = os.path.join(output_dir, "retried.txt")

    total = len(pending_ips)
    pending_set = set(pending_ips)

    print(c(C.CYAN,
            "\n  [*] Watching combined progress across all tabs — "
            "Ctrl+C stops watching, tabs keep scanning.\n"))

    lines_printed = 0
    try:
        while True:
            outcomes  = {target: outcome for target, outcome
                         in latest_outcomes(output_dir, since=since).items()
                         if target in pending_set}
            completed = {t for t, o in outcomes.items() if o == "completed"}
            skipped   = {t for t, o in outcomes.items() if o == "skipped"}
            failed    = {t for t, o in outcomes.items() if o == "failed"}
            no_ping   = {t for t, o in outcomes.items() if o == "no_ping"}
            retried   = read_logged_ips(retry_file, since=since) & pending_set
            accounted = set(outcomes)
            remaining = total - len(accounted)

            open_port_hosts = open_port_total = 0
            for ip in completed:
                for _, ports in hosts_with_open_ports(
                        os.path.join(output_dir, f"{sanitize_filename(ip)}.txt")):
                    open_port_hosts += 1
                    open_port_total += len(ports)

            done_frac = (len(accounted) / total) if total else 1.0
            filled    = int(30 * done_frac)
            bar       = "█" * filled + "░" * (30 - filled)

            block = [
                c(C.BOLD, "  Progress  [") + c(C.CYAN, bar) + c(C.BOLD, "]  ") +
                c(C.YELLOW + C.BOLD, f"{done_frac * 100:.1f}%") +
                c(C.DIM, f"  ({len(accounted)}/{total} accounted for)"),
                "  " +
                c(C.GREEN  + C.BOLD, f"Completed: {len(completed):<5}") +
                c(C.YELLOW + C.BOLD, f"  Skipped: {len(skipped):<5}") +
                c(C.RED    + C.BOLD, f"  Failed: {len(failed):<5}"),
                "  " +
                c(C.ORANGE + C.BOLD, f"Down/NoPing: {len(no_ping):<5}") +
                c(C.CYAN   + C.BOLD, f"  Retried: {len(retried):<5}") +
                c(C.DIM,             f"  Running/Queued: {max(remaining, 0):<5}"),
                c(C.GREEN, f"  Open ports so far: {open_port_total} across {open_port_hosts} host(s)"),
                "",
            ]

            if lines_printed:
                sys.stdout.write(f"\033[{lines_printed}A")
            for line in block:
                sys.stdout.write("\033[2K" + line + "\n")
            sys.stdout.flush()
            lines_printed = len(block)

            if len(accounted) >= total:
                break
            time.sleep(poll_interval)
    except KeyboardInterrupt:
        print(c(C.YELLOW,
                "\n  [~] Stopped watching — tabs are still running in the background. "
                f"Re-check {output_dir}/ any time.\n"))
        return False

    print(c(C.GREEN + C.BOLD, "  [+] All tabs finished."))
    return True


# ═══════════════════════════════════════════════════════════════════════════════
#  RESUME
# ═══════════════════════════════════════════════════════════════════════════════

def previously_completed(ips, output_dir, completed_file):
    """Return the targets in ips that don't need scanning again.

    A target is done when its report is COMPLETE, or when it was logged as
    completed at or after its report was last written (marked done with [m],
    or a report written by a version without per-target files). A report
    overwritten after that log entry — e.g. a rescan that was interrupted —
    does not count, even though completed.txt still lists the target. A report
    whose host was down never counts, so --resume tries it again.
    """
    last_completed = {}
    for stamp, target in read_log_entries(completed_file):
        last_completed[target] = max(stamp, last_completed.get(target, datetime.min))
    done = set()
    for ip in ips:
        report = os.path.join(output_dir, f"{sanitize_filename(ip)}.txt")
        if not os.path.exists(report):
            if ip in last_completed:
                done.add(ip)
            continue
        status = get_file_status(report)
        if status == "COMPLETE":
            done.add(ip)
        elif status != "DOWN" and ip in last_completed:
            written = datetime.fromtimestamp(int(os.path.getmtime(report)))
            if last_completed[ip] >= written:
                done.add(ip)
    return done


# ═══════════════════════════════════════════════════════════════════════════════
#  STATUS AND DIFF  (read-only review of output folders)
# ═══════════════════════════════════════════════════════════════════════════════

_NON_REPORT_TXT = {"completed.txt", "skipped.txt", "rescanned.txt", "not-pingip.txt",
                   "failed.txt", "retried.txt", "unaccounted.txt", "tab-manifest.txt"}


def find_reports(output_dir):
    """Return sorted paths of Nmap normal-output reports in output_dir."""
    reports = []
    try:
        names = sorted(os.listdir(output_dir))
    except OSError:
        return reports
    for name in names:
        path = os.path.join(output_dir, name)
        if not name.endswith(".txt") or name in _NON_REPORT_TXT or name.startswith("nxc-") \
                or not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8", errors="ignore") as f:
                first_line = f.readline()
        except OSError:
            continue
        if first_line.startswith("# Nmap"):
            reports.append(path)
    return reports


def collect_open_ports(output_dir):
    """Return {host: {port/proto: service}} across every report in output_dir."""
    hosts = {}
    for report in find_reports(output_dir):
        for host in parse_nmap_hosts(report):
            key = host["address"] or host["hostname"]
            if not key or host["status"] != "up":
                continue
            entry = hosts.setdefault(key, {})
            for port in host["ports"]:
                entry[port["port"]] = port["service"]
    return hosts


def print_status(output_dir):
    """Summarise an output folder without scanning anything. Returns an exit code."""
    if not os.path.isdir(output_dir):
        print(c(C.RED + C.BOLD, f"  [!] Output folder not found: {output_dir}"))
        return 1

    print(c(C.CYAN + C.BOLD, f"  STATUS — {os.path.abspath(output_dir)}"))
    sep()

    outcomes = latest_outcomes(output_dir)
    counts = Counter(outcomes.values())
    labels = (("completed", "Completed", C.GREEN), ("skipped", "Skipped", C.YELLOW),
              ("no_ping", "Down/NoPing", C.ORANGE), ("failed", "Failed", C.RED))
    print(c(C.BOLD, "  Latest outcome per target (all runs):"))
    for key, label, color in labels:
        print(c(color + C.BOLD, f"    {label:<12}: {counts.get(key, 0)}"))
    print(c(C.DIM, f"    {'Total':<12}: {len(outcomes)}"))

    manifest = os.path.join(output_dir, "tab-manifest.txt")
    if os.path.exists(manifest):
        planned = []
        with open(manifest, encoding="utf-8") as f:
            for line in f:
                parts = line.rstrip("\n").split("\t")
                if len(parts) == 3 and parts[2]:
                    planned.extend(parts[2].split(","))
        since = datetime.fromtimestamp(int(os.path.getmtime(manifest)))
        done_since = latest_outcomes(output_dir, since=since)
        finished = sum(1 for target in planned if target in done_since)
        print()
        print(c(C.CYAN, f"  Tab run: {finished}/{len(planned)} target(s) have an outcome "
                        f"since the tabs launched ({since:%Y-%m-%d %H:%M:%S})."))

    unaccounted_path = os.path.join(output_dir, "unaccounted.txt")
    if os.path.exists(unaccounted_path):
        with open(unaccounted_path, encoding="utf-8") as f:
            unaccounted = [line.strip() for line in f if line.strip()]
        if unaccounted:
            print()
            print(c(C.RED + C.BOLD, f"  [!] {len(unaccounted)} target(s) listed in {unaccounted_path}"))

    reports = find_reports(output_dir)
    problems = [(path, get_file_status(path)) for path in reports]
    problems = [(path, status) for path, status in problems if status not in {"COMPLETE", "DOWN"}]
    print()
    print(c(C.BOLD, f"  Reports: {len(reports)} file(s), {len(problems)} not complete"))
    for path, status in problems:
        print(c(C.YELLOW, f"    {status:<11} {os.path.basename(path)}"))

    hosts = collect_open_ports(output_dir)
    services = Counter(f"{port}/{service}" for ports in hosts.values()
                       for port, service in ports.items())
    print()
    print(c(C.BOLD, f"  Open ports: {sum(services.values())} across "
                    f"{sum(1 for ports in hosts.values() if ports)} host(s)"))
    for service, count in services.most_common(10):
        print(c(C.GREEN, f"    {service:<28}") + c(C.DIM, f"{count} host(s)"))
    print()
    return 0


def diff_open_ports(old_hosts, new_hosts):
    """Compare two {host: {port: service}} maps.

    Returns {"opened": {host: [port/service]}, "closed": {...},
    "new_hosts": [...], "missing_hosts": [...]}. Hosts are only compared when
    both runs saw them up; otherwise they are listed as new or missing.
    """
    opened, closed = {}, {}
    for host in sorted(set(old_hosts) & set(new_hosts)):
        old_ports, new_ports = old_hosts[host], new_hosts[host]
        added = sorted(set(new_ports) - set(old_ports))
        removed = sorted(set(old_ports) - set(new_ports))
        if added:
            opened[host] = [f"{port}/{new_ports[port]}" for port in added]
        if removed:
            closed[host] = [f"{port}/{old_ports[port]}" for port in removed]
    return {
        "opened": opened,
        "closed": closed,
        "new_hosts": sorted(set(new_hosts) - set(old_hosts)),
        "missing_hosts": sorted(set(old_hosts) - set(new_hosts)),
    }


def print_diff(old_dir, new_dir):
    """Print and save the open-port difference between two output folders."""
    for directory in (old_dir, new_dir):
        if not os.path.isdir(directory):
            print(c(C.RED + C.BOLD, f"  [!] Output folder not found: {directory}"))
            return 1
    old_hosts, new_hosts = collect_open_ports(old_dir), collect_open_ports(new_dir)
    diff = diff_open_ports(old_hosts, new_hosts)

    print(c(C.CYAN + C.BOLD, f"  DIFF — {old_dir}  →  {new_dir}"))
    print(c(C.DIM, f"  {len(old_hosts)} host(s) up before, {len(new_hosts)} host(s) up now"))
    sep()
    if not any(diff.values()):
        print(c(C.GREEN, "  [+] No differences in open ports."))
    for host, ports in diff["opened"].items():
        print(c(C.RED + C.BOLD, f"  + {host:<18}") + c(C.RED, "  newly open: " + "  ".join(ports)))
    for host, ports in diff["closed"].items():
        print(c(C.GREEN + C.BOLD, f"  - {host:<18}") + c(C.GREEN, "  now closed: " + "  ".join(ports)))
    for host in diff["new_hosts"]:
        ports = "  ".join(f"{p}/{s}" for p, s in sorted(new_hosts[host].items())) or "no open ports"
        print(c(C.YELLOW + C.BOLD, f"  * {host:<18}") + c(C.YELLOW, f"  new host: {ports}"))
    for host in diff["missing_hosts"]:
        print(c(C.DIM, f"  ? {host:<18}  not seen up in the new run (down, filtered, or not scanned)"))

    diff_path = os.path.join(new_dir, "scan-diff.json")
    with open(diff_path, "w", encoding="utf-8") as f:
        json.dump({"old": os.path.abspath(old_dir), "new": os.path.abspath(new_dir),
                   "generated": datetime.now().strftime(LOG_TIME_FORMAT), **diff}, f, indent=2)
    print()
    print(c(C.CYAN, f"  [i] Saved: {diff_path}\n"))
    return 0


def handle_review_commands():
    """Run --status / --diff, which review output folders and never scan."""
    arguments = [arg for arg in sys.argv[1:] if arg != "--no-color"]
    if not arguments or arguments[0] not in {"--status", "--diff"}:
        return
    global COLORS_ENABLED
    COLORS_ENABLED = "--no-color" not in sys.argv[1:] and sys.stdout.isatty()
    command, rest = arguments[0], arguments[1:]
    if command == "--status":
        if len(rest) > 1:
            print("scanrunner: error: usage: scanrunner --status [DIR]", file=sys.stderr)
            sys.exit(2)
        sys.exit(print_status(rest[0] if rest else "results"))
    if len(rest) != 2:
        print("scanrunner: error: usage: scanrunner --diff OLD_DIR NEW_DIR", file=sys.stderr)
        sys.exit(2)
    sys.exit(print_diff(rest[0], rest[1]))


# ═══════════════════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════════════════

def _utf8_output():
    """Avoid UnicodeEncodeError when Windows output is piped/redirected (cp1252)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            if (stream.encoding or "").lower().replace("-", "") != "utf8":
                stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def _enable_windows_colors():
    """Let the classic Windows console (conhost) show ANSI colours.

    Windows Terminal already does; conhost prints raw "[96m" codes unless
    virtual-terminal processing is switched on for the console.
    """
    if sys.platform != "win32" or not sys.stdout.isatty():
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)          # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)   # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:
        pass


def main():
    global COLORS_ENABLED
    _utf8_output()
    _enable_windows_colors()
    _save_terminal()
    handle_topic_help()
    handle_review_commands()
    args = parse_args()
    # No escape codes in redirected output, logs or background-tab logs.
    COLORS_ENABLED = not args.no_color and sys.stdout.isatty()
    banner()

    if args.split is not None or args.split_size is not None:
        if not os.path.exists(args.file):
            print(c(C.RED + C.BOLD, f"  [!] File not found: {args.file}"))
            sys.exit(1)
        targets = load_targets(args.file)
        if not targets:
            print(c(C.RED + C.BOLD, "  [!] Target file contains no usable targets."))
            sys.exit(1)
        if args.split_size is not None:
            parts = -(-len(targets) // args.split_size)   # ceil division
            print(c(C.DIM,
                    f"  [i] {len(targets)} target(s) ÷ {args.split_size} per file "
                    f"= {parts} file(s)."))
        else:
            parts = args.split
        split_target_file(args.file, targets, parts)
        return

    if args.pingme_only:
        if args.ip:
            ips = [normalize_target(args.ip)]
        else:
            if not os.path.exists(args.file):
                print(c(C.RED + C.BOLD, f"  [!] File not found: {args.file}"))
                sys.exit(1)
            ips = load_targets(args.file)
        if not ips:
            print(c(C.RED + C.BOLD, "  [!] Target file contains no usable targets."))
            sys.exit(1)
        scope = load_scope(args.scope_file)
        out_of_scope = [target for target in ips if not target_in_scope(target, scope)]
        if out_of_scope:
            print(c(C.RED + C.BOLD,
                    "  [!] Refusing targets outside --scope-file: " + ", ".join(out_of_scope)))
            sys.exit(1)
        os.makedirs(args.output, exist_ok=True)
        live, _ = pingme_sweep(args, ips, args.output)
        for target in live:
            print(c(C.GREEN, f"      {target}"))
        if live:
            live_file = os.path.join(args.output, "pingme", "live.txt")
            print(c(C.CYAN, f"\n  Next: scanrunner -f {live_file} -sV --skip-ping"))
        return

    if args.nxc:
        nxc_binary = check_nxc_installed()
        output_dir = args.output
        os.makedirs(output_dir, exist_ok=True)
        if args.ip:
            normalized_ip = normalize_target(args.ip)
            ips = [normalized_ip]
            target_source = normalized_ip
        else:
            if not os.path.exists(args.file):
                print(c(C.RED + C.BOLD, f"  [!] File not found: {args.file}"))
                sys.exit(1)
            ips = load_targets(args.file)
            target_source = args.file
        if not ips:
            print(c(C.RED + C.BOLD, "  [!] Target file contains no usable targets."))
            sys.exit(1)
        scope = load_scope(args.scope_file)
        out_of_scope = [target for target in ips if not target_in_scope(target, scope)]
        if out_of_scope:
            print(c(C.RED + C.BOLD,
                    "  [!] Refusing targets outside --scope-file: " + ", ".join(out_of_scope)))
            sys.exit(1)
        if args.pingme:
            ips, _ = pingme_sweep(args, ips, output_dir)
            if not ips:
                print(c(C.YELLOW, "  [~] PingMe found no live hosts. Nothing to run NXC against."))
                sys.exit(0)
        print(c(C.CYAN, f"  NXC protocol : {args.nxc}"))
        print(c(C.CYAN, f"  Targets      : {len(ips)}"))
        print(c(C.CYAN, f"  Output       : {output_dir}"))
        temporary_target_file = None
        if args.file or args.pingme:
            # NetExec should receive exactly the same cleaned targets scanrunner validated.
            temporary_target_file = tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", prefix="scanrunner-nxc-", suffix=".txt", delete=False
            )
            temporary_target_file.write("\n".join(ips) + "\n")
            temporary_target_file.close()
            target_source = temporary_target_file.name
        try:
            success = run_nxc(nxc_binary, args.nxc, target_source, ips, args.nmap_extra,
                              args.nxc_queries, output_dir)
        finally:
            if temporary_target_file:
                try:
                    os.unlink(temporary_target_file.name)
                except OSError:
                    pass
        sys.exit(0 if success else 1)

    check_nmap_installed()

    output_dir = args.output
    os.makedirs(output_dir, exist_ok=True)
    discovery = make_discovery(args, output_dir)
    # Outcomes logged from here on belong to this run; the summary reconciles
    # against these only, so leftovers from an earlier run can't hide a target.
    run_started = run_start_time()

    # ── Build target list ─────────────────────────────────────────────────────
    if args.ip:
        normalized_ip = normalize_target(args.ip)
        ips = [normalized_ip]
        print(c(C.CYAN, f"  Target   : {normalized_ip}"))
    else:
        if not os.path.exists(args.file):
            print(c(C.RED + C.BOLD, f"  [!] File not found: {args.file}"))
            sys.exit(1)
        ips = load_targets(args.file)
        print(c(C.CYAN, f"  File     : {args.file}  ({len(ips)} unique targets)"))
    if not ips:
        print(c(C.RED + C.BOLD, "  [!] Target file contains no usable targets."))
        sys.exit(1)

    metadata = load_metadata(args.metadata_csv)
    scope = load_scope(args.scope_file)
    out_of_scope = [ip for ip in ips if not target_in_scope(ip, scope)]
    if out_of_scope:
        print(c(C.RED + C.BOLD,
                "  [!] Refusing targets outside --scope-file: " + ", ".join(out_of_scope)))
        sys.exit(1)

    print(c(C.CYAN, f"  Output   : {output_dir}"))
    if args.skip_no_ping:
        print(c(C.CYAN, "  No-ping  : auto-skip enabled (-ok)"))

    # ── Default --host-timeout so one hung host can't block the whole run ─────
    if not has_nmap_option(args.nmap_extra, "--host-timeout"):
        args.nmap_extra.extend(["--host-timeout", DEFAULT_HOST_TIMEOUT])
        print(c(C.DIM, f"  [i] Using --host-timeout {DEFAULT_HOST_TIMEOUT} (pass your own "
                       "--host-timeout to change it, or --host-timeout 0 for none)"))
    if args.nmap_args:
        print(c(C.CYAN, f"  Nmap args: {args.nmap_args}"))
    if discovery:
        print(c(C.CYAN, f"  Ports    : {discovery.engine} checks TCP {_port_spec(discovery.ranges)} "
                        "first; Nmap scans only the open ones"))
    print()

    # ── Log files ─────────────────────────────────────────────────────────────
    completed_file = os.path.join(output_dir, "completed.txt")
    skipped_file   = os.path.join(output_dir, "skipped.txt")
    rescanned_file = os.path.join(output_dir, "rescanned.txt")
    not_ping_file  = os.path.join(output_dir, "not-pingip.txt")
    failed_file    = os.path.join(output_dir, "failed.txt")
    retry_file     = os.path.join(output_dir, "retried.txt")

    # ── PingMe sweep — scan only live hosts ───────────────────────────────────
    pingme_dead = set()
    if args.pingme:
        live, dead = pingme_sweep(args, ips, output_dir)
        for target in dead:
            log_to_file(not_ping_file, target)
        pingme_dead = set(dead)
        # CIDRs are replaced by their live hosts; dead targets stay in the list
        # so the summary reports them as Down/NoPing.
        ips = list(dict.fromkeys(live + dead))
        # PingMe already checked reachability; don't ping every host again.
        args.skip_ping = True
        if not live:
            print(c(C.YELLOW, "  [~] PingMe found no live hosts. Nothing to scan."))

    def report_path(target):
        return os.path.join(output_dir, f"{sanitize_filename(target)}.txt")

    def write_reports():
        write_inventory(output_dir, ips, metadata, args.html_report)

    def finish():
        write_reports()
        print_summary(ips, completed_file, skipped_file, rescanned_file,
                      not_ping_file, failed_file, output_dir, since=run_started)

    # ── Resume — single prompt ────────────────────────────────────────────────
    completed_ips = set()
    if os.path.exists(completed_file) or args.resume:
        all_done = previously_completed(ips, output_dir, completed_file)
        if all_done:
            print(c(C.BLUE + C.BOLD, f"  Found {len(all_done)} previously completed IP(s)."))
            if args.resume:
                ch = "r"
            elif args.yes:
                ch = "f"
            else:
                ch = safe_input(
                    c(C.CYAN, "  [R] Resume (skip completed, default)  [f] Fresh (review all)  -> ")
                ).lower() or "r"
            if ch == "r":
                completed_ips = all_done
                # Log each one for this run: all_done includes hosts detected
                # purely from their report files, which may never have been
                # logged, and the end-of-run reconciliation only counts
                # outcomes recorded during this run.
                for ip in ips:
                    if ip in completed_ips:
                        log_to_file(completed_file, ip)
                print(c(C.GREEN,
                        f"  [+] Resuming — {len(completed_ips)} IP(s) will be skipped.\n"))
            else:
                print(c(C.YELLOW, "  [+] Fresh run — all IPs will be reviewed.\n"))

    pending_ips   = [ip for ip in ips if ip not in completed_ips and ip not in pingme_dead]
    total_pending = len(pending_ips)

    if total_pending == 0:
        if not pingme_dead:
            print(c(C.GREEN, "  [+] All IPs already completed. Nothing to do."))
        finish()
        return

    if args.tabs is not None:
        if args.tabs > total_pending:
            print(c(C.RED,
                    f"  [!] --tabs {args.tabs} exceeds the {total_pending} pending target(s) "
                    f"— enter a number from 2 to {total_pending}."))
            sys.exit(1)
        _launch_tabs(args, pending_ips, output_dir, args.tabs, on_finished=finish)
        return

    if offer_terminal_tabs(args, pending_ips, output_dir, on_finished=finish):
        return

    print(c(C.CYAN + C.BOLD, f"  [*] {total_pending} IP(s) queued.\n"))

    nmap_uses_pn = has_nmap_option(args.nmap_extra, "-Pn")
    if nmap_uses_pn:
        print(c(C.YELLOW,
                "  [*] -Pn detected: wrapper ping checks are disabled.\n"))

    def needs_wrapper_ping(target):
        return not nmap_uses_pn and not args.skip_ping and not is_network_target(target)

    def print_fatal_stop(tool="Nmap"):
        print(c(C.RED + C.BOLD,
                f"\n  [x] Stopping: {tool} refused to run with these arguments/privileges, so every "
                "remaining host would fail the same way."))
        print(c(C.RED, f"      Fix the {tool} arguments (or run with the needed privileges) and "
                       "re-run with --resume. Unscanned targets are listed as unaccounted."))

    if args.parallel > 1:
        # Same decision as a serial --yes run: a complete report is skipped
        # (and logged, so reconciliation accounts for it); anything else is scanned.
        parallel_targets = []
        for ip in pending_ips:
            if get_file_status(report_path(ip)) == "COMPLETE":
                log_to_file(skipped_file, ip)
                print(c(C.YELLOW, f"  [~] Skipped {ip} (complete report already exists)"))
            else:
                parallel_targets.append(ip)
        print(c(C.CYAN, f"  [*] Running {len(parallel_targets)} scan(s) with {args.parallel} workers.\n"))

        fatal_seen = threading.Event()

        def scan_one(target):
            # Once one scan hits a fatal Nmap error, queued scans are not started.
            # They get no log entry, so the summary reports them as unaccounted.
            if fatal_seen.is_set():
                return "CANCELLED", 0, ""
            if needs_wrapper_ping(target) and not ping_host(target):
                return "NO_PING", 0, ""
            status, attempts, detail = run_nmap_quiet(
                target, report_path(target), args.nmap_extra, nmap_uses_pn, args.retries,
                discovery)
            if status == "FATAL":
                fatal_seen.set()
            return status, attempts, detail

        fatal_detail = None
        with ThreadPoolExecutor(max_workers=args.parallel) as executor:
            futures = {executor.submit(scan_one, ip): ip for ip in parallel_targets}
            for future in as_completed(futures):
                ip = futures[future]
                status, attempts, detail = future.result()
                if attempts > 1:
                    log_to_file(retry_file, ip)
                if status == "COMPLETE":
                    log_to_file(completed_file, ip)
                    open_count = len(parse_open_ports(report_path(ip)))
                    print(c(C.GREEN, f"  [+] Completed {ip} ({attempts} attempt(s), "
                                     f"{open_count} open port(s))"))
                elif status == "DOWN":
                    log_to_file(not_ping_file, ip)
                    print(c(C.ORANGE, f"  [-] {ip}: Nmap reports the host down (0 hosts up)"))
                elif status == "NO_PING":
                    log_to_file(not_ping_file, ip)
                    print(c(C.ORANGE, f"  [-] {ip} did not respond to ping; logged as no-ping"))
                elif status == "FAILED":
                    log_to_file(failed_file, ip)
                    print(c(C.RED, f"  [x] Failed {ip} after {attempts} attempt(s): {detail}"))
                elif status == "FATAL":
                    log_to_file(failed_file, ip)
                    fatal_detail = fatal_detail or detail
        if fatal_detail:
            tool = discovery.engine if discovery and discovery.engine in fatal_detail else "Nmap"
            print(c(C.RED + C.BOLD, f"\n  [x] {tool} stopped with a fatal error:"))
            for line in fatal_detail.splitlines():
                print(c(C.RED, f"      {line}"))
            print_fatal_stop(tool)
        finish()
        return

    # ── Scan loop ─────────────────────────────────────────────────────────────
    done_count = 0

    def _show_menu():
        print(
            c(C.CYAN,   "\n  [s] Skip      ") +
            c(C.YELLOW, "[r] Rescan     ") +
            c(C.GREEN,  "[m] Mark done  ") +
            c(C.BLUE,   "[v] View full  ") +
            c(C.RED,    "[q] Quit")
        )

    try:
        for ip in pending_ips:

            # Progress shows how many are DONE before this one starts
            # So it starts at 0% and reaches 100% only after the last host
            progress_bar(done_count, total_pending)

            print(c(C.CYAN  + C.BOLD, f"  ┌─ Target {'─' * 41}"))
            print(c(C.WHITE + C.BOLD, f"  │  {ip}"))
            print(c(C.CYAN  + C.BOLD, f"  └{'─' * 49}"))

            output_file = report_path(ip)

            # ── Existing scan file ───────────────────────────────────────────
            action = None   # "scan" | "skip"

            if os.path.exists(output_file):
                display_existing_scan(output_file)
                while True:
                    if args.yes:
                        ch = "s" if get_file_status(output_file) == "COMPLETE" else "r"
                    else:
                        _show_menu()
                        ch = safe_input(c(C.BOLD, "  Choice -> ")).lower()
                    if ch == "s":
                        log_to_file(skipped_file, ip)
                        print(c(C.YELLOW, f"  [~] Skipped {ip}"))
                        action = "skip"
                        break
                    elif ch == "r":
                        log_to_file(rescanned_file, ip)
                        print(c(C.CYAN, f"  Rescanning {ip}"))
                        action = "scan"
                        break
                    elif ch == "m":
                        log_to_file(completed_file, ip)
                        print(c(C.GREEN, f"  [+] Marked {ip} as complete."))
                        action = "skip"
                        break
                    elif ch == "v":
                        view_full_report(output_file)
                    elif ch == "q":
                        print(c(C.RED + C.BOLD, "\n  Quitting."))
                        restore_terminal()
                        finish()
                        sys.exit(0)
                    else:
                        print(c(C.RED, "  [!] Invalid — s / r / m / v / q"))
            else:
                action = "scan"

            if action == "skip":
                done_count += 1
                continue

            # ── Ping check ───────────────────────────────────────────────────
            use_pn = nmap_uses_pn

            if nmap_uses_pn:
                print(c(C.DIM, f"\n  Skipping wrapper ping for {ip} (-Pn supplied)."))
            elif args.skip_ping:
                reason = "PingMe already confirmed it is up" if args.pingme else "--skip-ping supplied"
                print(c(C.DIM, f"\n  Skipping wrapper ping for {ip} ({reason})."))
            elif is_network_target(ip):
                print(c(C.DIM,
                        f"\n  Skipping wrapper ping for network target {ip}; "
                        "Nmap will perform host discovery."))
            else:
                print(c(C.DIM, f"\n  Pinging {ip} ..."))

            if needs_wrapper_ping(ip) and not ping_host(ip):
                print(c(C.ORANGE + C.BOLD, f"  [-] {ip} did not respond to ping."))

                # -ok / --skip-no-ping is intentionally opt-in. It changes only
                # the wrapper ping-failure decision: no prompt, no -Pn fallback.
                # --yes makes the same decision, since nobody can answer the prompt.
                if args.skip_no_ping or args.yes:
                    log_to_file(not_ping_file, ip)
                    reason = "-ok enabled" if args.skip_no_ping else "--yes"
                    print(c(C.ORANGE, f"  [~] {reason}: logged {ip} as no-ping and skipped."))
                    done_count += 1
                    continue

                ping_choice = ""
                while not ping_choice:
                    ping_choice = safe_input(
                        c(C.YELLOW, "  Run nmap with -Pn anyway? [y/n]: ")
                    ).lower()
                    if ping_choice == "y":
                        use_pn = True
                    elif ping_choice == "n":
                        log_to_file(not_ping_file, ip)
                        print(c(C.ORANGE, f"  Logged {ip} as no-ping. Skipping."))
                    else:
                        print(c(C.RED, "  [!] Enter y or n."))
                        ping_choice = ""
                if ping_choice == "n":
                    done_count += 1
                    continue
            elif needs_wrapper_ping(ip):
                print(c(C.GREEN, f"  [+] {ip} is alive."))

            # ── Run scan ─────────────────────────────────────────────────────
            print(c(C.MAGENTA + C.BOLD, f"\n  [>] Scanning {ip}"))
            if sys.stdin.isatty() and LIVE_KEYS_SUPPORTED:
                print(c(C.DIM,
                        "      Space = status   "
                        "Ctrl+X = skip host   "
                        "Ctrl+C = exit\n"))

            start  = time.time()
            attempt = 0
            failure_reason = ""
            fatal_tool = "Nmap"
            while True:
                scan_args, scan_targets, plan_status = args.nmap_extra, None, "OK"
                if discovery:
                    plan_status, scan_args, scan_targets, plan_detail = discovery_plan(
                        discovery, ip, args.nmap_extra)
                if plan_status == "FATAL":
                    print(c(C.RED + C.BOLD, f"  [x] {discovery.engine} stopped with a fatal error:"))
                    print(c(C.RED, f"      {plan_detail}"))
                    result, fatal_tool = "FATAL", discovery.engine
                elif plan_status != "OK":
                    result, failure_reason = False, plan_detail
                else:
                    result = run_nmap_scan(ip, output_file, scan_args, use_pn, scan_targets)
                if result is True:
                    # Wait up to 2s for nmap to flush the file
                    for _ in range(4):
                        if os.path.exists(output_file):
                            break
                        time.sleep(0.5)
                    report_status = get_file_status(output_file)
                    if report_status not in {"COMPLETE", "DOWN"}:
                        result = False
                        failure_reason = REPORT_STATUS_PROBLEMS[report_status]
                elif result is False and plan_status == "OK":
                    failure_reason = "Nmap exited with an error"
                if result is not False or attempt >= args.retries:
                    break
                attempt += 1
                log_to_file(retry_file, ip)
                print(c(C.YELLOW, f"  [~] Retrying {ip} ({attempt}/{args.retries}): {failure_reason}"))
            elapsed = round(time.time() - start, 2)

            if result == "SKIPPED":
                log_to_file(skipped_file, ip)

            elif result == "FATAL":
                log_to_file(failed_file, ip)
                print_fatal_stop(fatal_tool)
                break

            elif result is True:
                print(c(C.GREEN + C.BOLD, f"\n  [+] Nmap finished {ip} in {elapsed}s"))
                if report_status == "DOWN":
                    log_to_file(not_ping_file, ip)
                    print(c(C.ORANGE, f"  [-] Nmap reports {ip} down (0 hosts up); "
                                      "logged as down/no-ping."))
                    if not use_pn:
                        print(c(C.DIM, "      Add -Pn if the host blocks Nmap's discovery probes."))
                else:
                    log_to_file(completed_file, ip)
                    print(c(C.GREEN, f"  [+] Saved report for {ip}"))
                    print_open_ports_oneliner(ip, output_file)
            else:
                print(c(C.RED + C.BOLD, f"\n  [x] Scan failed for {ip}  ({elapsed}s): {failure_reason}"))
                log_to_file(failed_file, ip)

            done_count += 1
            print()

    except KeyboardInterrupt:
        print(c(C.RED + C.BOLD, "\n\n  [!] Interrupted. Saving progress..."))
        restore_terminal()

    # Final progress bar — 100% when every target was processed
    progress_bar(done_count, total_pending)
    finish()


if __name__ == "__main__":
    main()
