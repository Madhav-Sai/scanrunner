<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=700&size=34&pause=1200&color=00BFFF&center=true&vCenter=true&width=1000&height=80&lines=scanrunner;Interactive+Nmap+%26+NetExec+Automation;Built+for+VAPT+Engagements" alt="scanrunner animated title" />

<br>

<img src="assets/readme/badges.png" alt="scanrunner project badges" />

<br><br>

<img src="assets/readme/ascii-banner.png" alt="scanrunner ASCII banner" />

### Interactive Nmap and NetExec Automation Framework

*Automate • Resume • Track • Enumerate*

</div>

---

## Overview

scanrunner is an interactive Nmap automation framework designed for:

- Vulnerability Assessment & Penetration Testing (VAPT)
- Internal Network Assessments
- Active Directory Enumerations
- Security Operations
- Infrastructure Discovery
- Continuous Security Reviews

Instead of replacing Nmap, scanrunner acts as an orchestration layer that simplifies scan management, report handling, session recovery, and workflow automation.

---

## Why scanrunner?

Traditional Nmap workflows become painful during large assessments:

```text
• Hundreds of hosts
• Interrupted scans
• Duplicate reports
• Manual tracking
• Repeated rescans
• No session recovery
```

scanrunner solves these problems through automation.

---

## Core Features

<table>
<tr>
<td width="50%">

### Scan Management

- Existing Scan Detection
- Report Preview
- Skip / Rescan Controls
- Session Resume
- Progress Tracking
- Output Validation

</td>

<td width="50%">

### Assessment Workflow

- Ping Validation
- Optional -Pn Handling
- Audit Logging
- Report Organization
- Failure Tracking
- Interactive Execution

</td>
</tr>
</table>

---

## Architecture

```text
                         ┌──────────────────┐
                         │   Target List    │
                         └────────┬─────────┘
                                  │
                                  ▼
                    ┌─────────────────────────┐
                    │ Existing Report Check   │
                    └───────────┬─────────────┘
                                │
                     ┌──────────┴──────────┐
                     │                     │
                     ▼                     ▼
             Existing Report         New Target
                     │                     │
                     ▼                     ▼
            Preview / Rescan        Ping Validation
                     │                     │
                     └──────────┬──────────┘
                                ▼
                     ┌───────────────────┐
                     │   Nmap Scanner    │
                     └─────────┬─────────┘
                               │
                               ▼
                     ┌───────────────────┐
                     │ Report Generation │
                     └─────────┬─────────┘
                               │
                               ▼
                     ┌───────────────────┐
                     │ Audit Log Update  │
                     └───────────────────┘
```

---

## Installation

### Clone and install

```bash
git clone https://github.com/Madhav-Sai/scanrunner.git
cd scanrunner
python3 install.py
```

The installer automatically detects Linux, macOS, or Windows and then:

- installs the `scanrunner` command
- detects Zsh, Bash, Fish, or PowerShell
- installs shell tab completion
- checks whether Nmap and NetExec are available
- avoids duplicate shell configuration entries when run again

Verify the installation:

```bash
scanrunner -h
```

### Linux and macOS

The default installation creates an absolute system-wide launcher:

```text
/usr/local/bin/scanrunner -> /absolute/path/to/scanrunner.py
```

Administrator permission is requested only when `/usr/local/bin` is not
writable. For a user-only installation:

```bash
python3 install.py --user
```

This installs the launcher under `~/.local/bin`. Ensure that directory is in
`PATH`.

Force a specific completion shell when automatic detection is not suitable:

```bash
python3 install.py --shell zsh
python3 install.py --shell bash
python3 install.py --shell fish
```

After installation, reload the current shell:

```bash
exec zsh
# or
exec bash
```

### Windows

Run from PowerShell or Command Prompt:

```powershell
py install.py
```

The installer creates a user-level `scanrunner.cmd` launcher, adds its scripts
directory to the user `PATH`, and installs PowerShell completion. Open a new
PowerShell window afterward.

### Installation options

```text
--user              Install under the current user
--system            Request a system-wide Unix installation
--shell SHELL       auto, zsh, bash, fish, powershell, or none
--no-completion     Install without shell completion
--engines [LIST]    Also install the port discovery engines with apt (Kali,
                    Debian, Ubuntu) or Homebrew (macOS): all by default, or a
                    comma list such as rustscan,naabu
```

```bash
python3 install.py --engines                 # rustscan, naabu and masscan
python3 install.py --engines rustscan        # just RustScan
```

Only missing engines are installed, one package at a time; if the package
manager can't provide one, the installer prints another way to get it
(`cargo install rustscan`, `go install ...naabu...`). On Windows it only prints
instructions.

### Dependencies

The installer checks dependencies and prints the relevant platform guidance.
Nmap is required for scanning. NetExec is optional and is only required for
`-nxc` mode. RustScan, naabu and masscan are optional and only needed for
`--rustscan`, `--naabu` and `--masscan`; the installer reports which are found.

#### Debian / Ubuntu / Kali

```bash
sudo apt update
sudo apt install nmap
```

#### macOS with Homebrew

```bash
brew install nmap
```


## Requirements

```text
Python 3.8+
Nmap
Linux, macOS, or Windows
```

Verify installation:

```bash
python3 --version

nmap --version
```

---

## Usage

### Syntax

```bash
python3 scanrunner.py (-f <targets.txt> | -i <target>) [-o <output_folder>] [nmap arguments]
```

### Section Help

`scanrunner -h` now shows only the entry points, so users are not flooded with
unrelated Nmap, NetExec, reporting, and automation flags at once.

```bash
scanrunner -h
```

Open the nested help page for the workflow you need:

```bash
scanrunner --nmap -h
scanrunner --rustscan -h
scanrunner --template -h
scanrunner -nxc -h
scanrunner --split -h
scanrunner --reports -h
```

Individual option help remains available, while the intentionally verbose
reference is kept behind `--help-all`:

```bash
scanrunner --parallel -h
scanrunner --help output
scanrunner --help-all
```

### Examples

#### Service Enumeration

```bash
python3 scanrunner.py -f alive.txt -o results -sV -T4
```

#### Aggressive Assessment

```bash
python3 scanrunner.py -f alive.txt -o results -sV -A -vv
```

#### Full Port Scan

```bash
python3 scanrunner.py -f alive.txt -o results -sS -p- -T4
```

#### Vulnerability Discovery

```bash
python3 scanrunner.py -f alive.txt -o results --script vuln -sV
```

#### Active Directory Assessment

```bash
python3 scanrunner.py -f dc.txt -o ad-assessment -sV -A -T4
```

Any Nmap flag is passed straight to Nmap (`-A`, `-sC`, `-O`, `--script ...`,
`--script-args ...`). The only flags scanrunner handles itself are the output
flags (`-oN/-oX/...`) and target input (`-iL`, `-iR`), see
[Nmap Flags scanrunner Handles Itself](#nmap-flags-scanrunner-handles-itself).

### Keys during a scan

These work on Linux, macOS and Windows while a single host is being scanned:

| Key | Action |
|---|---|
| `Space` | Show target, elapsed time and open ports found so far |
| `Ctrl+X` | Skip the current host (logged as skipped, the run continues) |
| `Ctrl+C` | Stop the whole run (`--resume` continues it later) |

---

## PingMe Host Discovery

[PingMe](https://github.com/Madhav-Sai/PingMe) finds live hosts fast. Add
`--pingme` and scanrunner sweeps every target with PingMe first, then runs Nmap
(or NXC) **only on the live hosts**. A CIDR is replaced by its live hosts, so a
`/24` turns into one Nmap scan per live IP instead of one long subnet scan.

```bash
# Sweep a subnet, then service-scan only the hosts that answered
python3 scanrunner.py -i 10.0.0.0/24 --pingme -sV

# Hosts that block ICMP: also count an open TCP port as "alive"
python3 scanrunner.py -f targets.txt --pingme --pingme-args "--tcp-ports 22,445,3389" -A

# NetExec against live hosts only
python3 scanrunner.py -f targets.txt --pingme -nxc smb

# Just sweep and save the live list (results/pingme/live.txt)
python3 scanrunner.py -f targets.txt --pingme-only
```

scanrunner looks for PingMe in this order: `--pingme-path`, the `PINGME_PATH`
environment variable, `pingme` on `PATH`, then a `PingMe` folder next to
scanrunner or in your home folder.

| Result | Where |
|---|---|
| PingMe JSON results and `live.txt` | `results/pingme/` |
| Targets with no response | `not-pingip.txt` (counted as Down/NoPing in the summary) |
| Hosts whose probe errored | Scanned anyway — unknown is not the same as down |

`--pingme-args` takes any PingMe option except ones that never finish or switch
PingMe to another job (`--watch`, `--serve`, `--wol`, `--discover6`, `--sub`,
`--reverse`, `--ping-tool ask`). PingMe's history is kept in `results/pingme/data`.

---

## Port Discovery Engines (RustScan, naabu, masscan)

A full `-p-` Nmap scan is slow because Nmap probes every port carefully. A
port discovery engine finds each target's open TCP ports first, in seconds,
and Nmap then scans **only those ports** with your own Nmap arguments. Reports,
resume, tabs, inventory and reconciliation work exactly as with plain Nmap.

```bash
# RustScan checks all 65535 TCP ports, Nmap runs -sV -sC on the open ones
python3 scanrunner.py -f targets.txt --rustscan -sV -sC

# Limit the ports the engine checks with -p
python3 scanrunner.py -i 10.0.0.0/24 --naabu -sV -p 1-10000

# masscan sends raw packets, so it needs root
sudo python3 scanrunner.py -f targets.txt --masscan -sV

# Tune the engine (anything here replaces scanrunner's defaults)
python3 scanrunner.py -f targets.txt --rustscan --discovery-args "-b 1000 -t 3000" -sV

# Plain Nmap, as before (the default; --nmap just says so explicitly)
python3 scanrunner.py -f targets.txt --nmap -sV
```

| Option | Engine | Install (Kali) |
|---|---|---|
| `--nmap` | none, Nmap only (default) | `sudo apt install nmap` |
| `--rustscan` | [RustScan](https://github.com/RustScan/RustScan) | `sudo apt install rustscan` |
| `--naabu` | [naabu](https://github.com/projectdiscovery/naabu) | `sudo apt install naabu` |
| `--masscan` | [masscan](https://github.com/robertdavidgraham/masscan), needs root | `sudo apt install masscan` |

How it works:

- Without `-p` the engine checks all 65535 TCP ports; with `-p` it checks those.
- Nmap gets `-Pn` (the engine proved the host is up) and `-p <open ports>`.
- On a CIDR or range, Nmap scans only the hosts that had open ports.
  `--exclude` / `--exclude-file` are honoured by the engine too.
- No open ports found: Nmap still runs a host-discovery-only scan (`-sn`), so
  the target gets a real report: up with no open ports, or down.
- Each engine run's command and raw output is saved in `results/discovery/`.
- An engine usage error (for example a bad `--discovery-args`) stops the run,
  like a fatal Nmap error; other engine failures count as a failed scan and
  are retried with `--retries`.
- `--top-ports`, `-F`, `-sn`, and UDP/SCTP scans can't be combined with an
  engine, which only finds TCP ports.

Defaults scanrunner adds: RustScan `-g --no-config -b 2500 -t 1500 --tries 2 -u 5000`,
naabu `-silent`, masscan `--rate 1000 --wait 3`. Engines are fast because they
send many probes at once; on slow, filtered or VPN links they can miss ports,
so lower the batch size / rate there.

---

## Input Format

### alive.txt

```text
192.168.1.10
192.168.1.20
10.10.10.5
172.16.1.100
```

Supported Targets:

```text
IPv4
IPv6
Hostnames
CIDR Ranges
```

### Split a target list

Use `--split N` with `--file` to create `N` balanced target files before
scanning. The source file is never modified. Blank lines, comments, and duplicate
targets are omitted from the split files.

```bash
python3 scanrunner.py --file targets.txt --split 3
```

For `targets.txt`, this writes `targets_part_1.txt`, `targets_part_2.txt`, and
`targets_part_3.txt` in the same directory. `N` must be at least 1 and cannot
exceed the number of unique usable targets.

If it's easier to think in terms of group size instead of file count, use
`--split-size N` instead — it splits into as many files as needed so each one
has about `N` targets:

```bash
python3 scanrunner.py --file targets.txt --split-size 50
```

Use only one of `--split` / `--split-size`.

### Large target lists: automatic terminal-tab offer

You don't have to plan a split ahead of time. When an interactive run has 20
or more pending targets, scanrunner offers to divide the work across separate
terminal tabs/windows instead of scanning everything, one host at a time, in
the current window:

```text
[*] Large target list detected: 84 targets pending.
Split across separate terminal tabs? Enter number of tabs (2-84), or press Enter to continue in this window:
```

Press Enter to decline and keep scanning normally, or enter a tab count to
launch that many independent scanrunner processes — each with its own target
list, but all writing their reports straight into the same output folder
(safe because every report is named after its own IP, so tabs never collide).
A `tab-manifest.txt` and each tab's target-list file live under
`<output>/tabs/`, recording exactly which targets went to which tab. If no
terminal emulator can be opened (for example, a headless shell), that tab
runs in the background instead, with its own console log under
`<output>/tabs/` to watch — a batch of targets is never silently dropped.
Each tab window closes by itself once its part finishes cleanly; it stays
open (press Enter to close) only if that tab's scanrunner exits with an
error, so the error stays readable.

This window doesn't just launch and walk away — it stays open and shows a
live, self-updating dashboard of combined progress across every tab
(percent complete, completed/skipped/failed/no-ping/retried counts, and open
ports found so far), refreshed every few seconds by reading the shared
report and log files. Press Ctrl+C to stop watching without killing the
tabs; they keep scanning either way.

The prompt only appears on a real interactive terminal; it never fires under
`--yes`, `--parallel`, or piped/non-tty input. Two flags give you direct
control instead of waiting for the prompt:

- **`--tabs N`** — split into `N` tabs immediately, skipping the prompt
  entirely. This also works below the 20-target threshold, so a 5-target
  file can still be split if you want it to: `--tabs 2` on a 5-IP file gives
  you two tabs of 2-3 targets each. Mutually exclusive with `--parallel` and
  `--no-auto-tabs`.
- **`--no-auto-tabs`** — the opposite: never offer to split, no matter how
  large the list. A 100-target file with this flag just scans one host at a
  time in the current window, same as any small list.

---

## Existing Scan Detection

When a report already exists:

```text
======================================================================
Existing Scan Found
======================================================================

Status      : COMPLETE
Modified    : 2026-06-08 18:17:20
Size        : 23.7 KB
```

The last 15 lines are automatically displayed.

Available actions:

```text
[s] Skip
[r] Rescan
[m] Mark done
[v] View Full Report
[q] Quit
```

---

## Session Resume

Resume interrupted assessments instantly.

```text
[r] Resume (skip completed)  [f] Fresh (review all)


Previously completed hosts are automatically excluded.

Ideal for:

```text
Large Environments
Multi-Day Assessments
Long Running Scans
Client Engagements
```

---

## Output Structure

```text
results/
│
├── 192.168.1.10.txt            Nmap normal output (-oN)
├── 192.168.1.10.xml            Nmap XML (-oX) — source for the inventory
├── 10.10.10.0_24.txt           a CIDR target: one report, many hosts
├── 10.10.10.5.error.log        Nmap console output, only for failed --parallel scans
│
├── completed.txt
├── skipped.txt
├── rescanned.txt
├── not-pingip.txt
├── failed.txt
├── retried.txt
├── unaccounted.txt             only when a run left targets without an outcome
├── open-ports-inventory.csv    one row per host and open port
├── open-ports-inventory.json
├── open-ports-report.html      with --html-report: by-service and by-host tables
└── scan-diff.json              written by --diff into the newer folder
```

Inventory columns: `target, host, hostname, owner, environment, port_service,
version`. `target` is what you listed; `host` is the address Nmap found, so a
CIDR target produces one row per live host.

---

## Audit Logs

| File | Purpose |
|--------|----------|
| completed.txt | Successfully scanned hosts |
| skipped.txt | User-skipped hosts |
| rescanned.txt | Hosts rescanned after detection |
| not-pingip.txt | Hosts skipped after failed ping validation, and hosts Nmap reported down (0 hosts up) |
| failed.txt | Scan failures: Nmap errors, `--host-timeout` hit (partial results), unresolvable hostnames, fatal Nmap errors |
| retried.txt | Targets that needed another attempt |
| unaccounted.txt | Written only if a run ends with targets that have no recorded outcome at all |

### Reconciliation check

At the end of every run, scanrunner cross-checks the full input target list
against completed.txt, skipped.txt, not-pingip.txt, and failed.txt. Every
target should land in at least one of those **during this run** — an outcome
left over from an earlier run doesn't count, so it can't hide a target this
run never reached. Each target is counted once, by its latest outcome (a host
that failed last week and completed today counts as completed). If a run gets interrupted before
reaching some hosts (Ctrl+C, a closed terminal, a killed process), those hosts
won't be in any of them yet — scanrunner prints a loud warning listing them
and writes `unaccounted.txt` so a partially finished assessment can never be
mistaken for a complete one:

```text
[!] WARNING: 3 target(s) have NO recorded outcome (scan likely interrupted before reaching them):
    1.1.1.1
    8.8.8.8
    9.9.9.9
[!] Saved to: results/unaccounted.txt
[!] Re-run with --resume to pick these up, or investigate before reporting results.
```

A clean run instead prints `Reconciliation OK — all N input target(s) are
accounted for.` Before reporting scan results to a client, check for this line
or for the absence of `unaccounted.txt`.

---

## Reviewing Results Without Scanning

```bash
# Outcome counts, reports that aren't complete, tab-run progress,
# unaccounted targets, and the top open services
scanrunner --status results

# What changed between an initial test and a retest
scanrunner --diff results-june results-retest
```

`--diff` lists ports newly open (red) or now closed (green) on each host, hosts
that are new, and hosts no longer seen up. It also saves the result as
`scan-diff.json` in the newer folder. Neither command runs Nmap.

## How Nmap Results Are Classified

| Report says | Logged as | `--resume` |
|---|---|---|
| `Nmap done`, hosts up | completed.txt | skipped |
| `Nmap done ... (0 hosts up)` | not-pingip.txt (down) | tried again |
| `Skipping host ... due to host timeout` | failed.txt (partial results kept) | tried again |
| `0 IP addresses` (name did not resolve) | failed.txt | tried again |
| no `Nmap done` line (interrupted) | — | tried again, even if completed.txt lists it from an earlier run |

If Nmap refuses to start at all (an unknown option, a scan type that needs root,
a missing NSE script — `QUITTING!` or `See the output of nmap -h`), scanrunner
stops the run right away instead of failing every host the same way. The
targets it didn't reach are listed as unaccounted, ready for `--resume` once the
arguments are fixed.

## Nmap Flags scanrunner Handles Itself

| Flag | Behaviour |
|---|---|
| `-n`, and any other Nmap flag | passed to Nmap unchanged (scanrunner options must be typed in full; abbreviations are not guessed) |
| `-iL FILE` | treated as `-f FILE` |
| `-oN` / `-oX` / `-oG` / `-oA` / `-oS` | refused — scanrunner writes per-target `.txt` and `.xml` itself; use `-o DIR` |
| `-iR N` | refused — random targets can't be scope-checked or tracked |
| `-f` | always scanrunner's target file (Nmap's fragmentation flag is not available) |
| `--host-timeout` | if you don't give one, scanrunner adds `--host-timeout 15m` so one hung host can't block the run. Give your own (e.g. `--host-timeout 60m` for slow `-p- -A` scans) or `--host-timeout 0` for no limit |

In NXC mode, `-o KEY=VALUE ...` is passed to NetExec as module options, while
`-o DIR` is still the output folder.

## Automation and Reporting

### Built-in Profiles

```bash
python3 scanrunner.py -f targets.txt -o results --profile quick
python3 scanrunner.py -f targets.txt -o results --profile web
python3 scanrunner.py -f targets.txt -o results --profile full
```

`--profile`, `--template`, and `--preset` are equivalent. They are optional
shortcuts: omit them and use ordinary Nmap arguments whenever you prefer.
Any Nmap arguments supplied after a preset are appended to the preset.

List the exact Nmap arguments in every preset:

```bash
python3 scanrunner.py --list-templates
# Alias: python3 scanrunner.py --template -vv
```

| Preset | Included Nmap arguments | Best for |
|---|---|---|
| `quick` | `-sV -T4 --top-ports 100` | Fast service check |
| `full` | `-sS -sV -O -T4 -p-` | Thorough TCP scan |
| `full-fast` | `-sV -A -Pn --min-rate 200 -p-` | Fast full-port scan |
| `web` | `-sV -p 80,443,8080,8443 --script http-title,http-headers` | Web identification |
| `web-enum` | `-sV -p 80,443,8080,8443 --script http-title,http-headers,http-enum` | Web enumeration |
| `ssl-ciphers` | `-sV -p 443,8443,9443 --script ssl-enum-ciphers` | TLS cipher review |
| `smb-audit` | `-sV -p 139,445 --script smb-os-discovery,smb-protocols,smb-security-mode` | SMB hardening review |
| `rdp-audit` | `-sV -p 3389 --script rdp-enum-encryption,rdp-ntlm-info` | RDP hardening review |
| `udp` | `-sU -sV --top-ports 100` | Common UDP services |
| `vuln` | `-sV --script vuln` | Nmap vulnerability scripts |

```bash
# Equivalent aliases; use whichever reads best in your workflow.
python3 scanrunner.py -f targets.txt --template ssl-ciphers
python3 scanrunner.py -f targets.txt --preset full-fast --host-timeout 10m
python3 scanrunner.py -f targets.txt --template full-fast -vv

# No preset: pass raw Nmap arguments as before.
python3 scanrunner.py -f targets.txt -sV -A -Pn --min-rate 200 -p-
```

### Non-interactive and Parallel Scans

Use `--yes` for automation. Pair it with `--parallel` for bounded concurrent
scans and `--retries` for transient failures. Parallel mode has no interactive keyboard controls, but it displays live target-prefixed worker output.

```bash
python3 scanrunner.py -f targets.txt -o results --yes --parallel 4 --retries 1 -sV
python3 scanrunner.py -f targets.txt -o results --resume --skip-ping --no-color -sV
```

### Scope and Asset Metadata

`--scope-file` refuses targets that are not explicitly listed or contained by
an allowlisted CIDR. Use it for authorized engagement boundaries.

```text
# scope.txt
10.10.0.0/16
scanner.example.internal
```

Optional metadata is included in the generated inventories:

```csv
target,owner,environment
10.10.1.25,Platform Team,production
```

```bash
python3 scanrunner.py -f targets.txt -o results --scope-file scope.txt \
  --metadata-csv assets.csv --html-report -sV
```

Each run creates normal Nmap output (`.txt`), XML (`.xml`), and an open-port
inventory in CSV and JSON. `--html-report` also writes `open-ports-report.html`.

### NetExec (NXC) tables

Use `-nxc` (or `--nxc`) to run any installed NetExec protocol and its native
options against the supplied target or target file. scanrunner supports both the
`nxc` and `netexec` launcher names, streams NetExec output live, and then saves
the complete output plus terminal, CSV, and JSON tables.

```bash
# General SMB inventory table; any normal NXC options are passed through.
python3 scanrunner.py -f targets.txt -nxc smb --timeout 5

# Display only the SMB facts needed for a hardening review.
python3 scanrunner.py -f targets.txt -nxc smb --nxc-query os,hostname,smbv1,smb-signing

# Test whether anonymous SMB authentication succeeds. Empty credentials are added automatically.
python3 scanrunner.py -f targets.txt -nxc smb --nxc-query null-auth

# Show only RDP Network Level Authentication status.
python3 scanrunner.py -f targets.txt -nxc rdp --nxc-query rdp-nla
```

The default terminal/CSV/JSON table has three columns — `IP`, `HOSTNAME`,
`OS` — colorized for quick scanning: the IP in cyan, the OS in yellow, and
(when you add fields with `--nxc-query`) security-relevant booleans colored
by what they mean rather than uniformly — SMBv1 enabled, signing disabled,
RDP without NLA, and a successful null-auth attempt are red findings; their
safe counterparts are green.

With `smb-signing` (or `all`) in an SMB run, the table is followed by the hosts
grouped by signing, each with IP, hostname and OS:

```text
  SMB SIGNING NOT REQUIRED (signing:False) — relay targets: 1
    IP        HOSTNAME  OS
    10.0.0.9  WS01      Windows 10 Build 19041 x64
  SMB SIGNING REQUIRED (signing:True): 1
    IP        HOSTNAME  OS
    10.0.0.5  DC01      Windows Server 2019 Build 17763 x64
  NO SIGNING RESULT (no SMB answer): 1
    10.0.0.77
```

The two groups are also saved as IP lists, one per line:
`nxc-smb-signing-false-<timestamp>.txt` (ready for `ntlmrelayx.py -tf`) and
`nxc-smb-signing-true-<timestamp>.txt`.

```bash
scanrunner -f alive.txt --nxc smb --nxc-query hostname,os,smb-signing
```

Focused fields are `os`, `hostname`, `smbv1`, `smb-signing`, `null-auth`, and
`rdp-nla`; `--nxc-query all` shows every field. NetExec options and modules are
not restricted by scanrunner, so use only those authorized for your engagement.
NXC mode supports target, output, scope, and color options; Nmap-only workflow
flags are rejected rather than silently ignored.

By default, `-nxc` writes its `nxc-<protocol>-<timestamp>.{txt,csv,json}`
files directly into the current directory rather than into `results/` — pass
`-o DIR` to send them somewhere else. Normal (non-`-nxc`) scans keep the
`results/` default.

### Testing

Run the regression suite. It uses fake `nmap`, `ping` and `nxc` programs, so it
sends no network traffic. The one exception is a single real-Nmap check against
a listener on 127.0.0.1, which is skipped when Nmap isn't installed:

```bash
python3 -m unittest discover -s tests -v
```

---

<details>
<summary><strong>Recommended Scan Profiles</strong></summary>

### Fast Internal Assessment

```bash
-sV -sC -T4
```

### Full Enumeration

```bash
-sS -sV -O -A -T4
```

### Vulnerability Discovery

```bash
--script vuln -sV
```

### Web Assessment

```bash
-sV -p 80,443,8080,8443 --script http-title,http-headers
```

### Full Port Enumeration

```bash
-sS -p- -T4
```

</details>

---

## Example Execution

```bash
python3 scanrunner.py -f alive.txt -o client-network -sV -A -T4
```

Output:

```text
======================================================================
Progress : 12/45 (26.67%)
Remaining: 33
======================================================================

Target: 172.16.5.120

[+] Pinging 172.16.5.120 ...

[+] Host is alive

[+] Command:
nmap --stats-every 15s -sV -A -T4 -oN client-network/172.16.5.120.txt -- 172.16.5.120
```

### Hosts Blocking Ping

When `-Pn` is supplied, scanrunner does not run its own ping check and does not
add a second `-Pn`. This lets Nmap scan hosts that block ICMP or discovery probes.

```bash
python3 scanrunner.py -i 192.168.1.50 -o results -Pn -sV
```


### Automatically Skip No-Ping Targets

Use `-ok` (or `--skip-no-ping`) when you want scanrunner to keep the normal
wrapper ping check but automatically skip targets that do not respond.

```bash
scanrunner -f file.txt -o nmap -ok -sV -A
```

Behavior:

```text
Ping succeeds  -> scan normally
Ping fails     -> log to not-pingip.txt and skip automatically
No prompt      -> scanrunner does not ask whether to retry with -Pn
```

Without `-ok`, the existing interactive behavior is unchanged:

```text
Run nmap with -Pn anyway? [y/n]:
```

`-ok` is different from both `--skip-ping` and Nmap's `-Pn`:

| Option | Wrapper ping | On ping failure | Nmap discovery |
|---|---|---|---|
| default | Yes | Ask `[y/n]` about `-Pn` | Normal |
| `-ok` | Yes | Auto-skip + log | Normal |
| `--skip-ping` | No | Not applicable | Normal |
| `-Pn` | No | Not applicable | Disabled by Nmap |


---

## Roadmap

```text
[ ] Dashboard integration
[ ] Scheduled scan profiles
[ ] Notification integrations
[ ] Additional report formats
```

---

## Known Limitations

```text
• Requires a local Nmap installation
• NetExec functionality requires NetExec to be installed
• --rustscan / --naabu / --masscan need that tool installed and find TCP ports only
• Interactive keyboard controls are unavailable during parallel scans
• Nmap's -f (fragmentation) cannot be passed, since -f is the target file
• Scope checks understand IPs, CIDRs, last-octet ranges (10.0.0.5-20) and
  hostnames; other Nmap range syntax (10.0-5.0.1) is refused when --scope-file is set
```

---

## Security Notice

This project is intended for:

- Authorized Security Assessments
- Vulnerability Management
- Internal Security Reviews
- Educational Laboratories

Ensure all scanning activities are conducted within authorized scope and applicable legal requirements.

---

<div align="center">

### scanrunner

Interactive Nmap Workflow Automation Framework

Built for Security Professionals

</div>

## Shell Tab Completion

`python3 install.py` installs completion for every shell it finds — Zsh, Bash
and Fish — not just your login shell (Kali opens terminals in Zsh even when the
login shell is Bash). Run under `sudo`, it still writes to your own home, not
root's. Open a new terminal afterwards, or run `exec zsh` / `exec bash`.

Then Tab completes options, target files, output directories, Nmap templates,
NetExec protocols (`--nxc <Tab>`) and NXC query fields, including comma lists
(`--nxc-query os,<Tab>`).

Install or refresh completion only:

```bash
python3 install.py --shell zsh
python3 install.py --shell bash
```

Or load it by hand from the script itself:

```bash
mkdir -p ~/.zsh/completions && scanrunner --completion zsh > ~/.zsh/completions/_scanrunner
# then in ~/.zshrc:  fpath=(~/.zsh/completions $fpath); autoload -Uz compinit && compinit

scanrunner --completion bash > ~/.local/share/bash-completion/completions/scanrunner
```

Nothing on Tab? Check that the shell sees it: `print -r $_comps[scanrunner]`
(Zsh, should print `_scanrunner`) or `complete -p scanrunner` (Bash). In Zsh,
`rm ~/.zcompdump*` and open a new terminal if it still says nothing.

## Regression Tests

Run the offline test suite:

```bash
python3 -m unittest discover -s tests -v
```

The tests cover nested help, argument validation and Nmap/NetExec flag
conflicts, scope checks, target normalization, report classification (complete,
down, timeout, unresolved, interrupted), per-host XML parsing, inventory
merging, outcome reconciliation, resume rules, NXC table parsing, and end-to-end
serial, parallel, tab, fatal-error, retry, `--status` and `--diff` runs.
