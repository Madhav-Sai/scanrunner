#!/usr/bin/env python3
"""Cross-platform installer for scanrunner."""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import stat
import subprocess
import sys
import sysconfig
from pathlib import Path

APP = "scanrunner"
SCRIPT = "scanrunner.py"
MARKER_START = "# >>> scanrunner completion >>>"
MARKER_END = "# <<< scanrunner completion <<<"

PROFILES = [
    "quick", "full", "full-fast", "web", "web-enum", "ssl-ciphers",
    "smb-audit", "rdp-audit", "udp", "vuln",
]
NXC_PROTOCOLS = ["smb", "rdp", "ldap", "winrm", "ssh", "ftp", "mssql", "wmi", "vnc", "nfs"]
NXC_QUERIES = ["os", "hostname", "smbv1", "smb-signing", "null-auth", "rdp-nla", "all"]
OPTIONS = [
    "-h", "--help", "-f", "--file", "-i", "--ip", "--split", "--split-size", "--profile",
    "--template", "--preset", "--exclude", "--exclude-file", "-nxc", "--nxc",
    "--nxc-query", "--yes", "--resume", "--skip-ping", "-ok", "--skip-no-ping", "--no-color",
    "--scope-file", "--retries", "--parallel", "-o", "--output",
    "--metadata-csv", "--html-report", "--list-templates", "--help-all",
    "--nmap", "--reports", "--tabs", "--no-auto-tabs", "--status", "--diff",
    "--pingme", "--pingme-only", "--pingme-path", "--pingme-args",
    "--rustscan", "--naabu", "--masscan", "--discovery-args",
    "-v", "--version",
]


def info(message: str) -> None:
    print(f"\033[96m[*]\033[0m {message}" if sys.stdout.isatty() else f"[*] {message}")


def success(message: str) -> None:
    print(f"\033[92m[+]\033[0m {message}" if sys.stdout.isatty() else f"[+] {message}")


def warn(message: str) -> None:
    print(f"\033[93m[!]\033[0m {message}" if sys.stdout.isatty() else f"[!] {message}")


def fail(message: str) -> "NoReturn":
    print(f"\033[91m[x]\033[0m {message}" if sys.stdout.isatty() else f"[x] {message}", file=sys.stderr)
    raise SystemExit(1)


def project_script() -> Path:
    path = Path(__file__).resolve().parent / SCRIPT
    if not path.is_file():
        fail(f"{SCRIPT} was not found beside install.py")
    return path


def detect_os() -> str:
    name = platform.system().lower()
    if name == "darwin":
        return "macos"
    if name == "windows":
        return "windows"
    if name == "linux":
        return "linux"
    return name


def detect_shell(system: str, requested: str) -> str:
    if requested != "auto":
        return requested
    if system == "windows":
        return "powershell"
    shell = Path(os.environ.get("SHELL", "")).name.lower()
    if shell in {"zsh", "bash", "fish"}:
        return shell
    return "zsh" if system == "macos" else "bash"


def completion_shells(system: str, requested: str) -> list[str]:
    """Shells to install completion for.

    With --shell auto on Linux/macOS this is every supported shell that is
    installed, not just $SHELL: Kali opens terminals in zsh even when the login
    shell (or the shell running the installer, e.g. under sudo) is bash.
    """
    first = detect_shell(system, requested)
    if requested != "auto" or system == "windows":
        return [first]
    found = [name for name in ("zsh", "bash", "fish") if shutil.which(name)]
    return [first] + [name for name in found if name != first]


def completion_home() -> tuple[Path, tuple[int, int] | None]:
    """Home directory that completion belongs in, and the owner to give files.

    Under sudo, HOME is root's, but the person who will press Tab is SUDO_USER.
    """
    sudo_user = os.environ.get("SUDO_USER")
    if hasattr(os, "geteuid") and os.geteuid() == 0 and sudo_user and sudo_user != "root":
        try:
            import pwd
            entry = pwd.getpwnam(sudo_user)
            return Path(entry.pw_dir), (entry.pw_uid, entry.pw_gid)
        except (ImportError, KeyError):
            pass
    return Path.home(), None


def run(command: list[str]) -> None:
    try:
        subprocess.run(command, check=True)
    except FileNotFoundError:
        fail(f"Required command not found: {command[0]}")
    except subprocess.CalledProcessError as error:
        fail(f"Command failed with exit code {error.returncode}: {' '.join(command)}")


def make_executable(path: Path) -> None:
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def install_unix_launcher(source: Path, user_install: bool, sudo_fallback: bool = False) -> Path:
    make_executable(source)
    destination = Path.home() / ".local/bin/scanrunner" if user_install else Path("/usr/local/bin/scanrunner")
    destination.parent.mkdir(parents=True, exist_ok=True) if user_install else None

    absolute_source = source.resolve()
    if destination.exists() or destination.is_symlink():
        try:
            if destination.is_symlink() and destination.resolve() == absolute_source:
                success(f"Launcher already installed: {destination}")
                return destination
        except OSError:
            pass

    if os.access(destination.parent, os.W_OK):
        destination.unlink(missing_ok=True)
        destination.symlink_to(absolute_source)
    else:
        info(f"Administrator permission is required to write {destination}")
        command = ["sudo", "ln", "-sfn", str(absolute_source), str(destination)]
        if not sudo_fallback:
            run(command)
        else:
            try:
                subprocess.run(command, check=True)
            except (OSError, subprocess.CalledProcessError):
                # A default install shouldn't fail just because sudo can't
                # run (no password prompt possible, not a sudoer, ...).
                warn(f"Could not write {destination} with sudo; installing for this user instead.")
                return install_unix_launcher(source, True)

    success(f"Installed launcher: {destination} -> {absolute_source}")
    return destination


def windows_scripts_dir() -> Path:
    value = sysconfig.get_path("scripts", scheme="nt_user")
    return Path(value) if value else Path(os.environ.get("LOCALAPPDATA", Path.home())) / "Programs" / "Python" / "Scripts"


def add_windows_user_path(directory: Path) -> None:
    try:
        import winreg
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_READ | winreg.KEY_WRITE)
        try:
            current, value_type = winreg.QueryValueEx(key, "Path")
        except FileNotFoundError:
            current, value_type = "", winreg.REG_EXPAND_SZ
        entries = [entry for entry in current.split(";") if entry]
        normalized = {os.path.normcase(os.path.normpath(os.path.expandvars(entry))) for entry in entries}
        if os.path.normcase(os.path.normpath(str(directory))) not in normalized:
            entries.append(str(directory))
            winreg.SetValueEx(key, "Path", 0, value_type, ";".join(entries))
            success(f"Added to user PATH: {directory}")
            warn("Open a new terminal before running scanrunner.")
        winreg.CloseKey(key)
    except Exception as error:
        warn(f"Could not update Windows PATH automatically: {error}")
        warn(f"Add this directory to PATH manually: {directory}")


def install_windows_launcher(source: Path) -> Path:
    destination_dir = windows_scripts_dir()
    destination_dir.mkdir(parents=True, exist_ok=True)
    installed_script = destination_dir / SCRIPT
    launcher = destination_dir / "scanrunner.cmd"
    shutil.copy2(source, installed_script)
    launcher.write_text(f'@echo off\r\n"{sys.executable}" "{installed_script}" %*\r\n', encoding="utf-8")
    add_windows_user_path(destination_dir)
    success(f"Installed launcher: {launcher}")
    return launcher


def zsh_completion() -> str:
    options = " ".join(OPTIONS)
    profiles = " ".join(PROFILES)
    protocols = " ".join(NXC_PROTOCOLS)
    queries = " ".join(NXC_QUERIES)
    return f'''#compdef scanrunner

_scanrunner() {{
  local state
  _arguments -C \\
    '(-f --file)'{{-f,--file}}'[target file]:target file:_files' \\
    '(-i --ip)'{{-i,--ip}}'[single IP, hostname, URL, or CIDR]:target:' \\
    '--split[split target file into N files]:parts:' \\
    '--split-size[split target file into groups of N]:targets per file:' \\
    '--profile[use Nmap profile]:profile:({profiles})' \\
    '--template[use Nmap template]:template:({profiles})' \\
    '--preset[use Nmap preset]:preset:({profiles})' \\
    '(-nxc --nxc)'{{-nxc,--nxc}}'[run NetExec protocol]:protocol:({protocols})' \\
    '--nxc-query[NXC result fields, comma separated]:query:_values -s , query {queries}' \\
    '(-o --output)'{{-o,--output}}'[output directory]:directory:_directories' \\
    '--exclude[exclude target or CIDR]:target:' \\
    '--exclude-file[Nmap exclusion file]:file:_files' \\
    '--scope-file[authorized scope file]:file:_files' \\
    '--metadata-csv[asset metadata CSV]:file:_files' \\
    '--parallel[parallel workers]:workers:' \\
    '--retries[retry count]:count:' \\
    '--yes[non-interactive mode]' '--resume[skip completed scans]' \\
    '--skip-ping[skip wrapper ping]' '--no-color[disable colors]' \\
    '--html-report[create HTML report]' '--list-templates[list templates]' \\
    '--help-all[show complete help]' '--nmap[Nmap only (default)]' '--reports[reporting help]' \\
    '--rustscan[RustScan finds ports, then Nmap]' '--naabu[naabu finds ports, then Nmap]' \\
    '--masscan[masscan finds ports, then Nmap]' '--discovery-args[extra engine options]:args:' \\
    '--tabs[split across N terminal tabs]:tabs:' '--no-auto-tabs[never offer tabs]' \\
    '--status[summarise an output folder]:directory:_directories' \\
    '--diff[compare two output folders]:old directory:_directories' \\
    '(-h --help)'{{-h,--help}}'[show help]' \\
    '*:Nmap argument or target:'
}}

_scanrunner "$@"
'''


def bash_completion() -> str:
    return f'''_scanrunner_completion() {{
    local cur prev
    COMPREPLY=()
    cur="${{COMP_WORDS[COMP_CWORD]}}"
    prev="${{COMP_WORDS[COMP_CWORD-1]}}"
    case "$prev" in
        --profile|--template|--preset) COMPREPLY=( $(compgen -W "{' '.join(PROFILES)}" -- "$cur") ); return ;;
        -nxc|--nxc) COMPREPLY=( $(compgen -W "{' '.join(NXC_PROTOCOLS)}" -- "$cur") ); return ;;
        --nxc-query)
            # Comma lists: complete only the part after the last comma.
            local done="" part="$cur"
            [[ "$cur" == *,* ]] && done="${{cur%,*}}," && part="${{cur##*,}}"
            COMPREPLY=( $(compgen -P "$done" -W "{' '.join(NXC_QUERIES)}" -- "$part") )
            compopt -o nospace 2>/dev/null; return ;;
        -f|--file|--exclude-file|--scope-file|--metadata-csv) COMPREPLY=( $(compgen -f -- "$cur") ); return ;;
        -o|--output|--status|--diff) COMPREPLY=( $(compgen -d -- "$cur") ); return ;;
    esac
    COMPREPLY=( $(compgen -W "{' '.join(OPTIONS)}" -- "$cur") )
}}
complete -F _scanrunner_completion scanrunner
'''


def fish_completion() -> str:
    lines = ["complete -c scanrunner -f"]
    for option in OPTIONS:
        if option.startswith("--"):
            lines.append(f"complete -c scanrunner -l {option[2:]}")
        elif option.startswith("-") and len(option) == 2:
            lines.append(f"complete -c scanrunner -s {option[1:]}")
    lines.extend([
        f"complete -c scanrunner -n '__fish_seen_subcommand_from --profile --template --preset' -a '{' '.join(PROFILES)}'",
        f"complete -c scanrunner -n '__fish_seen_subcommand_from -nxc --nxc' -a '{' '.join(NXC_PROTOCOLS)}'",
        f"complete -c scanrunner -l nxc-query -x -a '{' '.join(NXC_QUERIES)}'",
    ])
    return "\n".join(lines) + "\n"


def replace_managed_block(path: Path, content: str) -> None:
    existing = path.read_text(encoding="utf-8") if path.exists() else ""
    block = f"{MARKER_START}\n{content.rstrip()}\n{MARKER_END}"
    if MARKER_START in existing and MARKER_END in existing:
        before = existing.split(MARKER_START, 1)[0].rstrip()
        after = existing.split(MARKER_END, 1)[1].lstrip()
        updated = f"{before}\n\n{block}\n"
        if after:
            updated += f"\n{after}"
    else:
        separator = "\n\n" if existing.strip() else ""
        updated = existing.rstrip() + separator + block + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(updated, encoding="utf-8")


def powershell_profiles() -> tuple[list[Path], bool]:
    """Ask each installed PowerShell for its profile path.

    Windows PowerShell 5.1 and PowerShell 7 use different profile folders, and
    Documents is often redirected (OneDrive), so the path can't be guessed.
    Also report whether the execution policy stops profiles from running.
    """
    profiles: list[Path] = []
    blocked = False
    # The Process scope is skipped: it comes from whoever started this installer.
    script = ("$PROFILE.CurrentUserCurrentHost; "
              "$p = 'Undefined'; foreach ($s in 'MachinePolicy','UserPolicy','CurrentUser','LocalMachine') "
              "{ $v = [string](Get-ExecutionPolicy -Scope $s); if ($v -ne 'Undefined') { $p = $v; break } }; $p")
    for exe in ("powershell", "pwsh"):
        path = shutil.which(exe)
        if not path:
            continue
        try:
            out = subprocess.run([path, "-NoProfile", "-NonInteractive", "-Command", script],
                                 capture_output=True, text=True, timeout=60).stdout.split("\n")
        except (OSError, subprocess.SubprocessError):
            continue
        lines = [line.strip() for line in out if line.strip()]
        if len(lines) < 2:
            continue
        profile = Path(lines[0])
        if profile not in profiles:
            profiles.append(profile)
        # Undefined everywhere means Restricted on Windows clients.
        if lines[-1] in ("Undefined", "Restricted", "AllSigned"):
            blocked = True
    return profiles, blocked


def install_completion(shell: str, system: str) -> None:
    home, owner = completion_home()

    def own(*paths: Path) -> None:
        # Files written under sudo must belong to the user, not root.
        if owner:
            for path in paths:
                try:
                    os.chown(path, *owner)
                except OSError:
                    pass

    if shell == "zsh":
        completion_dir = home / ".zsh/completions"
        completion_dir.mkdir(parents=True, exist_ok=True)
        completion_file = completion_dir / "_scanrunner"
        completion_file.write_text(zsh_completion(), encoding="utf-8")
        replace_managed_block(home / ".zshrc", "fpath=(~/.zsh/completions $fpath)\nautoload -Uz compinit && compinit")
        own(home / ".zsh", completion_dir, completion_file, home / ".zshrc")
        success(f"Installed Zsh completion: {completion_file}")
    elif shell == "bash":
        completion_dir = home / ".local/share/bash-completion/completions"
        completion_dir.mkdir(parents=True, exist_ok=True)
        completion_file = completion_dir / "scanrunner"
        completion_file.write_text(bash_completion(), encoding="utf-8")
        own(home / ".local", home / ".local/share", home / ".local/share/bash-completion",
            completion_dir, completion_file)
        success(f"Installed Bash completion: {completion_file}")
        if system == "macos":
            replace_managed_block(home / ".bash_profile", f"source {completion_file}")
            own(home / ".bash_profile")
    elif shell == "fish":
        completion_file = home / ".config/fish/completions/scanrunner.fish"
        completion_file.parent.mkdir(parents=True, exist_ok=True)
        completion_file.write_text(fish_completion(), encoding="utf-8")
        own(home / ".config/fish", completion_file.parent, completion_file)
        success(f"Installed Fish completion: {completion_file}")
    elif shell == "powershell":
        completion_file = home / "Documents/PowerShell/scanrunner-completion.ps1"
        completion_file.parent.mkdir(parents=True, exist_ok=True)
        words = ",".join(repr(item) for item in OPTIONS + PROFILES + NXC_PROTOCOLS + NXC_QUERIES)
        completion_file.write_text(
            "Register-ArgumentCompleter -Native -CommandName scanrunner -ScriptBlock {\n"
            "  param($wordToComplete, $commandAst, $cursorPosition)\n"
            f"  @({words}) | Where-Object {{ $_ -like \"$wordToComplete*\" }} | "
            "ForEach-Object { [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }\n"
            "}\n", encoding="utf-8")
        profiles, blocked = powershell_profiles()
        for profile in profiles or [home / "Documents/PowerShell/Microsoft.PowerShell_profile.ps1"]:
            replace_managed_block(profile, f'. "{completion_file}"')
        success(f"Installed PowerShell completion: {completion_file}")
        if blocked:
            warn("PowerShell's execution policy blocks profile scripts, so tab completion "
                 "won't load. To allow it, run once:\n"
                 "    Set-ExecutionPolicy -Scope CurrentUser RemoteSigned")
    else:
        warn(f"Automatic completion is not available for shell: {shell}")


def dependency_report(system: str) -> None:
    if shutil.which("nmap"):
        success("Nmap detected")
    else:
        warn("Nmap was not found in PATH. Install it before running Nmap scans.")
        if system == "linux":
            print("    Debian/Kali/Ubuntu: sudo apt install nmap")
        elif system == "macos":
            print("    Homebrew: brew install nmap")
        elif system == "windows":
            print("    Install Nmap from the official Windows installer and enable PATH support.")

    if shutil.which("nxc") or shutil.which("netexec"):
        success("NetExec detected")
    else:
        warn("NetExec was not found. It is optional and only required for -nxc mode.")

    missing = [name for name in ENGINES if not shutil.which(name)]
    for name in ENGINES:
        if name not in missing:
            success(f"{name} detected (--{name})")
    if missing:
        warn("Optional port discovery engines not found: " + ", ".join(missing)
             + ". Install them with: python3 install.py --engines")


# Optional port discovery engines (scanrunner --rustscan/--naabu/--masscan).
ENGINES = ["rustscan", "naabu", "masscan"]
ENGINE_HINTS = {
    "rustscan": "cargo install rustscan   (or a release from https://github.com/RustScan/RustScan/releases)",
    "naabu": "go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest   (needs libpcap-dev)",
    "masscan": "build from https://github.com/robertdavidgraham/masscan",
}


def install_engines(system: str, requested: list[str]) -> None:
    """Install the requested engines that are missing, one package at a time
    so one unavailable package doesn't stop the others."""
    missing = [name for name in requested if not shutil.which(name)]
    for name in requested:
        if name not in missing:
            success(f"{name} already installed")
    if not missing:
        return
    if system == "linux" and shutil.which("apt-get"):
        sudo = [] if os.geteuid() == 0 else ["sudo"]
        info("Installing with apt: " + ", ".join(missing))
        try:
            subprocess.run([*sudo, "apt-get", "update"], check=False)
        except OSError as error:
            warn(f"Could not run apt-get: {error}")
            missing_hint(missing)
            return
        manager = [*sudo, "apt-get", "install", "-y"]
    elif system == "macos" and shutil.which("brew"):
        info("Installing with Homebrew: " + ", ".join(missing))
        manager = ["brew", "install"]
    else:
        warn("No supported package manager (apt on Kali/Debian/Ubuntu, Homebrew on macOS). "
             "Install these yourself:")
        missing_hint(missing)
        return
    failed = []
    for name in missing:
        try:
            ok = subprocess.run([*manager, name], check=False).returncode == 0
        except OSError:
            ok = False
        if ok and shutil.which(name):
            success(f"Installed {name}")
        else:
            failed.append(name)
    if failed:
        warn("Could not install from the package manager: " + ", ".join(failed)
             + ". Other ways to install:")
        missing_hint(failed)


def missing_hint(names: list[str]) -> None:
    for name in names:
        print(f"    {name}: {ENGINE_HINTS[name]}")


def engine_list(value: str) -> list[str]:
    names = [name.strip().lower() for name in value.split(",") if name.strip()]
    if names == ["all"]:
        return list(ENGINES)
    unknown = sorted(set(names) - set(ENGINES))
    if unknown or not names:
        raise argparse.ArgumentTypeError(
            f"choose from {', '.join(ENGINES)} or all (got: {', '.join(unknown) or 'nothing'})")
    return list(dict.fromkeys(names))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Install scanrunner and shell completion")
    location = parser.add_mutually_exclusive_group()
    location.add_argument("--user", action="store_true", help="install launcher under the current user")
    location.add_argument("--system", action="store_true", help="install launcher system-wide (Unix default)")
    parser.add_argument("--shell", choices=("auto", "zsh", "bash", "fish", "powershell", "none"), default="auto")
    parser.add_argument("--no-completion", action="store_true", help="do not install shell completion")
    parser.add_argument("--engines", nargs="?", const=list(ENGINES), type=engine_list, metavar="LIST",
                        help="also install the port discovery engines (apt or Homebrew): all, or a "
                             "comma list from rustscan,naabu,masscan (default: all)")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    source = project_script()
    system = detect_os()
    shell = detect_shell(system, args.shell)
    shells = completion_shells(system, args.shell)

    info(f"Operating system: {platform.system()} {platform.release()} ({platform.machine()})")
    info(f"Python: {platform.python_version()}")
    info(f"Shell: {shell}")

    if system in {"linux", "macos"}:
        launcher = install_unix_launcher(source, args.user, sudo_fallback=not args.system)
        user_install = launcher.parent == Path.home() / ".local/bin"
        if user_install and str(launcher.parent) not in os.environ.get("PATH", "").split(os.pathsep):
            warn(f"{launcher.parent} is not currently in PATH. Add it to your shell configuration.")
    elif system == "windows":
        if args.system:
            warn("Windows uses a per-user launcher; --system is ignored.")
        install_windows_launcher(source)
    else:
        fail(f"Unsupported operating system: {platform.system()}")

    if not args.no_completion and shell != "none":
        for name in shells:
            install_completion(name, system)

    if args.engines:
        install_engines(system, args.engines)
    dependency_report(system)
    print()
    success("scanrunner installation completed")
    if shell in {"zsh", "bash", "fish"}:
        print("    Tab completion starts in new terminals. In this one run: exec $0")
    elif shell == "powershell":
        print("    Open a new PowerShell window.")
    print("    Verify installation: scanrunner -h")


if __name__ == "__main__":
    main()
