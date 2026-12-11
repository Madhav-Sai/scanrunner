import importlib.util
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "scanrunner.py"
spec = importlib.util.spec_from_file_location("scanrunner", SCRIPT)
sr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sr)


class TargetTests(unittest.TestCase):
    def test_normalize_targets(self):
        cases = {
            "https://example.com/login": "example.com",
            "example.com:443": "example.com",
            "http://sub.example.com:8080/a": "sub.example.com",
            "10.0.0.0/24": "10.0.0.0/24",
            "[2001:db8::1]:443": "2001:db8::1",
        }
        for raw, expected in cases.items():
            self.assertEqual(sr.normalize_target(raw), expected)

    def test_load_targets_deduplicates_and_removes_comments(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write("example.com # site\nhttps://example.com/path\n10.0.0.1\n\n")
            name = fh.name
        try:
            self.assertEqual(sr.load_targets(name), ["example.com", "10.0.0.1"])
        finally:
            os.unlink(name)

    def test_resolution_timeout_or_success_contract(self):
        with mock.patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("1.2.3.4", 0))]):
            target, message = sr.resolve_scan_target("example.com")
        self.assertEqual(target, "1.2.3.4")
        self.assertIn("resolved", message)


class HelpAndCompletionTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(SCRIPT), *args], text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def test_top_help_is_nested(self):
        result = self.run_cli("-h")
        self.assertEqual(result.returncode, 0)
        self.assertIn("Focused help:", result.stdout)
        self.assertNotIn("Target input (choose one):", result.stdout)

    def help_output(self, argv, tty):
        import io
        buffer = io.StringIO()
        buffer.isatty = lambda: tty
        with mock.patch.object(sys, "argv", ["scanrunner", *argv]), \
                mock.patch.object(sys, "stdout", buffer), self.assertRaises(SystemExit):
            sr.handle_topic_help()
        return buffer.getvalue()

    def test_help_is_coloured_on_a_terminal(self):
        for argv in ([], ["-h"], ["--pingme", "-h"], ["-h", "--file"]):
            with self.subTest(argv=argv):
                output = self.help_output(argv, tty=True)
                self.assertIn(sr.C.YELLOW, output)
                self.assertIn(sr.C.GREEN, output)
        top = self.help_output(["-h"], tty=True)
        self.assertIn(sr.C.CYAN + sr.C.BOLD + "   _____", top)   # banner keeps its alignment

    def test_help_is_plain_when_piped_or_no_color(self):
        for argv, tty in ((["-h"], False), (["-h", "--no-color"], True), (["--no-color"], True)):
            with self.subTest(argv=argv, tty=tty):
                output = self.help_output(argv, tty)
                self.assertIn("Focused help:", output)
                self.assertNotIn("\033[", output)
        self.assertTrue(self.help_output(["-h"], tty=False).startswith("   _____"))

    def test_focused_help_pages(self):
        for args, phrase in [
            (("-nxc", "-h"), "NetExec (NXC) help"),
            (("--template", "-h"), "Nmap templates help"),
            (("--split", "-h"), "Target splitting help"),
            (("--nmap", "-h"), "Nmap scan help"),
            (("--reports", "-h"), "Reporting and automation help"),
        ]:
            with self.subTest(args=args):
                result = self.run_cli(*args)
                self.assertEqual(result.returncode, 0)
                self.assertIn(phrase, result.stdout)

    def test_invalid_parallel_requires_yes(self):
        result = self.run_cli("-i", "127.0.0.1", "--parallel", "2")
        self.assertEqual(result.returncode, 2)
        self.assertIn("--parallel requires --yes", result.stderr)

    def test_completion_generation(self):
        for shell in ("zsh", "bash"):
            result = self.run_cli("--completion", shell)
            self.assertEqual(result.returncode, 0)
            self.assertIn("scanrunner", result.stdout)

    def test_bad_completion_shell(self):
        result = self.run_cli("--completion", "fish")
        self.assertEqual(result.returncode, 2)

    def test_skip_no_ping_flag_parses(self):
        with mock.patch.object(sys, "argv", ["scanrunner", "-i", "127.0.0.1", "-ok"]):
            args = sr.parse_args()
        self.assertTrue(args.skip_no_ping)
        self.assertNotIn("-ok", args.nmap_extra)

    def test_skip_no_ping_long_flag_parses(self):
        with mock.patch.object(sys, "argv", ["scanrunner", "-i", "127.0.0.1", "--skip-no-ping"]):
            args = sr.parse_args()
        self.assertTrue(args.skip_no_ping)

    def test_nxc_rejects_skip_no_ping(self):
        result = self.run_cli("-i", "127.0.0.1", "-nxc", "smb", "-ok")
        self.assertEqual(result.returncode, 2)
        self.assertIn("skip-no-ping", result.stderr)

    def test_output_defaults_to_results_for_nmap_mode(self):
        with mock.patch.object(sys, "argv", ["scanrunner", "-i", "127.0.0.1"]):
            args = sr.parse_args()
        self.assertEqual(args.output, "results")

    def test_output_defaults_to_cwd_for_nxc_mode(self):
        with mock.patch.object(sys, "argv", ["scanrunner", "-i", "127.0.0.1", "-nxc", "smb"]):
            args = sr.parse_args()
        self.assertEqual(args.output, ".")

    def test_explicit_output_overrides_nxc_default(self):
        with mock.patch.object(sys, "argv",
                               ["scanrunner", "-i", "127.0.0.1", "-nxc", "smb", "-o", "myresults"]):
            args = sr.parse_args()
        self.assertEqual(args.output, "myresults")

    def test_split_size_flag_parses(self):
        with mock.patch.object(sys, "argv",
                               ["scanrunner", "-f", "targets.txt", "--split-size", "50"]):
            args = sr.parse_args()
        self.assertEqual(args.split_size, 50)
        self.assertIsNone(args.split)

    def test_split_and_split_size_are_mutually_exclusive(self):
        result = self.run_cli("-f", "targets.txt", "--split", "2", "--split-size", "5")
        self.assertEqual(result.returncode, 2)
        self.assertIn("only one of --split or --split-size", result.stderr)

    def test_split_size_help_routes_to_split_topic(self):
        result = self.run_cli("--split-size", "-h")
        self.assertEqual(result.returncode, 0)
        self.assertIn("Target splitting help", result.stdout)


class AuditTrailTests(unittest.TestCase):
    def test_read_logged_ips_deduplicates(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write("2026-01-01 00:00:00 | 10.0.0.1\n"
                     "2026-01-01 00:00:01 | 10.0.0.1\n"
                     "2026-01-01 00:00:02 | 10.0.0.2\n")
            name = fh.name
        try:
            self.assertEqual(sr.read_logged_ips(name), {"10.0.0.1", "10.0.0.2"})
        finally:
            os.unlink(name)

    def test_read_logged_ips_missing_file_returns_empty_set(self):
        self.assertEqual(sr.read_logged_ips(os.path.join(tempfile.gettempdir(), "no-such-file.txt")),
                         set())

    def test_print_summary_flags_unaccounted_targets(self):
        with tempfile.TemporaryDirectory() as tmp:
            completed, skipped, rescanned, not_ping, failed = (
                os.path.join(tmp, name) for name in
                ("completed.txt", "skipped.txt", "rescanned.txt", "not-pingip.txt", "failed.txt")
            )
            sr.log_to_file(completed, "10.0.0.1")
            with mock.patch("builtins.print"):
                sr.print_summary(["10.0.0.1", "10.0.0.2"], completed, skipped, rescanned,
                                 not_ping, failed, tmp)
            unaccounted_path = os.path.join(tmp, "unaccounted.txt")
            self.assertTrue(os.path.exists(unaccounted_path))
            with open(unaccounted_path, encoding="utf-8") as f:
                self.assertEqual(f.read().strip(), "10.0.0.2")

    def test_print_summary_writes_no_unaccounted_file_when_all_accounted(self):
        with tempfile.TemporaryDirectory() as tmp:
            completed, skipped, rescanned, not_ping, failed = (
                os.path.join(tmp, name) for name in
                ("completed.txt", "skipped.txt", "rescanned.txt", "not-pingip.txt", "failed.txt")
            )
            sr.log_to_file(completed, "10.0.0.1")
            with mock.patch("builtins.print"):
                sr.print_summary(["10.0.0.1"], completed, skipped, rescanned,
                                 not_ping, failed, tmp)
            self.assertFalse(os.path.exists(os.path.join(tmp, "unaccounted.txt")))


def _tab_args(**overrides):
    base = dict(no_auto_tabs=False, yes=False, parallel=1, nmap_extra=["-sV"],
                retries=0, skip_ping=False, skip_no_ping=False, no_color=False,
                scope_file=None, metadata_csv=None, html_report=False)
    base.update(overrides)
    return types.SimpleNamespace(**base)


class TerminalTabTests(unittest.TestCase):
    def test_skips_when_not_a_tty(self):
        with mock.patch.object(sys.stdin, "isatty", return_value=False):
            result = sr.offer_terminal_tabs(_tab_args(), [f"10.0.0.{i}" for i in range(30)], "out")
        self.assertFalse(result)

    def test_skips_when_yes_flag_set(self):
        with mock.patch.object(sys.stdin, "isatty", return_value=True):
            result = sr.offer_terminal_tabs(_tab_args(yes=True), [f"10.0.0.{i}" for i in range(30)], "out")
        self.assertFalse(result)

    def test_skips_when_parallel_already_requested(self):
        with mock.patch.object(sys.stdin, "isatty", return_value=True):
            result = sr.offer_terminal_tabs(_tab_args(parallel=4), [f"10.0.0.{i}" for i in range(30)], "out")
        self.assertFalse(result)

    def test_skips_below_threshold(self):
        small_list = [f"10.0.0.{i}" for i in range(5)]
        with mock.patch.object(sys.stdin, "isatty", return_value=True):
            result = sr.offer_terminal_tabs(_tab_args(), small_list, "out")
        self.assertFalse(result)

    def test_declines_on_empty_answer(self):
        pending = [f"10.0.0.{i}" for i in range(30)]
        with mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(sr, "safe_input", return_value=""):
            result = sr.offer_terminal_tabs(_tab_args(), pending, "out")
        self.assertFalse(result)

    def test_launches_tabs_and_writes_manifest(self):
        pending = [f"10.0.0.{i}" for i in range(30)]
        with tempfile.TemporaryDirectory() as tmp:
            output_dir = os.path.join(tmp, "out")
            os.makedirs(output_dir)
            env = {k: v for k, v in os.environ.items() if k != "SCANRUNNER_BACKGROUND_TABS"}
            with mock.patch.dict(os.environ, env, clear=True), \
                 mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch.object(sr, "safe_input", return_value="3"), \
                 mock.patch.object(sr, "_spawn_windows_terminal", return_value=True) as win_spawn, \
                 mock.patch.object(sr, "_spawn_macos_terminal", return_value=True) as mac_spawn, \
                 mock.patch.object(sr, "_spawn_linux_terminal", return_value=True) as linux_spawn:
                result = sr.offer_terminal_tabs(_tab_args(), pending, output_dir)

            self.assertTrue(result)
            spawn_calls = win_spawn.call_count + mac_spawn.call_count + linux_spawn.call_count
            self.assertEqual(spawn_calls, 3)

            manifest_path = os.path.join(output_dir, "tab-manifest.txt")
            self.assertTrue(os.path.exists(manifest_path))
            with open(manifest_path, encoding="utf-8") as f:
                manifest_lines = [line for line in f.read().splitlines() if line]
            self.assertEqual(len(manifest_lines), 3)

            # Every pending target must appear in exactly one tab's target list —
            # this is the invariant that matters: nobody gets dropped or duplicated.
            all_manifest_targets = []
            for line in manifest_lines:
                _, tab_dir, targets_field = line.split("\t")
                all_manifest_targets.extend(targets_field.split(","))
                self.assertTrue(os.path.isdir(tab_dir))
            self.assertEqual(sorted(all_manifest_targets), sorted(pending))

            for index in (1, 2, 3):
                part_file = os.path.join(output_dir, "tabs", f"tab_{index}_targets.txt")
                self.assertTrue(os.path.exists(part_file))

            # Spawned command must force --yes/--no-auto-tabs, and every tab
            # must write directly into the single shared output_dir so scan
            # reports all land in one place instead of fragmenting into
            # per-tab subfolders.
            spawned_mock = next(m for m in (win_spawn, mac_spawn, linux_spawn) if m.call_count)
            command = spawned_mock.call_args_list[0][0][0]
            self.assertIn("--yes", command)
            self.assertIn("--no-auto-tabs", command)
            output_dirs_used = {command_call[0][0][command_call[0][0].index("-o") + 1]
                                for command_call in spawned_mock.call_args_list}
            self.assertEqual(output_dirs_used, {output_dir})

    def test_falls_back_to_background_when_no_terminal_available(self):
        pending = [f"10.0.0.{i}" for i in range(30)]
        with tempfile.TemporaryDirectory() as tmp:
            output_dir = os.path.join(tmp, "out")
            os.makedirs(output_dir)
            with mock.patch.object(sys.stdin, "isatty", return_value=True), \
                 mock.patch.object(sr, "safe_input", return_value="2"), \
                 mock.patch.object(sr, "_spawn_windows_terminal", return_value=False), \
                 mock.patch.object(sr, "_spawn_macos_terminal", return_value=False), \
                 mock.patch.object(sr, "_spawn_linux_terminal", return_value=False), \
                 mock.patch.object(sr, "_spawn_background") as background_spawn:
                result = sr.offer_terminal_tabs(_tab_args(), pending, output_dir)
            self.assertTrue(result)
            self.assertEqual(background_spawn.call_count, 2)


    def test_linux_tab_closes_after_clean_scan_and_holds_on_error(self):
        process = mock.Mock()
        process.wait.side_effect = subprocess.TimeoutExpired("x", 0.5)
        with mock.patch.dict(os.environ, {"DISPLAY": ":0"}, clear=True), \
             mock.patch.object(sr.shutil, "which",
                               side_effect=lambda name: "/usr/bin/xterm" if name == "xterm" else None), \
             mock.patch.object(sr.subprocess, "Popen", return_value=process) as popen:
            self.assertTrue(sr._spawn_linux_terminal(["scanrunner", "-f", "t 1.txt"], "tab 1/2", "/w"))
        argv = popen.call_args[0][0]
        self.assertEqual(argv[:4], ["/usr/bin/xterm", "-T", "tab 1/2", "-e"])
        self.assertEqual(argv[4:6], ["sh", "-c"])
        self.assertTrue(argv[6].startswith('"$@" || '))
        self.assertIn("read", argv[6])
        self.assertEqual(argv[-3:], ["scanrunner", "-f", "t 1.txt"])

    @unittest.skipUnless(shutil.which("sh"), "needs a POSIX sh")
    def test_tab_wrapper_only_waits_when_the_scan_fails(self):
        wrapper = '"$@" || ' + sr._TAB_FAILED
        ok = subprocess.run(["sh", "-c", wrapper, "tab", "sh", "-c", "exit 0"],
                            input="", capture_output=True, text=True, timeout=10)
        self.assertNotIn("Press Enter", ok.stdout)
        failed = subprocess.run(["sh", "-c", wrapper, "tab", "sh", "-c", "exit 3"],
                                input="\n", capture_output=True, text=True, timeout=10)
        self.assertIn("stopped with an error", failed.stdout)

    def test_dash_e_string_terminals_get_a_script_not_a_quoted_string(self):
        # qterminal splits "-e STRING" itself and breaks quoting such as "it's".
        process = mock.Mock()
        process.wait.side_effect = subprocess.TimeoutExpired("x", 0.5)
        with mock.patch.dict(os.environ, {"DISPLAY": ":0"}, clear=True), \
             mock.patch.object(sr.shutil, "which", side_effect=lambda name: (
                 "/usr/bin/x-terminal-emulator" if name == "x-terminal-emulator" else None)), \
             mock.patch.object(sr.subprocess, "Popen", return_value=process) as popen:
            self.assertTrue(sr._spawn_linux_terminal(
                ["scanrunner", "--script-args", "ua='a b'"], "tab", "/w"))
        argv = popen.call_args[0][0]
        self.assertEqual(argv[:2], ["/usr/bin/x-terminal-emulator", "-e"])
        script = shlex.split(argv[2])[1]
        try:
            with open(script, encoding="utf-8") as f:
                lines = f.read().splitlines()
        finally:
            os.remove(script)
        command, _, on_error = lines[1].partition(" || ")
        self.assertEqual(shlex.split(command), ["scanrunner", "--script-args", "ua='a b'"])
        self.assertIn("read _", on_error)


    def test_macos_tab_command_survives_applescript_quoting(self):
        command = ["scanrunner", "--script-args", 'ua="x y"', "a\\b", "it's"]
        with mock.patch.object(sr.subprocess, "Popen") as popen:
            self.assertTrue(sr._spawn_macos_terminal(command, "tab", "/w d"))
        script = popen.call_args[0][0][2]
        prefix = 'tell application "Terminal" to do script "'
        self.assertTrue(script.startswith(prefix) and script.endswith('"'))
        # Decode the AppleScript string literal: \\ -> \ and \" -> "
        literal, decoded, i = script[len(prefix):-1], "", 0
        while i < len(literal):
            if literal[i] == "\\":
                i += 1
            else:
                self.assertNotEqual(literal[i], '"', "unescaped quote ends the string")
            decoded += literal[i]
            i += 1
        self.assertEqual(shlex.split(decoded), ["cd", "/w d", "&&", *command, "&&", "exit"])


    def test_windows_terminal_semicolons_stay_in_the_argument(self):
        with mock.patch.object(sr.shutil, "which", return_value="wt.exe"), \
             mock.patch.object(sr.subprocess, "Popen") as popen:
            self.assertTrue(sr._spawn_windows_terminal(
                ["py", "--script-args", "a=1;b=2"], "tab", "C:\\w"))
        argv = popen.call_args[0][0]
        self.assertEqual(argv[argv.index("--") + 1:], ["py", "--script-args", "a=1\\;b=2"])


class NxcParsingTests(unittest.TestCase):
    def test_parse_smb_output(self):
        output = "SMB 10.10.10.10 445 DC01 [*] Windows Server 2022 Build 20348 x64 (name:DC01) (domain:LAB) (signing:True) (SMBv1:False)"
        row = sr.parse_nxc_output(output, ["10.10.10.10"])[0]
        self.assertEqual(row["hostname"], "DC01")
        self.assertEqual(row["smbv1"], "False")
        self.assertEqual(row["smb_signing"], "True")
        self.assertIn("Windows Server 2022", row["os"])


class CommandTests(unittest.TestCase):
    def test_nmap_command_preserves_quoted_argument_token(self):
        cmd = sr._build_nmap_command("10.0.0.1", "/tmp/a.txt",
                                     ["--script-args", "user=admin pass=test"])
        self.assertIn("user=admin pass=test", cmd)
        self.assertEqual(cmd[-2:], ["--", "10.0.0.1"])


INSTALL = Path(__file__).resolve().parents[1] / "install.py"
install_spec = importlib.util.spec_from_file_location("scanrunner_install", INSTALL)
installer = importlib.util.module_from_spec(install_spec)
install_spec.loader.exec_module(installer)


class PowerShellCompletionInstallTests(unittest.TestCase):
    """Completion must go in the profile PowerShell 5.1 really loads (OneDrive Documents)."""

    def test_uses_the_profile_powershell_reports(self):
        reported = r"C:\Users\u\OneDrive - Org\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1"
        ran = subprocess.CompletedProcess([], 0, stdout=reported + "\r\nUndefined\r\n")
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(installer.Path, "home", return_value=Path(tmp)), \
                mock.patch.object(installer.shutil, "which",
                                  side_effect=lambda exe: "powershell.exe" if exe == "powershell" else None), \
                mock.patch.object(installer.subprocess, "run", return_value=ran), \
                mock.patch.object(installer, "replace_managed_block") as write_profile, \
                mock.patch.object(installer, "warn") as warn, \
                mock.patch.object(installer, "success"):
            installer.install_completion("powershell", "windows")
        self.assertEqual([call.args[0] for call in write_profile.call_args_list], [Path(reported)])
        self.assertIn("Set-ExecutionPolicy", warn.call_args.args[0])   # Undefined = Restricted

    def test_installer_completes_every_scanrunner_option(self):
        import re
        source = SCRIPT.read_text(encoding="utf-8")
        declared = {name for pair in re.findall(
            r'add_argument\(\s*"(--?[\w-]+)"(?:\s*,\s*"(--?[\w-]+)")?', source) for name in pair if name}
        self.assertEqual(declared - set(installer.OPTIONS), set())


class CompletionShellTests(unittest.TestCase):
    """Kali terminals run zsh even when $SHELL (login or sudo) says bash."""

    def test_auto_installs_for_every_installed_shell(self):
        with mock.patch.dict(installer.os.environ, {"SHELL": "/bin/bash"}), \
             mock.patch.object(installer.shutil, "which",
                               side_effect=lambda name: f"/usr/bin/{name}" if name in {"bash", "zsh"} else None):
            self.assertEqual(installer.completion_shells("linux", "auto"), ["bash", "zsh"])

    def test_explicit_shell_is_the_only_one(self):
        self.assertEqual(installer.completion_shells("linux", "zsh"), ["zsh"])
        self.assertEqual(installer.completion_shells("windows", "auto"), ["powershell"])

    def test_bash_completes_after_the_last_comma(self):
        script = installer.bash_completion()
        self.assertIn('compgen -P "$done"', script)
        self.assertIn("_values -s ,", installer.zsh_completion())


class EngineInstallTests(unittest.TestCase):
    """install.py --engines: one apt/brew call per missing engine, never for installed ones."""

    def install(self, system, present, available, installs_ok=True, root=False):
        installed = set(present)
        calls = []

        def which(name):
            return f"/usr/bin/{name}" if name in installed or name in available else None

        def run(command, check=False):
            calls.append(command)
            name = command[-1]
            if installs_ok and name in installer.ENGINES:
                installed.add(name)
            return subprocess.CompletedProcess(command, 0 if installs_ok else 100)

        with mock.patch.object(installer.shutil, "which", side_effect=which), \
                mock.patch.object(installer.subprocess, "run", side_effect=run), \
                mock.patch.object(installer.os, "geteuid", create=True, return_value=0 if root else 1000), \
                mock.patch.object(installer, "info"), mock.patch.object(installer, "success"), \
                mock.patch.object(installer, "warn") as warn, \
                mock.patch("builtins.print") as printed:
            installer.install_engines(system, list(installer.ENGINES))
        return calls, warn, printed

    def test_apt_installs_only_missing_engines_with_sudo(self):
        calls, warn, _ = self.install("linux", present={"naabu"}, available={"apt-get"})
        self.assertEqual(calls, [["sudo", "apt-get", "update"],
                                 ["sudo", "apt-get", "install", "-y", "rustscan"],
                                 ["sudo", "apt-get", "install", "-y", "masscan"]])
        warn.assert_not_called()

    def test_root_needs_no_sudo_and_brew_is_used_on_macos(self):
        calls, _, _ = self.install("linux", present=set(), available={"apt-get"}, root=True)
        self.assertEqual(calls[1], ["apt-get", "install", "-y", "rustscan"])
        calls, _, _ = self.install("macos", present=set(), available={"brew"})
        self.assertEqual(calls, [["brew", "install", name] for name in installer.ENGINES])

    def test_failed_package_gets_another_way_to_install(self):
        _, warn, printed = self.install("linux", present=set(), available={"apt-get"}, installs_ok=False)
        self.assertIn("rustscan, naabu, masscan", warn.call_args.args[0])
        self.assertIn("cargo install rustscan", " ".join(str(c.args) for c in printed.call_args_list))

    def test_no_package_manager_only_prints_instructions(self):
        calls, warn, _ = self.install("windows", present=set(), available=set())
        self.assertEqual(calls, [])
        self.assertIn("Install these yourself", warn.call_args.args[0])

    def test_engine_list_option(self):
        self.assertEqual(installer.engine_list("all"), installer.ENGINES)
        self.assertEqual(installer.engine_list("masscan, rustscan"), ["masscan", "rustscan"])
        with self.assertRaises(installer.argparse.ArgumentTypeError):
            installer.engine_list("nmap")


class WindowsPingTests(unittest.TestCase):
    """Windows ping exits 0 on 'Destination ... unreachable'; only replies count."""

    def ping(self, output, code=0):
        result = subprocess.CompletedProcess([], code, stdout=output)
        with mock.patch.object(sr.sys, "platform", "win32"), \
                mock.patch.object(sr, "tool_path", return_value="ping"), \
                mock.patch.object(sr.subprocess, "run", return_value=result):
            return sr.ping_host("192.168.89.250")

    def test_unreachable_reply_is_not_alive(self):
        self.assertFalse(self.ping(
            "Request timed out.\r\n"
            "Reply from 139.167.50.145: Destination net unreachable.\r\n"
            "    Packets: Sent = 2, Received = 1, Lost = 1 (50% loss),\r\n"))
        self.assertFalse(self.ping(
            "Reply from 192.168.89.1: Destination host unreachable.\r\n"
            "Reply from 192.168.89.1: Destination host unreachable.\r\n"))

    def test_echo_replies_are_alive(self):
        self.assertTrue(self.ping("Reply from 192.168.89.129: bytes=32 time<1ms TTL=64\r\n"))
        self.assertTrue(self.ping("Reply from ::1: time<1ms \r\n"))          # IPv6: no TTL

    def test_failed_exit_code_is_not_alive(self):
        self.assertFalse(self.ping("Reply from 10.0.0.1: bytes=32 time=3ms TTL=64\r\n", code=1))


class WindowsLiveKeyTests(unittest.TestCase):
    """Space/Ctrl+X through msvcrt, simulated so it runs on every OS."""

    def run_with_keys(self, *keys):
        pending = list(keys)
        fake_msvcrt = types.SimpleNamespace(kbhit=lambda: bool(pending),
                                            getwch=lambda: pending.pop(0))
        slow_nmap = [sys.executable, "-c",
                     "import time; print('Starting Nmap', flush=True); time.sleep(30)"]
        with mock.patch.object(sr, "msvcrt", fake_msvcrt), \
                mock.patch.object(sr, "RAW_MODE_SUPPORTED", False), \
                mock.patch.object(sr, "LIVE_KEYS_SUPPORTED", True), \
                mock.patch.object(sr, "_build_nmap_command", return_value=slow_nmap), \
                mock.patch.object(sr.sys.stdin, "isatty", return_value=True), \
                mock.patch.object(sr.sys.stdout, "write"):
            return sr.run_nmap_scan("10.0.0.1", "unused.nmap", [])

    def test_ctrl_x_skips_host(self):
        self.assertEqual(self.run_with_keys("\xe0", "H", " ", "\x18"), "SKIPPED")

    def test_ctrl_c_key_aborts(self):
        with self.assertRaises(KeyboardInterrupt):
            self.run_with_keys("\x03")


if __name__ == "__main__":
    unittest.main()
