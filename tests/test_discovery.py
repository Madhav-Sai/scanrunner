"""Tests for the port discovery engines (--rustscan / --naabu / --masscan).

End-to-end tests add fake rustscan/naabu/masscan executables next to the fake
nmap from test_workflow, so nothing touches the network.
"""
import json
import os
import shutil
import sys
import unittest
from pathlib import Path
from unittest import mock

from test_workflow import EndToEndBase, parse, sr


class PortSpecTests(unittest.TestCase):
    def test_port_specs_are_merged_ranges(self):
        self.assertEqual(sr.parse_port_ranges("80,22,21-23,T:443"), [(21, 23), (80, 80), (443, 443)])
        self.assertEqual(sr.parse_port_ranges("-"), [(1, 65535)])
        self.assertEqual(sr.parse_port_ranges("-1024"), [(1, 1024)])
        self.assertEqual(sr.parse_port_ranges("60000-"), [(60000, 65535)])

    def test_unscannable_specs_are_refused(self):
        for spec in ("U:53", "http", "70000", "90-80", ""):
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                sr.parse_port_ranges(spec)

    def test_port_option_is_split_out_in_both_forms(self):
        self.assertEqual(sr.split_port_option(["-sV", "-p", "22,80", "-Pn"]), ("22,80", ["-sV", "-Pn"]))
        self.assertEqual(sr.split_port_option(["-p-", "-sC"]), ("-", ["-sC"]))
        self.assertEqual(sr.split_port_option(["-Pn", "-sV"]), (None, ["-Pn", "-sV"]))


class ParserTests(unittest.TestCase):
    def test_rustscan_greppable_output(self):
        text = "Open 10.0.0.1:22\n10.0.0.1 -> [22,80]\n10.0.0.2 -> [443]\nnoise\n"
        self.assertEqual(sr._parse_rustscan(text), {"10.0.0.1": {22, 80}, "10.0.0.2": {443}})

    def test_naabu_silent_output_including_ipv6(self):
        text = "10.0.0.1:22\n10.0.0.1:80\n[fe80::1]:443\n"
        self.assertEqual(sr._parse_naabu(text), {"10.0.0.1": {22, 80}, "fe80::1": {443}})

    def test_masscan_list_output(self):
        text = "#masscan\nopen tcp 80 10.0.0.1 1700000000\nopen tcp 22 10.0.0.1 1700000001\n# end\n"
        self.assertEqual(sr._parse_masscan(text), {"10.0.0.1": {22, 80}})


class PlanTests(unittest.TestCase):
    def test_network_hosts_honour_nmap_exclusions(self):
        hosts = sr.discovery_hosts("10.0.0.0/29", ["--exclude", "10.0.0.2,10.0.0.4/31"])
        self.assertEqual(hosts, ["10.0.0.1", "10.0.0.3", "10.0.0.6"])
        self.assertEqual(sr.discovery_hosts("10.0.0.5-7", []), ["10.0.0.5", "10.0.0.6", "10.0.0.7"])
        self.assertIsNone(sr.discovery_hosts("10.0.0.5", []))
        with self.assertRaises(ValueError):
            sr.discovery_hosts("10.0.0.0/8", [])

    def test_no_open_ports_becomes_a_host_discovery_run(self):
        kept = sr._host_discovery_args(["-sV", "-sC", "-T4", "--script", "vuln", "-Pn",
                                        "--host-timeout", "15m", "-p", "1-100"])
        self.assertEqual(kept, ["-sn", "-T4", "-Pn", "--host-timeout", "15m"])

    def test_user_discovery_args_replace_defaults(self):
        discovery = sr.Discovery("rustscan", ["-b", "500"], [(1, 1000)], "unused")
        command = discovery.command("10.0.0.1", "unused.out")
        self.assertEqual(command[1:6], ["-a", "10.0.0.1", "-g", "-r", "1-1000"])
        self.assertEqual(command.count("-b"), 1)
        self.assertEqual(command[-2:], ["-b", "500"])
        self.assertIn("--no-config", command)


class OptionTests(unittest.TestCase):
    def test_engines_are_exclusive_and_validated(self):
        self.assertEqual(parse("-i", "10.0.0.1", "--rustscan", "-sV").engine, "rustscan")
        self.assertEqual(parse("-i", "10.0.0.1", "--nmap", "-sV").engine, "nmap")
        self.assertIsNone(parse("-i", "10.0.0.1", "-sV").engine)
        args = parse("-i", "10.0.0.1", "--naabu", "--discovery-args", "-rate 500 -Pn")
        self.assertEqual(args.discovery_extra, ["-rate", "500", "-Pn"])
        self.assertNotIn("--naabu", args.nmap_extra)
        for argv in (["--rustscan", "--naabu"], ["--rustscan", "--top-ports", "100"],
                     ["--rustscan", "-sU"], ["--rustscan", "-p", "U:53"],
                     ["--discovery-args", "-b 1"], ["--rustscan", "--template", "quick"],
                     ["--rustscan", "-nxc", "smb"]):
            with self.subTest(argv=argv), self.assertRaises(SystemExit):
                with mock.patch("sys.stderr"):
                    parse("-i", "10.0.0.1", *argv)

    def test_tabs_carry_the_engine(self):
        args = parse("-f", "t.txt", "--rustscan", "--discovery-args", "-b 1000", "-sV")
        command = sr._build_tab_command(args)
        self.assertIn("--rustscan", command)
        self.assertEqual(command[command.index("--discovery-args") + 1], "-b 1000")


FAKE_DISCOVERY = r'''#!{python}
"""Fake {name}: open ports per host come from $FAKE_DISCOVERY_PORTS (JSON)."""
import json, os, sys, time
argv = sys.argv[1:]
# One file per call (time + pid): parallel runs can share a timestamp on Windows.
with open(os.path.join(os.environ["FAKE_DISCOVERY_LOG"], "%020d-%d.json" % (time.time_ns(), os.getpid())), "w") as f:
    f.write(json.dumps(["{name}"] + argv))
if os.environ.get("FAKE_DISCOVERY_EXIT"):
    print("error: unexpected argument '--bogus' found")
    sys.exit(int(os.environ["FAKE_DISCOVERY_EXIT"]))
ports = json.loads(os.environ.get("FAKE_DISCOVERY_PORTS", "{{}}"))
name = "{name}"
if name == "rustscan":
    target = argv[argv.index("-a") + 1]
elif name == "naabu":
    target = argv[argv.index("-list") + 1] if "-list" in argv else argv[argv.index("-host") + 1]
else:
    target = argv[argv.index("-iL") + 1] if "-iL" in argv else argv[0]
hosts = open(target).read().split() if os.path.isfile(target) else [target]
lines = []
for host in hosts:
    found = ports.get(host, [])
    if not found:
        continue
    if name == "rustscan":
        lines.append("%s -> [%s]" % (host, ",".join(map(str, found))))
    elif name == "naabu":
        lines += ["%s:%d" % (host, port) for port in found]
    else:
        lines += ["open tcp %d %s 1700000000" % (port, host) for port in found]
if name == "masscan":
    open(argv[argv.index("-oL") + 1], "w").write("#masscan\n" + "".join(l + "\n" for l in lines) + "# end\n")
else:
    print("\n".join(lines))
'''


class DiscoveryEndToEndTests(EndToEndBase):
    def setUp(self):
        super().setUp()
        for name in sr.DISCOVERY_ENGINES:
            source = FAKE_DISCOVERY.format(python=sys.executable, name=name)
            if sys.platform == "win32":
                script = self.bin / f"fake_{name}.py"
                script.write_text(source)
                (self.bin / f"{name}.cmd").write_text(f'@"{sys.executable}" "{script}" %*\r\n', newline="")
            else:
                path = self.bin / name
                path.write_text(source)
                path.chmod(0o755)
            resolved = shutil.which(name, path=self.env["PATH"])
            if not resolved or Path(resolved).resolve().parent != self.bin.resolve():
                self.skipTest(f"fake {name} is not first on PATH ({resolved})")
        self.discovery_log = self.root / "discovery-argv"
        self.discovery_log.mkdir()
        self.env["FAKE_DISCOVERY_LOG"] = str(self.discovery_log)

    def open_ports(self, **by_host):
        self.env["FAKE_DISCOVERY_PORTS"] = json.dumps(by_host)

    def discovery_calls(self):
        return [json.loads(path.read_text()) for path in sorted(self.discovery_log.iterdir())]

    def test_rustscan_ports_narrow_the_nmap_scan(self):
        self.open_ports(**{"10.0.0.1": [80, 22]})
        self.scenarios(**{"10.0.0.1": {"kind": "up", "ports": [[22, "tcp", "ssh", ""], [80, "tcp", "http", ""]]}})
        result = self.run_scan("-i", "10.0.0.1", "--rustscan", "--yes", "--skip-ping", "-sV", "-p", "1-1000")
        self.assertEqual(result.returncode, 0, self.last_output)
        (call,) = self.discovery_calls()
        self.assertEqual(call[call.index("-r") + 1], "1-1000")
        (nmap,) = self.nmap_calls()
        self.assertEqual(nmap[nmap.index("-p") + 1], "22,80")
        self.assertEqual(nmap.count("-p"), 1)
        self.assertIn("-Pn", nmap)
        self.assertIn("-sV", nmap)
        self.assertEqual(self.logged("completed.txt"), {"10.0.0.1"})
        self.assertTrue((self.out / "discovery" / "10.0.0.1.rustscan.txt").exists())
        self.assertIn("rustscan found 2 open TCP port(s)", self.last_output)

    def test_no_open_ports_still_gives_a_real_report(self):
        self.open_ports()
        result = self.run_scan("-i", "10.0.0.1", "--rustscan", "--yes", "--skip-ping", "-sV", "-sC")
        self.assertEqual(result.returncode, 0, self.last_output)
        (call,) = self.discovery_calls()
        self.assertEqual(call[call.index("-r") + 1], "1-65535")
        (nmap,) = self.nmap_calls()
        self.assertIn("-sn", nmap)
        self.assertNotIn("-sV", nmap)
        self.assertNotIn("-p", nmap)
        self.assertEqual(self.logged("completed.txt"), {"10.0.0.1"})
        self.assertIn("No open ports found", self.last_output)

    def test_network_target_scans_only_hosts_with_open_ports(self):
        self.open_ports(**{"10.9.0.2": [22], "10.9.0.5": [80], "10.9.0.4": [443]})
        self.scenarios(**{"10.9.0.2": {"kind": "up", "hosts": [
            {"addr": "10.9.0.2", "ports": [[22, "tcp", "ssh", ""]]},
            {"addr": "10.9.0.5", "ports": [[80, "tcp", "http", ""]]}]}})
        result = self.run_scan("-i", "10.9.0.0/29", "--rustscan", "--yes", "--exclude", "10.9.0.4")
        self.assertEqual(result.returncode, 0, self.last_output)
        (call,) = self.discovery_calls()
        probed = Path(call[call.index("-a") + 1]).read_text().split()
        self.assertNotIn("10.9.0.4", probed)
        self.assertEqual(len(probed), 5)
        (nmap,) = self.nmap_calls()
        self.assertEqual(nmap[nmap.index("--") + 1:], ["10.9.0.2", "10.9.0.5"])
        self.assertEqual(nmap[nmap.index("-p") + 1], "22,80")
        hosts = {row["host"] for row in self.inventory()}
        self.assertEqual(hosts, {"10.9.0.2", "10.9.0.5"})

    def test_engine_usage_error_stops_the_run(self):
        self.env["FAKE_DISCOVERY_EXIT"] = "2"
        result = self.run_scan("-f", self.targets("10.0.0.1", "10.0.0.2"), "--rustscan",
                               "--yes", "--skip-ping")
        self.assertEqual(result.returncode, 0, self.last_output)
        self.assertEqual(len(self.discovery_calls()), 1)
        self.assertEqual(self.nmap_calls(), [])
        self.assertIn("Stopping: rustscan refused to run", self.last_output)
        self.assertEqual((self.out / "unaccounted.txt").read_text().split(), ["10.0.0.2"])

    def test_engine_failure_is_a_failed_scan_that_retries(self):
        self.env["FAKE_DISCOVERY_EXIT"] = "1"
        result = self.run_scan("-i", "10.0.0.1", "--rustscan", "--yes", "--skip-ping", "--retries", "1")
        self.assertEqual(result.returncode, 0, self.last_output)
        self.assertEqual(len(self.discovery_calls()), 2)
        self.assertEqual(self.logged("failed.txt"), {"10.0.0.1"})
        self.assertIn("rustscan exited with status 1", self.last_output)

    def test_naabu_in_parallel_mode(self):
        self.open_ports(**{"10.0.0.1": [22], "10.0.0.2": [8080]})
        result = self.run_scan("-f", self.targets("10.0.0.1", "10.0.0.2"), "--naabu",
                               "--discovery-args", "-rate 300", "--yes", "--parallel", "2", "--skip-ping")
        self.assertEqual(result.returncode, 0, self.last_output)
        calls = self.discovery_calls()
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(call[0] == "naabu" and call[call.index("-p") + 1] == "1-65535"
                            and call[-2:] == ["-rate", "300"] for call in calls))
        ports = sorted(call[call.index("-p") + 1] for call in self.nmap_calls())
        self.assertEqual(ports, ["22", "8080"])
        self.assertEqual(self.logged("completed.txt"), {"10.0.0.1", "10.0.0.2"})

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() != 0, "masscan mode needs root")
    def test_masscan_results_come_from_its_list_file(self):
        self.open_ports(**{"10.0.0.1": [443]})
        result = self.run_scan("-i", "10.0.0.1", "--masscan", "--yes", "--skip-ping")
        self.assertEqual(result.returncode, 0, self.last_output)
        (nmap,) = self.nmap_calls()
        self.assertEqual(nmap[nmap.index("-p") + 1], "443")

    def test_missing_engine_explains_how_to_install(self):
        (self.bin / ("rustscan.cmd" if sys.platform == "win32" else "rustscan")).unlink()
        self.env["PATH"] = str(self.bin)
        result = self.run_scan("-i", "10.0.0.1", "--rustscan", "--yes", "--skip-ping")
        self.assertEqual(result.returncode, 1)
        self.assertIn("rustscan not found", self.last_output)
        self.assertIn("apt install rustscan", self.last_output)


if __name__ == "__main__":
    unittest.main()
