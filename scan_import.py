#!/usr/bin/env python3
"""
scan_import.py — Automation: fast Go port scan -> nmap -sV -> Metasploit

Usage:
    python scan_import.py <target_ip_or_domain> [--full] [--name <workspace>]
    python scan_import.py -iL <file> --name <workspace> [--full]

Targets:
    <target_ip_or_domain>   Single IP or domain (domains are resolved to an IP).
    -iL / --file <file>     File with one IP per line (e.g. from host_discovery).
                            Blank lines and '#' comments are ignored.

Options:
    --full                  Go scanner sweeps all ports 1-65535
                            (default: curated common/AD port set)
    --name / -n <name>      Workspace name.
                            Default: the single target. REQUIRED with -iL.

What it does, per target:
    1. Fast Go port scan -> OPEN ports
    2. nmap -sV ONLY on those ports (lite: -T3 -Pn)
    3. Import the XML into ONE workspace (created or reused)

With -iL, every host in the file goes into the SAME workspace, then RHOSTS is
set (global) to the full list so the next modules have all targets ready.

Requires the Go scanner built as ./portscan (go build -o portscan portscan.go)

Legal note: only against systems you own or have written authorization to test.
"""

import os
import sys
import time
import socket
import ipaddress
import subprocess
import tempfile
import threading

from tqdm import tqdm
from dotenv import load_dotenv
from pymetasploit3.msfrpc import MsfRpcClient


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def resolve_target(target):
    """Accepts an IP or a domain name and returns (label, ip)."""
    try:
        ipaddress.ip_address(target)
        return target, target
    except ValueError:
        pass
    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror:
        sys.exit(f"[!] '{target}' is not a valid IP and could not be resolved.")
    print(f"[*] Resolved {target} -> {ip}")
    return target, ip


def load_targets(args):
    """Returns a list of (label, ip).

    Either a file of IPs via -iL/--file (e.g. the output of host_discovery),
    or a single IP/domain. Mutates `args` (consumes the -iL flag + its value).
    """
    for flag in ("-iL", "--file"):
        if flag in args:
            i = args.index(flag)
            if i + 1 >= len(args):
                sys.exit(f"[!] {flag} needs a file path.\n{USAGE}")
            path = args[i + 1]
            del args[i:i + 2]
            if not os.path.exists(path):
                sys.exit(f"[!] Target file not found: {path}")
            with open(path) as f:
                ips = [l.strip() for l in f
                       if l.strip() and not l.strip().startswith("#")]
            if not ips:
                sys.exit(f"[!] No targets found in {path}")
            print(f"[*] Loaded {len(ips)} target(s) from {path}")
            return [(ip, ip) for ip in ips]

    # No -iL -> single target
    if len(args) != 1:
        sys.exit(USAGE)
    return [resolve_target(args[0])]


def fast_port_scan(target, full=False):
    """Runs the Go port scanner and returns the open ports as a string."""
    script_dir = os.path.dirname(os.path.abspath(__file__))
    binary = os.path.join(script_dir, "portscan")

    if not os.path.exists(binary):
        sys.exit("[!] portscan binary not found. Build it first:\n"
                 "    go build -o portscan portscan.go")

    cmd = [binary, target]
    if full:
        cmd += ["1", "65535"]

    mode = "full 1-65535" if full else "curated common/AD ports"
    print(f"[*] Fast port scan on {target} ({mode}) ...")
    if full:
        print("    (fast profile: ~30-150s depending on network)")

    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, text=True, check=True)
    except subprocess.CalledProcessError as e:
        print(f"[!] Port scan failed on {target} (exit {e.returncode}).")
        return None
    except KeyboardInterrupt:
        sys.exit("\n[!] Interrupted during port scan.")

    ports = proc.stdout.strip()
    if not ports:
        return None

    print(f"[+] Open ports: {ports}")
    return ports


def run_nmap(target, xml_path, ports=None):
    """Runs nmap service detection with a live spinner."""
    nmap_cmd = ["nmap", "-sV", "-T3", "-Pn", "--version-intensity", "5"]
    if ports:
        nmap_cmd += ["-p", ports]
    nmap_cmd += ["-oX", xml_path, target]

    scope = f"ports {ports}" if ports else "default ports"
    print(f"[*] Running nmap -sV against {target} ({scope}) ...")

    result = {}

    def worker():
        try:
            result["proc"] = subprocess.run(
                nmap_cmd, check=True, capture_output=True, text=True,
            )
        except Exception as e:  # noqa: BLE001
            result["error"] = e

    t = threading.Thread(target=worker, daemon=True)
    t.start()

    width = 30
    pos = 0
    direction = 1
    try:
        with tqdm(total=width, desc="    nmap scanning",
                  bar_format="{desc} [{elapsed}] |{bar}|",
                  leave=False) as bar:
            while t.is_alive():
                time.sleep(0.2)
                pos += direction
                if pos >= width or pos <= 0:
                    direction *= -1
                bar.n = pos
                bar.refresh()
    except KeyboardInterrupt:
        sys.exit("\n[!] Interrupted during nmap scan.")

    t.join()

    err = result.get("error")
    if isinstance(err, FileNotFoundError):
        sys.exit("[!] nmap not found. Install it: sudo apt install nmap")
    if isinstance(err, subprocess.CalledProcessError):
        sys.exit(f"[!] nmap failed:\n{err.stderr}")
    if err is not None:
        sys.exit(f"[!] nmap error: {err}")

    print("[+] nmap finished.")


def connect_msf():
    """Connects to the RPC API, reading credentials from .env."""
    load_dotenv()
    try:
        client = MsfRpcClient(
            os.getenv("MSF_RPC_PASS"),
            server=os.getenv("MSF_RPC_HOST", "127.0.0.1"),
            port=int(os.getenv("MSF_RPC_PORT", "55552")),
            ssl=os.getenv("MSF_RPC_SSL", "true").lower() == "true",
        )
        return client
    except Exception as e:
        sys.exit(f"[!] Failed to connect to the RPC API: {e}\n"
                 f"    Is msgrpc running? (load msgrpc in msfconsole)")


def ensure_workspace(client, name):
    """Creates the workspace if it doesn't exist, then switches to it."""
    existing = client.call("db.workspaces", [])
    names = [w["name"] for w in existing.get("workspaces", [])]

    if name in names:
        print(f"[*] Workspace '{name}' already exists — reusing it.")
    else:
        client.call("db.add_workspace", [name])
        print(f"[+] Created workspace '{name}'.")

    client.call("db.set_workspace", [name])


def import_scan(client, name, xml_path):
    """Reads the XML and imports it into the given workspace."""
    with open(xml_path, "r") as f:
        xml_data = f.read()
    client.call("db.import_data", [{"workspace": name, "data": xml_data}])
    print("[+] Scan imported into the database.")


def set_rhosts(client, ips):
    """Sets RHOSTS global = all scanned IPs (space-separated)."""
    value = " ".join(ips)
    client.call("core.setg", ["RHOSTS", value])
    print(f"[+] RHOSTS = {value} (global).")


def summarize(client, name):
    """Prints a short summary: hosts and open services."""
    hosts = client.call("db.hosts", [{"workspace": name}])
    services = client.call("db.services", [{"workspace": name}])

    print("\n===== Summary =====")
    print(f"Workspace: {name}")

    host_list = hosts.get("hosts", [])
    print(f"Hosts: {len(host_list)}")
    for h in host_list:
        addr = h.get("address", "?")
        os_name = h.get("os_name", "unknown")
        print(f"  - {addr}  ({os_name})")

    svc_list = services.get("services", [])
    print(f"Open services: {len(svc_list)}")
    for s in svc_list:
        host = s.get("host", "?")
        port = s.get("port", "?")
        proto = s.get("proto", "")
        sname = s.get("name", "")
        info = s.get("info", "")
        print(f"  - {host}  {port}/{proto}  {sname}  {info}".rstrip())
    print("===================\n")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

USAGE = ("Usage:\n"
         "  python scan_import.py <target_ip_or_domain> [--full] [--name <workspace>]\n"
         "  python scan_import.py -iL <file> --name <workspace> [--full]")


def raise_fd_limit():
    """Raise this process's soft open-file limit up to its hard max, so the Go
    scanner (launched as a child) inherits enough file descriptors for high
    worker counts. Raising the soft limit up to the hard limit needs no root.
    Returns the resulting soft limit, or None if it could not be changed."""
    try:
        import resource
    except ImportError:
        return None  # non-Unix; nothing to do
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        target = hard
        if hard == resource.RLIM_INFINITY:
            # Hard is unlimited; aim high but finite (kernel fs.nr_open ceiling).
            try:
                with open("/proc/sys/fs/nr_open") as f:
                    target = int(f.read().strip())
            except Exception:
                target = 1048576
        if soft == resource.RLIM_INFINITY or (target != resource.RLIM_INFINITY and soft < target):
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
            soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
        return soft
    except (ValueError, OSError):
        try:
            return resource.getrlimit(resource.RLIMIT_NOFILE)[0]
        except Exception:
            return None


def main():
    args = sys.argv[1:]
    if not args:
        sys.exit(USAGE)

    # Raise the fd limit so the Go scanner (child) has headroom for its workers.
    fd = raise_fd_limit()
    if fd:
        print(f"[*] fd soft limit -> {fd} (inherited by portscan).")

    # --full
    full = "--full" in args
    args = [a for a in args if a != "--full"]

    # --name / -n
    ws_name = None
    for flag in ("--name", "-n"):
        if flag in args:
            i = args.index(flag)
            if i + 1 >= len(args):
                sys.exit(f"[!] {flag} needs a value.\n{USAGE}")
            ws_name = args[i + 1]
            del args[i:i + 2]
            break

    # targets: -iL file  OR  single target  (consumes -iL from args)
    targets = load_targets(args)

    # multi-target -> one workspace, --name required
    if len(targets) > 1 and not ws_name:
        sys.exit("[!] Multiple targets (-iL) need --name <workspace>")
    workspace = ws_name if ws_name else targets[0][0]

    client = connect_msf()
    ensure_workspace(client, workspace)

    scanned_ips = []
    total = len(targets)
    for idx, (label, ip) in enumerate(targets, 1):
        print(f"\n========== [{idx}/{total}] {label} ({ip}) ==========")

        ports = fast_port_scan(ip, full=full)
        if ports is None:
            print(f"[-] {ip}: no open ports — skipping.")
            continue

        with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as tmp:
            xml_path = tmp.name
        try:
            run_nmap(ip, xml_path, ports=ports)
            import_scan(client, workspace, xml_path)
            scanned_ips.append(ip)
        finally:
            if os.path.exists(xml_path):
                os.remove(xml_path)

    if scanned_ips:
        set_rhosts(client, scanned_ips)
    summarize(client, workspace)
    print(f"[\u2713] Done. Workspace '{workspace}', "
          f"{len(scanned_ips)}/{total} host(s) imported.")


if __name__ == "__main__":
    main() 
