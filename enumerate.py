#!/usr/bin/env python3
"""
enumerate.py — Auxiliary-based service enumeration.

Reads the services of a Metasploit workspace, and for each one runs the mapped
enumeration auxiliary modules (read-only scanners, no brute-force). The clean
output of each module is stored in our SQLite database (db.py).

Usage:
    python3 enumerate.py <workspace>              # run enumeration
    python3 enumerate.py <workspace> --dry-run    # just show what WOULD run

Requires: scan_import.py run first (so the workspace has services),
          and the msgrpc server running.

Legal note: only against systems you own or have written authorization to test.
"""

import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import yaml
from dotenv import load_dotenv
from pymetasploit3.msfrpc import MsfRpcClient

import db  # our storage layer


# ---------------------------------------------------------------------------
# Module map is loaded from enum_modules.yaml (data, not code) so you can edit
# which auxiliaries run without touching this script.
# ---------------------------------------------------------------------------
CONFIG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "enum_modules.yaml")


def _normalize_module(entry):
    """Normalize a YAML module entry to {'module': str, 'options': {str: str}}.

    Accepts either a bare string ('scanner/smb/smb_version') or a dict with a
    'module' key and optional 'options', e.g.:
        {'module': 'gather/ldap_query', 'options': {'ACTION': 'ENUM_ACCOUNTS'}}
    Returns None for junk entries.
    """
    if isinstance(entry, str):
        name = entry.strip()
        return {"module": name, "options": {}} if name else None
    if isinstance(entry, dict):
        name = entry.get("module")
        if not isinstance(name, str) or not name.strip():
            return None
        opts = entry.get("options") or {}
        if not isinstance(opts, dict):
            opts = {}
        # msfconsole takes string values; coerce everything.
        opts = {str(k): str(v) for k, v in opts.items()}
        return {"module": name.strip(), "options": opts}
    return None


def load_config():
    """Loads the service -> modules map from the YAML file.

    Returns:
        enum_modules: {service: [{'module': str, 'options': {...}}, ...]}
        no_rport:     set of services whose modules reject RPORT
    """
    try:
        with open(CONFIG_FILE) as f:
            cfg = yaml.safe_load(f) or {}
    except FileNotFoundError:
        sys.exit(f"[!] Config not found: {CONFIG_FILE}")
    except yaml.YAMLError as e:
        sys.exit(f"[!] Invalid YAML in {CONFIG_FILE}:\n{e}")

    enum_modules = {}
    no_rport = set()
    for service, spec in cfg.items():
        if not isinstance(spec, dict):
            continue
        mods = spec.get("modules", []) or []
        # A single entry (bare string, or a dict with options) -> wrap in a list.
        if isinstance(mods, (str, dict)):
            mods = [mods]
        norm_mods = []
        for m in mods:
            nm = _normalize_module(m)
            if nm:
                norm_mods.append(nm)
        enum_modules[service] = norm_mods
        if spec.get("no_rport"):
            no_rport.add(service)
    return enum_modules, no_rport


# Loaded once at import
ENUM_MODULES, NO_RPORT_SERVICES = load_config()


# Special cases: raw nmap names that don't match a YAML key directly.
# Everything else falls through to a direct match against the YAML keys below,
# so adding a simple service (ftp, mysql, smtp...) needs only a YAML entry.
SERVICE_ALIASES = {
    "netbios-ssn": "smb",
    "microsoft-ds": "smb",
    "ssl/https": "https",
    "ssl/http": "https",
}


def normalize_service(name, port=None, info=None):
    """Maps a raw msf service to a YAML key (or None if unmapped).

    Port/banner checks come FIRST, because nmap labels several NON-web services
    as "http" and they'd wrongly get web modules (robots_txt, options, ...):
      - WinRM           : 5985/5986, banner "Microsoft-HTTPAPI/2.0"  -> winrm
      - RPC over HTTP   : 593,       name  "ncacn_http"              -> skipped
    After that, the usual name-based mapping:
      1. Known aliases (netbios-ssn -> smb, ssl/https -> https).
      2. "https"/"http" substrings (http-proxy, http-alt, ...).
      3. Direct match: the raw name IS a YAML key (ftp, ssh, mysql, ...).
    """
    n = (name or "").lower()
    i = (info or "").lower()
    try:
        p = int(port)
    except (TypeError, ValueError):
        p = None

    # --- port/banner overrides (before the http catch-all) ---
    if p in (5985, 5986) or "microsoft-httpapi" in i or n == "winrm":
        return "winrm" if "winrm" in ENUM_MODULES else None
    if p == 593 or "ncacn_http" in n or "rpc over http" in i:
        # RPC-over-HTTP endpoint mapper — not web, and no simple enum aux. Skip.
        return "rpc" if "rpc" in ENUM_MODULES else None
    if p in (3268, 3269):
        # Global Catalog: a partial, forest-wide LDAP replica. With the auto
        # base DN it just duplicates the domain's own 389 query (fewer attrs),
        # so skip it — query each DC's 389 instead. Add a 'gc' YAML key (with a
        # forest-root BASEDN) if you want real forest-wide GC enumeration.
        return "gc" if "gc" in ENUM_MODULES else None

    # --- name-based mapping ---
    if n in SERVICE_ALIASES:
        return SERVICE_ALIASES[n]
    if "https" in n:
        return "https"
    if "http" in n:
        return "http"
    if n in ENUM_MODULES:        # direct match against YAML keys
        return n
    return None


# ---------------------------------------------------------------------------
# msf connection + console execution
# ---------------------------------------------------------------------------
def connect_msf():
    load_dotenv()
    try:
        return MsfRpcClient(
            os.getenv("MSF_RPC_PASS"),
            server=os.getenv("MSF_RPC_HOST", "127.0.0.1"),
            port=int(os.getenv("MSF_RPC_PORT", "55552")),
            ssl=os.getenv("MSF_RPC_SSL", "true").lower() == "true",
        )
    except Exception as e:
        sys.exit(f"[!] Failed to connect to the RPC API: {e}\n"
                 f"    Is msgrpc running? (load msgrpc in msfconsole)")


def get_services(client, workspace):
    result = client.call("db.services", [{"workspace": workspace}])
    if isinstance(result, dict) and result.get("error"):
        sys.exit(f"[!] Could not read services: {result.get('error_message')}")
    return result.get("services", [])


def _drain(console):
    """Reads and discards whatever is currently in the console buffer."""
    time.sleep(0.5)
    while True:
        r = console.read()
        if not r.get("data") and not r.get("busy"):
            break
        time.sleep(0.3)


def _clean_output(raw):
    """Keeps only useful module lines, dropping banner/prompt/echo noise."""
    useful = []
    for line in raw.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith(("[*]", "[+]", "[-]", "[!]")):
            useful.append(s)
        elif "=>" in s:          # "RHOSTS => ..." echo — skip
            continue
        else:
            useful.append(line.rstrip())  # table rows / detail lines
    return "\n".join(useful)


# Service names that our own auxiliaries add to the msf DB as noise, not real
# nmap results. When deduping ports we prefer a real name over these.
JUNK_NAMES = {"", "tcp", "udp", "?", "dcerpc", "smb"}


def dedup_services(services):
    """Keeps ONE row per (host, port), preferring the most informative one.

    The msf DB often holds several rows for the same port: the real nmap entry
    (e.g. "netbios-ssn") plus artifacts our own modules added ("dcerpc", "smb",
    "tcp", blank). We keep, per (host, port), the row with a real service name
    and the most info. Keying on host+port (not port alone) is essential for
    multi-host workspaces — otherwise the same port on two hosts collapses into
    one and ports get attributed to the wrong host.
    """
    best = {}  # (host, port) -> chosen svc dict

    def score(svc):
        name = (svc.get("name") or "").lower()
        info = svc.get("info") or ""
        s = 0
        if name not in JUNK_NAMES:
            s += 10            # real service name is worth the most
        if info:
            s += 1             # having version/banner info breaks ties
        return s

    for svc in services:
        key = (svc.get("host") or "?", svc.get("port"))
        if key not in best or score(svc) > score(best[key]):
            best[key] = svc

    # Sort by host (IPv4 numeric) then port, for a tidy per-host table.
    def _sort_key(k):
        host, port = k
        parts = str(host).split(".")
        if len(parts) == 4 and all(p.isdigit() for p in parts):
            hkey = (0, tuple(int(p) for p in parts))
        else:
            hkey = (1, str(host))
        return (hkey, port is None, port)

    return [best[k] for k in sorted(best, key=_sort_key)]


def run_module(client, module, rhosts, rport, service, options=None, max_wait=90):
    """Runs one auxiliary in a fresh console, returns its CLEAN output.

    RPORT is set only when the service's modules actually use it. SMB modules,
    for example, reject RPORT and handle 139/445 themselves.

    Polling uses a fine granularity (0.4s) and breaks as soon as the console is
    no longer busy, so a fast module no longer costs a flat ~2s. max_wait is a
    safety cap for slow modules.
    """
    console = client.consoles.console()
    _drain(console)  # clear the welcome banner first

    # Load the module FIRST and confirm it exists. A failed `use` leaves no
    # active module, and the following `set RPORT ...` would then write to the
    # GLOBAL datastore — which bled into other modules (SMB modules ended up
    # trying port 3268 after a bad LDAP module polluted the global RPORT).
    console.write(f"use auxiliary/{module}\n")
    loadout = ""
    for _ in range(8):
        time.sleep(0.3)
        r = console.read()
        loadout += r.get("data", "")
        if not r.get("busy", False):
            break
    if "Failed to load module" in loadout or "No module loaded" in loadout:
        console.destroy()
        return f"[!] module not found / failed to load: auxiliary/{module}"

    # Module is loaded -> options now apply to it (console-local, not global).
    cmds = f"set RHOSTS {rhosts}\n"
    if service in NO_RPORT_SERVICES:
        cmds += "unset RPORT\n"        # clear any inherited RPORT (SMB uses 139/445)
    else:
        cmds += f"set RPORT {rport}\n"
    for k, v in (options or {}).items():   # per-module options (ACTION, creds, ...)
        cmds += f"set {k} {v}\n"
    cmds += "run\n"

    console.write(cmds)

    raw = ""
    deadline = time.time() + max_wait
    while time.time() < deadline:
        time.sleep(0.4)           # finer granularity -> less idle waiting
        r = console.read()
        raw += r.get("data", "")
        if not r.get("busy", False):
            time.sleep(0.3)        # one more read for trailing output
            raw += console.read().get("data", "")
            break

    console.destroy()
    return _clean_output(raw)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    args = sys.argv[1:]
    dry_run = "--dry-run" in args
    args = [a for a in args if a != "--dry-run"]

    # --jobs N : how many modules to run concurrently (default 6). Set 1 for the
    # old sequential behaviour if the RPC server struggles with many consoles.
    jobs = 6
    if "--jobs" in args:
        i = args.index("--jobs")
        try:
            jobs = max(1, int(args[i + 1]))
            del args[i:i + 2]
        except (IndexError, ValueError):
            sys.exit("[!] --jobs needs a number, e.g. --jobs 8")

    # --host IP : enumerate ONLY this host, replacing just its rows (the other
    # hosts in the workspace are left untouched). Great for re-scanning one box.
    only_host = None
    if "--host" in args:
        i = args.index("--host")
        try:
            only_host = args[i + 1]
            del args[i:i + 2]
        except IndexError:
            sys.exit("[!] --host needs an IP, e.g. --host 10.0.129.94")

    if len(args) != 1:
        sys.exit("Usage: python3 enumerate.py <workspace> [--dry-run] [--jobs N] [--host IP]")
    workspace = args[0]

    client = connect_msf()
    services = get_services(client, workspace)
    if not services:
        sys.exit(f"[!] No services in workspace '{workspace}'. Run scan_import.py first.")

    # Build the work list: (host, port, normalized_service, module)
    # For port-agnostic services (SMB), the same host+module on 139 and 445
    # gives identical results, so we run it once. We dedupe on a key that
    # ignores the port for those services.
    plan = []
    seen = set()
    for svc in services:
        host = svc.get("host", "?")
        if only_host and host != only_host:
            continue                       # --host: this host only
        port = svc.get("port", "?")
        raw_name = svc.get("name", "")
        norm = normalize_service(raw_name, port, svc.get("info"))
        if not (norm and norm in ENUM_MODULES):
            continue
        for mod in ENUM_MODULES[norm]:
            mname = mod["module"]
            opts = mod["options"]
            # For SMB, key ignores port (139/445 are the same target). Options
            # are part of the key so e.g. two ldap_query ACTIONs stay distinct.
            key_port = "*" if norm in NO_RPORT_SERVICES else port
            key = (host, key_port, mname, tuple(sorted(opts.items())))
            if key in seen:
                continue
            seen.add(key)
            plan.append((host, port, norm, mname, opts))

    if not plan:
        if only_host:
            sys.exit(f"[!] No enumerable services for host {only_host} in '{workspace}'. "
                     f"Scan it first:  scan_import.py {only_host} --name {workspace}")
        sys.exit(f"[!] No enumeration modules matched the services in '{workspace}'.")

    scope = f" (host {only_host} only)" if only_host else ""
    print(f"[*] Workspace '{workspace}'{scope}: {len(plan)} module execution(s) planned.\n")

    # --- Dry run: just show the plan ---
    if dry_run:
        for host, port, norm, mname, opts in plan:
            extra = ("  " + " ".join(f"{k}={v}" for k, v in opts.items())) if opts else ""
            print(f"  would run auxiliary/{mname}  ->  {host}:{port} ({norm}){extra}")
        print(f"\n[*] Dry run. Nothing was executed.")
        return

    # --- Real run: execute each module, collect findings ---
    db.init_db()
    # Replace strategy: wipe the WHOLE workspace, or (with --host) only this
    # host's rows so the other hosts in the workspace are left untouched.
    if only_host:
        db.clear_host_findings(workspace, only_host)
        db.clear_host_services(workspace, only_host)
    else:
        db.clear_workspace(workspace)
        db.clear_services(workspace)

    # Save the target's services (one clean row per host+port) so the viewer can
    # show the full port picture. Mark which ports we actually enumerate.
    enum_ports = {(h, p) for (h, p, _, _, _) in plan}
    svc_rows = []
    for svc in dedup_services(services):
        host = svc.get("host", "?")
        if only_host and host != only_host:
            continue                       # --host: only this host's services
        port = svc.get("port")
        svc_rows.append({
            "workspace": workspace,
            "target": host,
            "port": port,
            "proto": svc.get("proto", "tcp"),
            "name": svc.get("name", ""),
            "info": svc.get("info", ""),
            "enumerated": 1 if (host, port) in enum_ports else 0,
        })
    db.save_services(svc_rows)

    findings = []
    total = len(plan)
    print(f"[*] Running {total} module(s), {jobs} at a time ...\n")

    def work(item):
        host, port, norm, mname, opts = item
        short = mname.split("/")[-1]
        if opts.get("ACTION"):          # make the action visible in output/viewer
            short = f"{short} ({opts['ACTION']})"
        try:
            output = run_module(client, mname, host, port, norm, options=opts)
        except Exception as e:
            output = f"[!] module error: {e}"
        return item, short, output

    # Run modules concurrently. Each task uses its own fresh console, so they
    # don't interfere; results are collected in the main thread as they finish.
    done = 0
    with ThreadPoolExecutor(max_workers=jobs) as ex:
        futures = [ex.submit(work, item) for item in plan]
        for fut in as_completed(futures):
            (host, port, norm, mname, opts), short, output = fut.result()
            done += 1
            print(f"[{done}/{total}] {short} -> {host}:{port}", flush=True)
            findings.append({
                "workspace": workspace,
                "target": host,
                "port": port,
                "service": norm,
                "module": short,
                "finding_type": "raw",      # structured parsing comes later
                "value": output[:200],      # short preview for quick listing
                "raw_output": output,       # full clean output
            })

    db.save_findings(findings)
    print(f"\n[+] Done. {len(findings)} result(s) saved to the database.")
    print(f"    View them in the browser:  python3 app.py  "
          f"(then open http://127.0.0.1:5000)")


if __name__ == "__main__":
    main()
