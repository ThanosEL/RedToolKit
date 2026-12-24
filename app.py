#!/usr/bin/env python3
"""
app.py — Flask web viewer for enumeration results.

Read-only window into enum_results.db:
  /                      -> list of all workspaces (targets)
  /workspace/<name>      -> that target's hosts, each with its ports + enumeration

Run:
    python3 app.py
    then open http://127.0.0.1:5000 in a browser

This does NOT run scans or change anything — it only displays the database.
"""

from flask import Flask, render_template_string, abort, redirect, url_for

import db

app = Flask(__name__)


_NOISE = ("Collecting exploit ", "Never expose this VM",
          "msfdev[at]metasploit", "Login with msfadmin")


def _is_banner_art(line):
    s = line.strip()
    if len(s) < 8:
        return False
    art = sum(c in "_|\\/.`'-() " for c in s)
    return art / len(s) > 0.7


def strip_noise(text):
    """Drops progress spam and the target's echoed login-banner ASCII art."""
    if not text:
        return text
    out = []
    for ln in text.splitlines():
        if any(n in ln for n in _NOISE):
            continue
        if _is_banner_art(ln):
            continue
        out.append(ln)
    return "\n".join(out)


def classify(raw_output):
    """Classifies a module result from its output markers.

    msf modules use [+] success/finding, [-] failure/empty, [*] info, [!] warn.
    - "found"  : has at least one [+]              -> it found something
    - "empty"  : [-] but clearly "no results"      -> ran fine, nothing to show
    - "failed" : [-] that looks like a real error  -> login/connect/module error
    - "ok"     : ran, nothing notable
    """
    out = raw_output or ""
    if "[+]" in out:
        return "found"
    low = out.lower()
    if "[-]" in out:
        # Distinguish "ran but found nothing" from "actually broke".
        empty_markers = ("no entries", "no results", "could not be found",
                         "no entries could be found", "0 result")
        error_markers = ("login failed", "unable to authenticate", "refused",
                         "timed out", "timeout", "module error",
                         "failed to load", "unknown command", "access_denied",
                         "access denied", "unreachable", "no route")
        if any(m in low for m in error_markers):
            return "failed"
        if any(m in low for m in empty_markers):
            return "empty"
        return "failed"
    return "ok"


def _ip_key(ip):
    """Sort key: valid IPv4 numerically first, everything else after."""
    parts = str(ip).split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return (0, tuple(int(p) for p in parts))
    return (1, str(ip))


def _host_role(ports):
    """Best-effort role label from the open ports of a host."""
    if 88 in ports and 389 in ports:
        return "Domain Controller"
    if 5985 in ports or 3389 in ports:
        return "Windows host"
    if 445 in ports or 139 in ports:
        return "SMB host"
    if 80 in ports or 443 in ports or 8080 in ports:
        return "Web host"
    return ""


def group_by_host(services, findings):
    """Groups services and findings per host, with a small per-host summary.

    Returns a list of host dicts sorted by IP:
        {host, role, services[], findings[], n_ports, n_enum, n_found, n_failed}
    """
    hosts = {}

    def _bucket(h):
        return hosts.setdefault(h, {"host": h, "services": [], "findings": []})

    def _host_of(row):
        # Rows may key the host as 'target' or 'host'; tolerate either.
        return (row.get("target") or row.get("host") or "?")

    for s in services:
        _bucket(_host_of(s))["services"].append(s)
    for f in findings:
        _bucket(_host_of(f))["findings"].append(f)

    result = []
    for h in sorted(hosts, key=_ip_key):
        entry = hosts[h]
        ports = set()
        for s in entry["services"]:
            try:
                ports.add(int(s["port"]))
            except (TypeError, ValueError):
                pass
        entry["role"] = _host_role(ports)
        entry["n_ports"] = len(entry["services"])
        entry["n_enum"] = sum(1 for s in entry["services"] if s.get("enumerated"))
        entry["n_found"] = sum(1 for f in entry["findings"] if f["status"] == "found")
        entry["n_failed"] = sum(1 for f in entry["findings"] if f["status"] == "failed")
        result.append(entry)
    return result


def summarize(hosts, services, findings):
    """Builds the small stats line for the top of a workspace page."""
    return {
        "hosts": len(hosts),
        "ports": len(services),
        "enumerated": sum(1 for s in services if s["enumerated"]),
        "modules": len(findings),
        "found": sum(1 for f in findings if f["status"] == "found"),
        "failed": sum(1 for f in findings if f["status"] == "failed"),
        "empty": sum(1 for f in findings if f["status"] == "empty"),
    }


# ---------------------------------------------------------------------------
# Templates (inline for now — one file, easy to follow)
# ---------------------------------------------------------------------------

BASE_CSS = """
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700&display=swap" rel="stylesheet">
<style>
  :root {
    --bg: #080a0b; --panel: #0d1110; --border: #1c2a22;
    --text: #c9f0d8; --muted: #4f7a60; --accent: #00ff9c;
    --glow: 0 0 6px rgba(0,255,156,0.35);
    --smb: #ff7edb; --http: #00ff9c; --https: #39d0ff; --ssh: #ffe66d; --other: #7a88ff;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; background: var(--bg); color: var(--text);
    font-family: 'JetBrains Mono', ui-monospace, monospace; line-height: 1.5;
    background-image: repeating-linear-gradient(
      0deg, rgba(0,255,156,0.025) 0px, rgba(0,255,156,0.025) 1px,
      transparent 1px, transparent 3px);
  }
  .wrap { max-width: 1000px; margin: 0 auto; padding: 24px 16px; }
  h1 {
    font-size: 1.4rem; margin: 0 0 4px; color: var(--accent);
    text-shadow: var(--glow); letter-spacing: 0.5px;
  }
  h1::before { content: "> "; opacity: 0.6; }
  h2 { color: var(--accent); }
  a { color: var(--accent); text-decoration: none; }
  a:hover { text-shadow: var(--glow); }
  .muted { color: var(--muted); font-size: 0.9rem; }
  .back { display: inline-block; margin-bottom: 16px; }

  .card {
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 4px; padding: 16px; margin: 12px 0;
    box-shadow: inset 0 0 20px rgba(0,255,156,0.02);
  }
  .card:hover { border-color: #2a4535; }
  .ws-row { display: flex; justify-content: space-between; align-items: center; gap: 10px; }
  .badge {
    display: inline-block; padding: 2px 8px; border-radius: 3px;
    font-size: 0.72rem; font-weight: 700; color: #080a0b; text-transform: uppercase;
    background: var(--other);   /* fallback; JS assigns a per-name color */
  }
  .svc-smb { background: var(--smb); }
  .svc-http { background: var(--http); }
  .svc-https { background: var(--https); }
  .svc-ssh { background: var(--ssh); }
  .svc-ftp { background: #ffb86c; }
  .svc-other { background: var(--other); }

  details { margin: 8px 0 0; }
  summary {
    cursor: pointer; padding: 8px 10px; border-radius: 3px;
    background: #0a0e0c; border: 1px solid var(--border); color: var(--muted);
    font-size: 0.85rem;
  }
  summary::before { content: "$ cat "; color: var(--accent); opacity: 0.7; }
  summary:hover { border-color: var(--accent); color: var(--text); }
  pre {
    background: #050706; border: 1px solid var(--border); border-radius: 3px;
    padding: 12px; overflow-x: auto; font-size: 0.8rem; color: #9fe8bd;
    white-space: pre-wrap; word-break: break-word; margin: 6px 0 0;
  }
  .search {
    width: 100%; padding: 10px 12px; margin: 8px 0 16px;
    background: #0a0e0c; border: 1px solid var(--border);
    border-radius: 3px; color: var(--accent); font-size: 0.9rem;
    font-family: 'JetBrains Mono', monospace;
  }
  .search:focus { outline: none; border-color: var(--accent); box-shadow: var(--glow); }
  .search::placeholder { color: var(--muted); }
  .mono { font-family: 'JetBrains Mono', monospace; }

  table.ports { width: 100%; border-collapse: collapse; margin-top: 4px; }
  table.ports th {
    text-align: left; font-size: 0.72rem; text-transform: uppercase;
    color: var(--muted); padding: 6px 8px; border-bottom: 1px solid var(--border);
    letter-spacing: 0.5px;
  }
  table.ports td { padding: 6px 8px; border-bottom: 1px solid #10180f; font-size: 0.85rem; }
  table.ports tr:hover td { background: rgba(0,255,156,0.03); }
  table.ports td.info { max-width: 400px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--muted); }
  .dot.on { color: var(--accent); text-shadow: var(--glow); }
  .dot.off { color: #2a3a30; }

  .stats { display: flex; flex-wrap: wrap; gap: 18px; margin: 10px 0 20px; color: var(--muted); font-size: 0.85rem; }
  .stats strong { color: var(--accent); font-weight: 700; }
  .stats .s-found strong { color: var(--accent); }
  .stats .s-failed strong { color: #ff5f56; }

  .status { font-size: 0.75rem; white-space: nowrap; text-transform: uppercase; letter-spacing: 0.5px; }
  .st-found { color: var(--accent); }
  .st-failed { color: #ff5f56; }
  .st-empty { color: #c9a227; }
  .st-ok { color: var(--muted); }

  html { scroll-behavior: smooth; }

  /* Sticky host jump-nav */
  .hostnav {
    position: sticky; top: 0; z-index: 20;
    display: flex; flex-wrap: wrap; gap: 8px;
    margin: 4px 0 18px; padding: 10px 0;
    background: var(--bg);
    border-bottom: 1px solid var(--border);
  }
  .hostchip {
    display: inline-flex; align-items: center; gap: 7px;
    padding: 5px 10px; border: 1px solid var(--border); border-radius: 4px;
    background: #0a0e0c; color: var(--text); font-size: 0.82rem; white-space: nowrap;
  }
  .hostchip:hover { border-color: var(--accent); box-shadow: var(--glow); text-shadow: none; }
  .chip-role { font-size: 0.62rem; color: var(--muted); text-transform: uppercase; }
  .chip-found {
    background: var(--accent); color: #080a0b; border-radius: 8px;
    padding: 0 6px; font-size: 0.68rem; font-weight: 700;
  }

  /* Per-host grouping */
  .host-block { margin: 26px 0; border-left: 2px solid var(--border); padding-left: 14px; scroll-margin-top: 64px; }
  .host-title {
    font-size: 1.05rem; color: var(--accent); margin: 0 0 6px;
    display: flex; align-items: center; gap: 10px; flex-wrap: wrap;
  }
  .host-title::before { content: "\\25B8 "; opacity: 0.6; }
  .role {
    font-size: 0.68rem; background: var(--other); color: #080a0b;
    padding: 2px 7px; border-radius: 3px; text-transform: uppercase; font-weight: 700;
  }
  .host-meta { font-size: 0.78rem; font-weight: 400; }
  .host-block .finding { margin-left: 0; }

  /* Workspace delete (trash) button */
  .ws-right { display: inline-flex; align-items: center; gap: 14px; }
  .del {
    background: transparent; border: 1px solid var(--border); color: var(--muted);
    border-radius: 3px; cursor: pointer; padding: 3px 9px; line-height: 1;
    font-family: inherit; font-size: 0.95rem;
  }
  .del:hover { border-color: #ff5f56; color: #ff5f56; box-shadow: 0 0 6px rgba(255,95,86,0.3); }
  .del:disabled { opacity: 0.4; cursor: default; }
</style>
"""

INDEX_HTML = """
<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Enum Results</title>""" + BASE_CSS + """</head><body>
<div class="wrap">
  <h1>Targets</h1>
  <p class="muted">Pick a target to see its hosts, ports, and enumeration</p>

  {% if workspaces %}
    {% for w in workspaces %}
      <div class="card ws-row" data-ws="{{ w['workspace'] }}">
        <div>
          <a href="/workspace/{{ w['workspace'] }}"><strong>{{ w['workspace'] }}</strong></a>
        </div>
        <span class="ws-right">
          <span class="muted">
            {{ w['enum_n'] }} enum{% if w['post_n'] %} &middot; {{ w['post_n'] }} post{% endif %}
          </span>
          <button class="del" title="Delete workspace"
                  onclick="delWs('{{ w['workspace'] }}', this)">&#128465;</button>
        </span>
      </div>
    {% endfor %}
  {% else %}
    <div class="card">No results yet. Run <code>enumerate.py &lt;workspace&gt;</code> first.</div>
  {% endif %}
</div>

<script>
async function delWs(name, btn) {
  if (!confirm('Delete workspace "' + name + '"?\\nThis removes all its data and cannot be undone.')) return;
  btn.disabled = true;
  try {
    const r = await fetch('/delete/' + encodeURIComponent(name), { method: 'POST' });
    if (r.ok) {
      const row = btn.closest('[data-ws]');
      row.style.transition = 'opacity .2s';
      row.style.opacity = '0';
      setTimeout(function () { row.remove(); }, 200);
    } else {
      alert('Delete failed (' + r.status + ').');
      btn.disabled = false;
    }
  } catch (e) {
    alert('Delete failed: ' + e);
    btn.disabled = false;
  }
}
</script>
</body></html>
"""

WORKSPACE_HTML = """
<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ workspace }} — Enum Results</title>""" + BASE_CSS + """</head><body>
<div class="wrap">
  <a class="back" href="/">&larr; all targets</a>
  <h1>{{ workspace }}</h1>
  <div class="stats">
    <span><strong>{{ stats.hosts }}</strong> hosts</span>
    <span><strong>{{ stats.ports }}</strong> ports</span>
    <span><strong>{{ stats.enumerated }}</strong> enumerated</span>
    <span><strong>{{ stats.modules }}</strong> modules</span>
    <span class="s-found"><strong>{{ stats.found }}</strong> found</span>
    {% if stats.empty %}<span><strong>{{ stats.empty }}</strong> empty</span>{% endif %}
    {% if stats.failed %}<span class="s-failed"><strong>{{ stats.failed }}</strong> failed</span>{% endif %}
  </div>

  <p class="muted" style="margin:0 0 4px;">
    {{ stats.hosts }} host(s) from discovery — click a host to jump to it.
  </p>

  <div class="hostnav">
    {% for h in hosts %}
      <a class="hostchip" href="#h-{{ h.host }}" title="{{ h.role or 'host' }}">
        {{ h.host }}
        {% if h.role %}<span class="chip-role">{{ h.role.split()[0] }}</span>{% endif %}
        {% if h.n_found %}<span class="chip-found" title="{{ h.n_found }} found">{{ h.n_found }}</span>{% endif %}
      </a>
    {% endfor %}
  </div>

  <input class="search" id="search" placeholder="Filter (host, service, module, or text)..."
         onkeyup="filterCards()">

  {% for h in hosts %}
    <div class="host-block" id="h-{{ h.host }}" data-host="{{ h.host }}">
      <h2 class="host-title">
        {{ h.host }}
        {% if h.role %}<span class="role">{{ h.role }}</span>{% endif %}
        <span class="muted host-meta">
          {{ h.n_ports }} ports &middot; {{ h.n_enum }} enumerated{% if h.n_found %} &middot; {{ h.n_found }} found{% endif %}
        </span>
      </h2>

      {% if h.services %}
      <div class="card">
        <table class="ports">
          <tr><th>Port</th><th>Service</th><th>Info</th><th>Enum</th></tr>
          {% for s in h.services %}
          <tr>
            <td class="mono">{{ s['port'] }}/{{ s['proto'] }}</td>
            <td>{{ s['name'] or '?' }}</td>
            <td class="muted info">{{ s['info'] or '' }}</td>
            <td>{% if s['enumerated'] %}<span class="dot on" title="enumerated">&#9679;</span>{% else %}<span class="dot off" title="not enumerated">&#9675;</span>{% endif %}</td>
          </tr>
          {% endfor %}
        </table>
      </div>
      {% endif %}

      {% for f in h.findings %}
        <div class="card finding"
             data-text="{{ (h.host ~ ' ' ~ (f['service'] or '') ~ ' ' ~ f['module'] ~ ' ' ~ f['port'] ~ ' ' ~ f['raw_output'])|lower }}">
          <div class="ws-row">
            <div>
              <span class="badge" data-service="{{ f['service'] or '?' }}">{{ f['service'] or '?' }}</span>
              <strong>{{ f['module'] }}</strong>
              <span class="muted">:{{ f['port'] }}</span>
            </div>
            <span class="status st-{{ f['status'] }}">
              {% if f['status'] == 'found' %}&#9679; found
              {% elif f['status'] == 'failed' %}&#9679; failed
              {% elif f['status'] == 'empty' %}&#9679; empty
              {% else %}&#9679; ok{% endif %}
            </span>
          </div>
          <details>
            <summary>output</summary>
            <pre>{{ f['raw_output'] }}</pre>
          </details>
        </div>
      {% endfor %}
    </div>
  {% endfor %}

  {% if post %}
  <h2 style="font-size:1.1rem; margin:28px 0 4px;">Post-Exploitation</h2>
  <p class="muted" style="margin:0 0 8px;">
    Modules run against open sessions ({{ post|length }} result(s))
  </p>
  {% for p in post %}
    <div class="card finding"
         data-text="{{ (p['os'] ~ ' ' ~ p['module'] ~ ' ' ~ p['raw_output'])|lower }}">
      <div class="ws-row">
        <div>
          <span class="badge" data-service="{{ p['os'] or 'post' }}">{{ p['os'] or 'post' }}</span>
          <strong>{{ p['module'] }}</strong>
          <span class="muted">session {{ p['session_id'] }} @ {{ p['target'] }}</span>
        </div>
        <span class="status st-{{ p['status'] }}">
          {% if p['status'] == 'found' %}&#9679; found
          {% elif p['status'] == 'failed' %}&#9679; failed
          {% elif p['status'] == 'empty' %}&#9679; empty
          {% else %}&#9679; ok{% endif %}
        </span>
      </div>
      <details>
        <summary>output</summary>
        <pre>{{ p['raw_output'] }}</pre>
      </details>
    </div>
  {% endfor %}
  {% endif %}
</div>

<script>
// Stable, unique color per service/OS name — no CSS needed for new ones.
function colorForService(name) {
  let hash = 0;
  for (let i = 0; i < name.length; i++)
    hash = name.charCodeAt(i) + ((hash << 5) - hash);
  return `hsl(${Math.abs(hash) % 360}, 70%, 62%)`;
}
document.querySelectorAll('[data-service]').forEach(el => {
  const s = el.getAttribute('data-service');
  if (s && s !== '?') el.style.background = colorForService(s);
});

// Filter findings; hide a whole host block when nothing in it matches
// (unless the host IP itself matches the query).
function filterCards() {
  const q = document.getElementById('search').value.toLowerCase();
  document.querySelectorAll('.host-block').forEach(block => {
    const host = (block.getAttribute('data-host') || '').toLowerCase();
    const hostMatch = q === '' || host.includes(q);
    let anyVisible = false;
    block.querySelectorAll('.finding').forEach(card => {
      const text = card.getAttribute('data-text') || '';
      const show = hostMatch || text.includes(q);
      card.style.display = show ? '' : 'none';
      if (show) anyVisible = true;
    });
    block.style.display = (hostMatch || anyVisible) ? '' : 'none';
  });
}
</script>
</body></html>
"""


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    workspaces = db.list_workspaces()
    return render_template_string(INDEX_HTML, workspaces=workspaces)


@app.route("/delete/<name>", methods=["POST"])
def delete_workspace_route(name):
    """Deletes a workspace entirely (findings, services, post). Called by the
    trash button on the index page via fetch; returns 204 on success."""
    db.delete_workspace(name)
    return ("", 204)


@app.route("/workspace/<name>")
def workspace(name):
    findings = db.get_findings(name)
    services = db.get_services(name)
    post = db.get_post_findings(name)
    if not findings and not services and not post:
        abort(404)
    # db returns sqlite3.Row objects (no .get()); convert to plain dicts so the
    # grouping helpers can use .get() safely.
    services = [dict(s) for s in services]
    # Attach a status to each finding so the template can badge it
    findings = [dict(f, status=classify(f["raw_output"])) for f in findings]
    # Clean post output of per-item progress spam before displaying
    post = [dict(p, raw_output=strip_noise(p["raw_output"]),
                 status=classify(p["raw_output"])) for p in post]
    # Group everything per host (from discovery) for a clearer picture
    hosts = group_by_host(services, findings)
    stats = summarize(hosts, services, findings)
    return render_template_string(
        WORKSPACE_HTML, workspace=name, hosts=hosts,
        services=services, stats=stats, post=post
    )


if __name__ == "__main__":
    import sys
    db.init_db()  # make sure the DB/table exists
    # Debug is OFF by default (it exposes tracebacks). Pass --debug while
    # developing to get auto-reload and detailed error pages.
    debug = "--debug" in sys.argv
    print("[*] Open http://127.0.0.1:5000 in your browser"
          + ("  (debug on)" if debug else ""))
    app.run(debug=debug, host="127.0.0.1", port=5000)
