"""Render the HTML readiness report."""
from __future__ import annotations

import os

from jinja2 import Environment, select_autoescape
from markupsafe import Markup, escape

from .. import __version__
from .. import catalog as C
from ..models import ScanResult
from ..scanners import code as code_scanner
from ..scoring import PRIORITIES, build_roadmap

STATUS_STYLE = {
    C.CLASSICALLY_BROKEN: ("c-critical", "⛔", "Broken today"),
    C.QUANTUM_VULNERABLE: ("c-serious", "⚠", "Quantum-vulnerable"),
    C.QUANTUM_WEAKENED: ("c-warning", "↓", "Quantum-weakened"),
    C.UNKNOWN: ("c-review", "?", "Needs review"),
    C.QUANTUM_SAFE: ("c-good", "✓", "Quantum-safe"),
    C.PQC: ("c-good", "✓", "Post-quantum ready"),
}
PRIORITY_STYLE = {
    "Critical": ("c-critical", "⛔"), "High": ("c-serious", "▲"), "Medium": ("c-warning", "●"),
    "Low": ("c-review", "▽"), "Info": ("c-good", "✓"),
}
SOURCE_LABELS = {"code": "Source code", "config": "Configuration", "certificate": "Certificates",
                 "key": "Keys", "network": "Network"}
CHART_STATUSES = [  # safe + post-quantum share one "good" segment in the chart
    {"key": C.CLASSICALLY_BROKEN, "css": "c-critical", "icon": "⛔", "label": "Broken today"},
    {"key": C.QUANTUM_VULNERABLE, "css": "c-serious", "icon": "⚠", "label": "Quantum-vulnerable"},
    {"key": C.QUANTUM_WEAKENED, "css": "c-warning", "icon": "↓", "label": "Quantum-weakened"},
    {"key": C.UNKNOWN, "css": "c-review", "icon": "?", "label": "Needs review"},
    {"key": "good", "css": "c-good", "icon": "✓", "label": "Safe or post-quantum"},
]
ROLE_LABELS = {"private key": "Private key", "public key": "Public key", "ssh public key": "SSH public key",
               "keystore": "Keystore", "dh parameters": "DH parameters"}
BAND_TEXT = {
    "Early": "most cryptography needs replacing; start with what is broken today",
    "Developing": "a solid base, with important gaps in key exchange and legacy algorithms",
    "Advanced": "most cryptography is in good shape; focus on signatures and PKI",
    "Ready": "cryptography is largely quantum-safe; keep the inventory current",
}


def pill(priority: str) -> Markup:
    css, icon = PRIORITY_STYLE.get(priority, ("c-review", "?"))
    return Markup(f'<span class="pill"><span class="dot {css}"></span>{icon} {escape(priority)}</span>')


def pill_status(status: str) -> Markup:
    css, icon, label = STATUS_STYLE.get(status, ("c-review", "?", status))
    return Markup(f'<span class="pill"><span class="dot {css}"></span>{icon} {escape(label)}</span>')


def _source_rows(result: ScanResult) -> list[dict]:
    rows = []
    order = ["code", "config", "certificate", "key", "network"]
    bss = result.stats["by_source_status"]
    for src in order:
        if src not in bss:
            continue
        raw = bss[src]
        counts = {s["key"]: raw.get(s["key"], 0) for s in CHART_STATUSES if s["key"] != "good"}
        counts["good"] = raw.get(C.QUANTUM_SAFE, 0) + raw.get(C.PQC, 0)
        total = sum(counts.values())
        segs = [{"css": s["css"], "label": s["label"], "n": counts[s["key"]],
                 "pct": round(100 * counts[s["key"]] / total) if total else 0}
                for s in CHART_STATUSES if counts[s["key"]]]
        rows.append({"label": SOURCE_LABELS.get(src, src), "segments": segs, "total": total, "counts": counts})
    return rows


def _cert_rows(result: ScanResult) -> list[dict]:
    rows = []
    seen = set()
    for f in result.findings:
        role = f.detail.get("role", "")
        if role == "certificate public key":
            key = (f.location, f.detail.get("serial"))
            if key in seen:
                continue
            seen.add(key)
            notes = []
            if f.detail.get("is_ca"):
                notes.append("Certificate authority")
            if f.detail.get("self_signed"):
                notes.append("Self-signed")
            sig = next((g.detail.get("signature_algorithm") for g in result.findings
                        if g.location == f.location and g.detail.get("serial") == f.detail.get("serial")
                        and g.detail.get("role") == "certificate signature"), "")
            if sig:
                notes.append(f"Signed with {sig}")
            rows.append({"location": f.location, "subject": f.detail.get("subject", ""),
                         "key": f.detail.get("key_label", f.algorithm.name), "status": f.status,
                         "expires": f.detail.get("not_after", ""), "notes": "; ".join(notes)})
        elif f.source == "key" and role in ("private key", "public key", "ssh public key", "keystore", "dh parameters"):
            label = f.algorithm.name + (f" {f.key_size}-bit" if f.key_size else "")
            rows.append({"location": f.location, "subject": ROLE_LABELS.get(role, role), "key": label,
                         "status": f.status, "expires": "", "notes": f.evidence})
    return rows


def _messages(result: ScanResult) -> list[str]:
    st, s = result.stats, result.settings
    fs = result.findings
    msgs = []
    broken = [f for f in fs if f.status == C.CLASSICALLY_BROKEN]
    if broken:
        names = sorted({f.algorithm.name for f in broken})
        msgs.append(f"{len(broken)} uses of cryptography are unsafe today, with or without a quantum computer "
                    f"({', '.join(names[:6])}{'...' if len(names) > 6 else ''}). These are the first fixes.")
    kex = [f for f in fs if f.status == C.QUANTUM_VULNERABLE and
           f.algorithm.function in (C.KEY_EXCHANGE, C.ENCRYPTION, C.MIXED) and f.confidence != "low"]
    if kex:
        msgs.append(f"{len(kex)} uses of RSA, elliptic-curve or Diffie-Hellman protect data in transit or at rest. "
                    f"With data kept {s['shelf_life']} years, traffic captured today could be decrypted once a "
                    f"quantum computer exists (\"harvest now, decrypt later\").")
    if st["endpoints_reachable"]:
        msgs.append(f"{st['endpoints_pq']} of {st['endpoints_reachable']} network endpoints accept post-quantum "
                    f"key exchange. {st['endpoints_old_tls']} still accept TLS 1.0 or 1.1.")
    if st["certs_total"]:
        msgs.append(f"{st['certs_qv']} of {st['certs_total']} certificates use quantum-vulnerable keys; "
                    f"{st['certs_long_lived_qv']} stay valid past {s['threat_year']} and need post-quantum successors.")
    pq = [f for f in fs if f.status == C.PQC and f.confidence != "low"]
    if pq:
        locs = sorted({f.location for f in pq})
        msgs.append(f"Post-quantum cryptography is already in use in {len(locs)} place(s), for example {locs[0]}. "
                    "This is a good base to build on.")
    if not msgs:
        msgs.append("No cryptographic uses were found in the scanned scope. Check that the right folders and hosts were included.")
    return msgs


def render(result: ScanResult, path: str, brand: str = "CDS Group") -> None:
    here = os.path.dirname(__file__)
    env = Environment(autoescape=select_autoescape(["html"]), trim_blocks=True, lstrip_blocks=True)
    with open(os.path.join(here, "template.html"), encoding="utf-8") as fh:
        tmpl = env.from_string(fh.read())
    st = result.stats
    scope = result.settings.get("scope", {})
    parts = []
    if scope.get("code_files"):
        parts.append(f"{scope['code_files']} source and config files")
    if scope.get("cert_files"):
        parts.append(f"{scope['cert_files']} certificate and key files")
    if scope.get("endpoints"):
        parts.append(f"{scope['endpoints']} network endpoints")
    scope_text = ", ".join(parts) or "no inputs"
    top = [f for f in result.findings if f.priority in ("Critical", "High")][:15]
    top_max = max([n for _, n in st["top_algorithms"]] or [1])
    html = tmpl.render(
        brand=brand, client=result.client or "Assessed estate", version=__version__,
        scan_date=result.scanned_at[:10], settings=result.settings, stats=st,
        band_text=BAND_TEXT.get(st["readiness_band"], ""), scope_text=scope_text,
        messages=_messages(result), status_order=CHART_STATUSES, source_rows=_source_rows(result),
        top_findings=top, top_max=top_max, roadmap=build_roadmap(result),
        endpoints=[e for e in result.endpoints], cert_rows=_cert_rows(result),
        findings=result.findings, status_filter=[{"key": k, "label": v[2]} for k, v in STATUS_STYLE.items()],
        sources=sorted({f.source for f in result.findings}), source_labels=SOURCE_LABELS,
        priorities=PRIORITIES, pill=pill, pill_status=pill_status, rule_count=len(code_scanner.RULES),
    )
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html)
