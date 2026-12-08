"""Run a full assessment: scan, score and write outputs."""
from __future__ import annotations

import datetime as dt
import os
import re

from . import export, scoring
from .models import ScanResult
from .report.render import render
from .scanners import certs as cert_scanner
from .scanners import code as code_scanner
from .scanners import tls as tls_scanner

# Long base64 / hex runs in evidence may be secrets; never copy them into reports.
_SECRETISH = re.compile(r"(?<![\w/.-])(?:[A-Za-z0-9+/]{32,}={0,2}|[0-9a-fA-F]{40,})(?![\w/.-])")


def redact(text: str) -> str:
    return _SECRETISH.sub("[redacted]", text)


def run(client: str = "", code_paths=(), cert_paths=(), targets=(), include_deps: bool = False,
        shelf_life: int = 10, migration_years: int = 3, threat_year: int = 2030, timeout: float = 6.0,
        workers: int = 8, progress=print) -> ScanResult:
    result = ScanResult(client=client, scanned_at=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"))
    result.settings = {"shelf_life": shelf_life, "migration_years": migration_years, "threat_year": threat_year,
                       "include_deps": include_deps, "scope": {"code_files": 0, "cert_files": 0, "endpoints": 0}}
    scope = result.settings["scope"]

    for p in code_paths:
        progress(f"Scanning code and config: {p}")
        fs, info = code_scanner.scan_path(p, include_deps=include_deps)
        result.findings.extend(fs)
        scope["code_files"] += info["files_scanned"]
        result.errors.extend(info["errors"])
        # Certificates often sit inside the repo too
        if p not in cert_paths:
            cfs, cinfo = cert_scanner.scan_path(p)
            result.findings.extend(cfs)
            scope["cert_files"] += cinfo["files_scanned"]
            result.errors.extend(cinfo["errors"])
    for p in cert_paths:
        progress(f"Scanning certificates and keys: {p}")
        cfs, cinfo = cert_scanner.scan_path(p)
        result.findings.extend(cfs)
        scope["cert_files"] += cinfo["files_scanned"]
        result.errors.extend(cinfo["errors"])
    if targets:
        progress(f"Probing {len(targets)} network endpoint(s)")
        eps, nfs = tls_scanner.scan_targets(list(targets), timeout=timeout, workers=workers)
        result.endpoints.extend(eps)
        result.findings.extend(nfs)
        scope["endpoints"] = len(eps)

    # De-duplicate (same thing found twice when paths overlap)
    uniq = {}
    for f in result.findings:
        f.evidence = redact(f.evidence)
        uniq.setdefault(f.fid, f)
    result.findings = list(uniq.values())

    scoring.score_all(result)
    return result


def write_outputs(result: ScanResult, out_dir: str, brand: str = "CDS Group", pdf: bool = False,
                  warn=print) -> dict[str, str]:
    """Write report, CBOM, CSV and JSON. With pdf=True also write a PDF; if PDF export is not
    possible on this machine, the other files are still written and `warn` gets the reason."""
    os.makedirs(out_dir, exist_ok=True)
    paths = {
        "report": os.path.join(out_dir, "quantum-readiness-report.html"),
        "cbom": os.path.join(out_dir, "cbom.cdx.json"),
        "csv": os.path.join(out_dir, "findings.csv"),
        "json": os.path.join(out_dir, "scan-results.json"),
    }
    render(result, paths["report"], brand=brand)
    export.write_cbom(result, paths["cbom"])
    export.write_csv(result, paths["csv"])
    export.write_json(result, paths["json"])
    if pdf:
        from .pdf import PdfUnavailable, html_to_pdf
        pdf_path = os.path.join(out_dir, "quantum-readiness-report.pdf")
        footer = f"{brand} | Quantum Readiness Assessment | {result.client or 'Assessed estate'} | {result.scanned_at[:10]}"
        try:
            html_to_pdf(paths["report"], pdf_path, footer_text=footer)
            paths["pdf"] = pdf_path
        except PdfUnavailable as exc:
            warn(f"PDF not created: {exc}")
        except Exception as exc:  # noqa: BLE001
            warn(f"PDF not created: {type(exc).__name__}: {exc}")
    return paths
