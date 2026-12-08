"""Command line interface.

Examples
--------
  qready scan --client "Demo Bank" --code ./repos --certs /etc/ssl --tls portal.example.com --out ./report
  qready scan --code . --tls-file hosts.txt --shelf-life 15 --threat-year 2032
"""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .engine import run, write_outputs


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="qready", description="CDS Quantum Readiness Toolkit")
    ap.add_argument("--version", action="version", version=f"qready {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="Run an assessment and write the report")
    s.add_argument("--client", default="", help="Client or estate name shown on the report")
    s.add_argument("--code", action="append", default=[], metavar="PATH",
                   help="Folder or file of source code / configuration (repeatable)")
    s.add_argument("--certs", action="append", default=[], metavar="PATH",
                   help="Folder or file of certificates and keys (repeatable)")
    s.add_argument("--tls", action="append", default=[], metavar="HOST[:PORT]",
                   help="Network endpoint to probe (repeatable)")
    s.add_argument("--tls-file", metavar="FILE", help="File with one HOST[:PORT] per line")
    s.add_argument("--include-deps", action="store_true",
                   help="Also scan dependency folders (node_modules, vendor, venv...)")
    s.add_argument("--shelf-life", type=int, default=10,
                   help="Years the client's data must stay confidential (default 10)")
    s.add_argument("--migration-years", type=int, default=3, help="Years the migration will take (default 3)")
    s.add_argument("--threat-year", type=int, default=2030,
                   help="Planning year for a cryptographically relevant quantum computer (default 2030)")
    s.add_argument("--timeout", type=float, default=6.0, help="Network timeout in seconds")
    s.add_argument("--workers", type=int, default=8, help="Parallel network probes")
    s.add_argument("--brand", default="CDS Group", help="Brand name on the report")
    s.add_argument("--out", default="qready-report", help="Output folder")
    s.add_argument("--pdf", action="store_true", help="Also export the report as PDF (needs Playwright)")
    s.add_argument("--fail-on", choices=["critical", "high", "medium"],
                   help="Exit with code 2 if any finding is at or above this priority (for CI)")

    a = ap.parse_args(argv)
    if a.cmd == "scan":
        targets = list(a.tls)
        if a.tls_file:
            with open(a.tls_file, encoding="utf-8") as fh:
                targets += [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
        if not (a.code or a.certs or targets):
            ap.error("give at least one of --code, --certs, --tls or --tls-file")
        result = run(client=a.client, code_paths=a.code, cert_paths=a.certs, targets=targets,
                     include_deps=a.include_deps, shelf_life=a.shelf_life, migration_years=a.migration_years,
                     threat_year=a.threat_year, timeout=a.timeout, workers=a.workers,
                     progress=lambda m: print(f"  - {m}", file=sys.stderr))
        paths = write_outputs(result, a.out, brand=a.brand, pdf=a.pdf,
                              warn=lambda m: print(f"  ! {m}", file=sys.stderr))
        st = result.stats
        print(f"\nReadiness score: {st['readiness']}/100 ({st['readiness_band']})")
        print(f"Findings: {st['total']}  |  " + "  ".join(f"{k}: {v}" for k, v in st["by_priority"].items()))
        if st["endpoints_total"]:
            print(f"Endpoints with post-quantum key exchange: {st['endpoints_pq']} of {st['endpoints_reachable']}")
        for k, p in paths.items():
            print(f"{k:>7}: {p}")
        if a.fail_on:
            order = ["critical", "high", "medium"]
            hit = {p.lower() for p in ("Critical", "High", "Medium") if st["by_priority"].get(p)}
            if any(o in hit for o in order[: order.index(a.fail_on) + 1]):
                return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
