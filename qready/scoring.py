"""Risk scoring, readiness score and roadmap generation.

Scoring is deliberately simple and explainable, so a consultant can defend
every number in front of a client.

Per-finding risk (0-100)
    base by status and function
      broken today .................................. 80
      quantum-vulnerable key exchange / encryption .. 70
      quantum-vulnerable mixed use .................. 65
      quantum-vulnerable signature .................. 55
      quantum-weakened .............................. 30
      needs review .................................. 25
      quantum-safe / post-quantum ...................  0
    + 15  "harvest now, decrypt later" exposure: key exchange or encryption where
          data shelf life + migration time reaches past the threat year (Mosca test)
    + 15  RSA/DSA/DH key below 2048 bits (weak even without a quantum computer)
    + 15  signature key on a CA or a certificate valid past the threat year
    + 10  observed on a network endpoint (reachable from outside the code base)
    + 10  unencrypted private key stored in a file
    x 0.85 medium confidence, x 0.6 low confidence (e.g. inside a comment)

Priority bands: Critical >= 85, High >= 70, Medium >= 40, Low >= 1, Info = 0.

Readiness score (0-100)
    The share of cryptographic uses already in a good state, with partial credit:
    quantum-safe or post-quantum = 1.0, quantum-weakened = 0.6, needs review = 0.5,
    quantum-vulnerable = 0.2, broken today = 0. Low-confidence findings are excluded.
"""
from __future__ import annotations

import datetime as dt
from collections import Counter, defaultdict

from . import catalog as C
from .models import SOURCE_NETWORK, Finding, ScanResult

BASE = {
    C.CLASSICALLY_BROKEN: 80,
    C.QUANTUM_WEAKENED: 30,
    C.UNKNOWN: 25,
    C.QUANTUM_SAFE: 0,
    C.PQC: 0,
}
QV_BASE = {C.KEY_EXCHANGE: 70, C.ENCRYPTION: 70, C.MIXED: 65, C.SIGNATURE: 55}
CREDIT = {C.QUANTUM_SAFE: 1.0, C.PQC: 1.0, C.QUANTUM_WEAKENED: 0.6, C.UNKNOWN: 0.5,
          C.QUANTUM_VULNERABLE: 0.2, C.CLASSICALLY_BROKEN: 0.0}
CONF_MULT = {"high": 1.0, "medium": 0.85, "low": 0.6}

PRIORITIES = ["Critical", "High", "Medium", "Low", "Info"]


def band(score: int) -> str:
    if score >= 85:
        return "Critical"
    if score >= 70:
        return "High"
    if score >= 40:
        return "Medium"
    if score >= 1:
        return "Low"
    return "Info"


def readiness_band(score: int) -> str:
    if score >= 90:
        return "Ready"
    if score >= 70:
        return "Advanced"
    if score >= 40:
        return "Developing"
    return "Early"


def score_finding(f: Finding, shelf_life: int, migration_years: int, threat_year: int,
                  today: dt.date | None = None) -> None:
    today = today or dt.date.today()
    alg = f.algorithm
    reasons: list[str] = []
    if alg.status == C.QUANTUM_VULNERABLE:
        score = QV_BASE.get(alg.function, 65)
        reasons.append(f"{alg.name} can be broken by a large quantum computer")
    else:
        score = BASE.get(alg.status, 25)
        if alg.status == C.CLASSICALLY_BROKEN:
            reasons.append(f"{alg.name} is unsafe today, without any quantum computer")
        elif alg.status == C.QUANTUM_WEAKENED:
            reasons.append(f"{alg.name} has reduced strength against quantum attacks")
        elif alg.status == C.UNKNOWN:
            reasons.append("Needs manual review")
        elif alg.status == C.PQC:
            reasons.append("Already post-quantum")
        else:
            reasons.append("Quantum-safe with current knowledge")

    years_to_threat = threat_year - today.year
    if alg.status == C.QUANTUM_VULNERABLE and alg.function in (C.KEY_EXCHANGE, C.ENCRYPTION, C.MIXED):
        if shelf_life + migration_years > years_to_threat:
            score += 15
            reasons.append(f"Data kept {shelf_life} yrs + {migration_years} yrs to migrate passes {threat_year}: "
                           "exposed to 'harvest now, decrypt later'")
    if f.key_size and f.algorithm_id in ("rsa", "rsa-enc", "rsa-sig", "dsa", "dh") and f.key_size < 2048:
        score += 15
        reasons.append(f"{f.key_size}-bit key is below today's 2048-bit minimum")
    if alg.status == C.QUANTUM_VULNERABLE and alg.function in (C.SIGNATURE, C.MIXED):
        is_ca = f.detail.get("is_ca")
        nva = f.detail.get("not_after")
        long_lived = False
        if nva:
            try:
                long_lived = int(nva[:4]) >= threat_year
            except ValueError:
                pass
        if is_ca or long_lived:
            score += 15
            reasons.append("CA or certificate valid past " + str(threat_year) if long_lived else "Certificate authority key")
    if f.source == SOURCE_NETWORK and score > 0:
        score += 10
        reasons.append("Seen on a live network endpoint")
    if f.detail.get("role") == "private key" and f.detail.get("encrypted") is False or f.detail.get("unprotected"):
        score += 10
        reasons.append("Private key stored unencrypted")
    score = round(score * CONF_MULT.get(f.confidence, 1.0))
    if f.confidence != "high" and score:
        reasons.append(f"{f.confidence} confidence")
    f.risk_score = max(0, min(100, score))
    f.priority = band(f.risk_score)
    f.rationale = "; ".join(reasons)


def score_all(result: ScanResult) -> None:
    s = result.settings
    for f in result.findings:
        score_finding(f, s["shelf_life"], s["migration_years"], s["threat_year"])
    result.findings.sort(key=lambda f: (-f.risk_score, f.source, f.location, f.line or 0))
    result.stats = build_stats(result)


def build_stats(result: ScanResult) -> dict:
    fs = result.findings
    counted = [f for f in fs if f.confidence != "low"]
    by_status = Counter(f.status for f in fs)
    by_priority = Counter(f.priority for f in fs)
    by_source_status: dict[str, Counter] = defaultdict(Counter)
    for f in fs:
        by_source_status[f.source][f.status] += 1
    algs = Counter(f.algorithm.name for f in fs if f.status not in (C.QUANTUM_SAFE, C.PQC))
    readiness = round(100 * sum(CREDIT.get(f.status, 0.5) for f in counted) / len(counted)) if counted else 0
    eps = result.endpoints
    reachable = [e for e in eps if e.reachable]
    certs = {}
    for f in fs:
        if f.detail.get("role") == "certificate public key":
            certs[(f.location, f.detail.get("serial"))] = f
    qv_certs = [f for f in certs.values() if f.status == C.QUANTUM_VULNERABLE]
    long_qv = [f for f in qv_certs if (f.detail.get("not_after") or "0")[:4] >= str(result.settings["threat_year"])]
    return {
        "total": len(fs),
        "counted": len(counted),
        "readiness": readiness,
        "readiness_band": readiness_band(readiness),
        "by_status": {k: by_status.get(k, 0) for k in
                      (C.CLASSICALLY_BROKEN, C.QUANTUM_VULNERABLE, C.QUANTUM_WEAKENED, C.UNKNOWN, C.QUANTUM_SAFE, C.PQC)},
        "by_priority": {p: by_priority.get(p, 0) for p in PRIORITIES},
        "by_source_status": {k: dict(v) for k, v in by_source_status.items()},
        "top_algorithms": algs.most_common(10),
        "endpoints_total": len(eps),
        "endpoints_reachable": len(reachable),
        "endpoints_pq": sum(1 for e in reachable if e.pq_ready),
        "endpoints_old_tls": sum(1 for e in reachable if e.protocols.get("TLS 1.0") or e.protocols.get("TLS 1.1")),
        "certs_total": len(certs),
        "certs_qv": len(qv_certs),
        "certs_long_lived_qv": len(long_qv),
        "locations": len({f.location for f in fs}),
    }


# ---------------------------------------------------------------------------
# Roadmap
# ---------------------------------------------------------------------------
def _examples(fs: list[Finding], n: int = 4) -> list[str]:
    seen, out = set(), []
    for f in fs:
        loc = f"{f.location}:{f.line}" if f.line else f.location
        if loc in seen:
            continue
        seen.add(loc)
        out.append(loc)
        if len(out) >= n:
            break
    return out


def build_roadmap(result: ScanResult) -> list[dict]:
    fs = [f for f in result.findings if f.confidence != "low" or f.status == C.CLASSICALLY_BROKEN]
    ty = result.settings["threat_year"]
    phases = []

    # Phase 1
    p1 = []
    broken = [f for f in fs if f.status == C.CLASSICALLY_BROKEN]
    old_tls = [f for f in broken if f.algorithm_id in ("tls1.0", "tls1.1", "ssl3")]
    weak_algs = [f for f in broken if f not in old_tls]
    if old_tls:
        p1.append({"action": "Switch off TLS 1.0, TLS 1.1 and SSL 3.0", "count": len(old_tls),
                   "examples": _examples(old_tls)})
    if weak_algs:
        names = sorted({f.algorithm.name for f in weak_algs})
        p1.append({"action": "Replace algorithms that are broken today: " + ", ".join(names),
                   "count": len(weak_algs), "examples": _examples(weak_algs)})
    no_pq = [e for e in result.endpoints if e.reachable and not e.pq_ready]
    if no_pq:
        p1.append({"action": "Enable hybrid post-quantum key exchange (X25519MLKEM768) on web servers, "
                             "load balancers and CDNs", "count": len(no_pq),
                   "examples": [e.target for e in no_pq[:4]]})
    small = [f for f in fs if f.key_size and f.key_size < 2048 and f.algorithm.family in ("RSA", "DSA", "Finite-field DH")]
    if small:
        p1.append({"action": "Retire RSA, DSA and DH keys below 2048 bits", "count": len(small),
                   "examples": _examples(small)})
    unenc = [f for f in fs if f.detail.get("role") == "private key" and
             (f.detail.get("encrypted") is False or f.detail.get("unprotected"))]
    if unenc:
        p1.append({"action": "Move unencrypted private keys into a vault or HSM and rotate them",
                   "count": len(unenc), "examples": _examples(unenc)})
    phases.append({"name": "Now (0-3 months)", "goal": "Fix what is broken today and protect data in transit",
                   "actions": p1})

    # Phase 2
    p2 = []
    kex = [f for f in fs if f.status == C.QUANTUM_VULNERABLE and f.algorithm.function in (C.KEY_EXCHANGE, C.ENCRYPTION, C.MIXED)
           and f.source != SOURCE_NETWORK]
    if kex:
        p2.append({"action": "Move application key exchange and encryption to ML-KEM (hybrid during transition)",
                   "count": len(kex), "examples": _examples(kex)})
    weak = [f for f in fs if f.status == C.QUANTUM_WEAKENED]
    if weak:
        p2.append({"action": "Raise symmetric strength: AES-256, SHA-384, TLS 1.3", "count": len(weak),
                   "examples": _examples(weak)})
    review = [f for f in fs if f.status == C.UNKNOWN]
    if review:
        p2.append({"action": "Confirm key sizes and open the keystores flagged for manual review",
                   "count": len(review), "examples": _examples(review)})
    p2.append({"action": "Build crypto-agility: route crypto through one shared library or service so algorithms "
                         "can be swapped by configuration", "count": None, "examples": []})
    p2.append({"action": "Ask key vendors (core banking, card, HSM, cloud) for their post-quantum roadmaps",
               "count": None, "examples": []})
    phases.append({"name": "Next (3-12 months)", "goal": "Make key exchange quantum-safe inside applications",
                   "actions": p2})

    # Phase 3
    p3 = []
    sig = [f for f in fs if f.status == C.QUANTUM_VULNERABLE and f.algorithm.function == C.SIGNATURE]
    if sig:
        p3.append({"action": "Plan signature migration to ML-DSA (SLH-DSA for long-lived roots)",
                   "count": len(sig), "examples": _examples(sig)})
    ca = [f for f in fs if f.detail.get("is_ca") and f.status == C.QUANTUM_VULNERABLE]
    long_lived = [f for f in fs if f.detail.get("role") == "certificate public key" and f.status == C.QUANTUM_VULNERABLE
                  and (f.detail.get("not_after") or "0")[:4] >= str(ty)]
    if ca or long_lived:
        p3.append({"action": f"Re-plan the PKI: CAs and certificates valid past {ty} need post-quantum successors",
                   "count": len({f.location for f in ca + long_lived}), "examples": _examples(ca + long_lived)})
    p3.append({"action": "Move code signing and document signing to post-quantum algorithms", "count": None,
               "examples": []})
    phases.append({"name": "Later (12-36 months)", "goal": "Move signatures and PKI to post-quantum", "actions": p3})

    phases.append({"name": "Ongoing", "goal": "Keep the inventory current", "actions": [
        {"action": "Add this scan to CI/CD and rescan every quarter; track the readiness score over time",
         "count": None, "examples": []}]})
    return phases
