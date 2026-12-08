"""Data model shared by all scanners."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any

from . import catalog

SOURCE_CODE = "code"
SOURCE_CERT = "certificate"
SOURCE_KEY = "key"
SOURCE_NETWORK = "network"
SOURCE_CONFIG = "config"


@dataclass
class Finding:
    source: str                 # code | certificate | key | network | config
    algorithm_id: str           # key into catalog.CATALOG
    location: str               # file path, or host:port
    line: int | None = None
    evidence: str = ""          # short snippet / observed value (never key material)
    key_size: int | None = None
    confidence: str = "high"    # high | medium | low
    detail: dict[str, Any] = field(default_factory=dict)
    # Filled by scoring
    risk_score: int = 0
    priority: str = ""
    rationale: str = ""

    @property
    def algorithm(self) -> catalog.Algorithm:
        return catalog.get(self.algorithm_id)

    @property
    def status(self) -> str:
        return self.algorithm.status

    @property
    def fid(self) -> str:
        raw = f"{self.source}|{self.algorithm_id}|{self.location}|{self.line}|{self.evidence}"
        return hashlib.sha1(raw.encode(), usedforsecurity=False).hexdigest()[:12]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        alg = self.algorithm
        d.update(
            id=self.fid,
            algorithm=alg.name,
            family=alg.family,
            status=alg.status,
            status_label=catalog.STATUS_LABELS.get(alg.status, alg.status),
            function=alg.function,
            replacement=alg.replacement,
        )
        return d


@dataclass
class Endpoint:
    """Summary of one scanned TLS endpoint (findings are recorded separately)."""
    target: str
    reachable: bool
    error: str = ""
    negotiated_protocol: str = ""
    negotiated_cipher: str = ""
    protocols: dict[str, bool] = field(default_factory=dict)
    pq_groups: dict[str, bool | None] = field(default_factory=dict)
    cert_subject: str = ""
    cert_key: str = ""
    cert_sig_alg: str = ""
    cert_not_after: str = ""

    @property
    def pq_ready(self) -> bool:
        return any(v for v in self.pq_groups.values())

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["pq_ready"] = self.pq_ready
        return d


@dataclass
class ScanResult:
    client: str
    scanned_at: str
    findings: list[Finding] = field(default_factory=list)
    endpoints: list[Endpoint] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)
    settings: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
