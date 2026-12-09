"""Data models for O.D.I.N. Third-Party Vendor Cyber Risk Assessment System."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


@dataclass
class Certification:
    """Compliance or security certification held by a vendor."""

    name: str
    valid: bool = False
    status: str = "unknown"  # valid, expired, missing, in_progress
    expiry_date: str | None = None
    scope: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Certification:
        status = str(data.get("status", "unknown")).lower()
        valid = bool(data.get("valid", status == "valid"))
        return cls(
            name=str(data.get("name", "")),
            valid=valid,
            status=status,
            expiry_date=data.get("expiry_date"),
            scope=str(data.get("scope", "")),
        )


@dataclass
class Subprocessor:
    """Fourth-party subprocessor used by the vendor."""

    name: str
    service: str = ""
    jurisdiction: str = "UNKNOWN"
    data_classifications: list[str] = field(default_factory=list)
    approved: bool = False
    concentration_risk: bool = False

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Subprocessor:
        return cls(
            name=str(data.get("name", "Unknown Subprocessor")),
            service=str(data.get("service", "")),
            jurisdiction=str(data.get("jurisdiction", "UNKNOWN")).upper(),
            data_classifications=[str(x).upper() for x in data.get("data_classifications", [])],
            approved=bool(data.get("approved", False)),
            concentration_risk=bool(data.get("concentration_risk", False)),
        )


@dataclass
class CVEEntry:
    """Known vulnerability affecting vendor-managed infrastructure or software."""

    cve_id: str
    cvss: float = 0.0
    patched: bool = True
    description: str = ""
    component: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CVEEntry:
        return cls(
            cve_id=str(data.get("cve_id", "")),
            cvss=float(data.get("cvss", 0.0)),
            patched=bool(data.get("patched", True)),
            description=str(data.get("description", "")),
            component=str(data.get("component", "")),
        )


@dataclass
class BreachRecord:
    """Historical security breach or incident involving the vendor."""

    incident_id: str
    date: str = ""
    months_ago: int = 999
    disclosed: bool = True
    remediation_attested: bool = True
    summary: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BreachRecord:
        return cls(
            incident_id=str(data.get("incident_id", "INC-UNKNOWN")),
            date=str(data.get("date", "")),
            months_ago=int(data.get("months_ago", 999)),
            disclosed=bool(data.get("disclosed", True)),
            remediation_attested=bool(data.get("remediation_attested", True)),
            summary=str(data.get("summary", "")),
        )


@dataclass
class SecurityPosture:
    """Technical security & business continuity posture of the vendor."""

    encryption_at_rest: bool = True
    encryption_in_transit: bool = True
    sso_enforced: bool = True
    mfa_enforced: bool = True
    bcp_tested: bool = True
    rto_hours: float = 4.0
    rpo_hours: float = 1.0

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SecurityPosture:
        return cls(
            encryption_at_rest=bool(data.get("encryption_at_rest", False)),
            encryption_in_transit=bool(data.get("encryption_in_transit", False)),
            sso_enforced=bool(data.get("sso_enforced", False)),
            mfa_enforced=bool(data.get("mfa_enforced", False)),
            bcp_tested=bool(data.get("bcp_tested", False)),
            rto_hours=float(data.get("rto_hours", 72.0)),
            rpo_hours=float(data.get("rpo_hours", 24.0)),
        )


@dataclass
class VendorProfile:
    """Complete third-party vendor profile for TPRM assessment."""

    vendor_id: str
    name: str
    tier: str = "Tier-2"  # Tier-1 (Critical), Tier-2 (High), Tier-3 (Medium), Tier-4 (Low)
    category: str = "SaaS"
    jurisdiction: str = "IN"
    data_classifications: list[str] = field(default_factory=list)
    certifications: list[Certification] = field(default_factory=list)
    subprocessors: list[Subprocessor] = field(default_factory=list)
    cves: list[CVEEntry] = field(default_factory=list)
    breach_history: list[BreachRecord] = field(default_factory=list)
    security_posture: SecurityPosture = field(default_factory=SecurityPosture)
    allowed_jurisdictions: list[str] = field(
        default_factory=lambda: ["IN", "US", "EU", "UK", "SG", "AU", "CA", "JP", "DE", "IE", "NL"]
    )
    single_vendor_concentration_pct: float = 0.0

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> VendorProfile:
        return cls(
            vendor_id=str(data.get("vendor_id", "VND-000")),
            name=str(data.get("name", "Unnamed Vendor")),
            tier=str(data.get("tier", "Tier-2")),
            category=str(data.get("category", "SaaS")),
            jurisdiction=str(data.get("jurisdiction", "IN")).upper(),
            data_classifications=[str(x).upper() for x in data.get("data_classifications", [])],
            certifications=[Certification.from_dict(c) for c in data.get("certifications", [])],
            subprocessors=[Subprocessor.from_dict(s) for s in data.get("subprocessors", [])],
            cves=[CVEEntry.from_dict(v) for v in data.get("cves", [])],
            breach_history=[BreachRecord.from_dict(b) for b in data.get("breach_history", [])],
            security_posture=SecurityPosture.from_dict(data.get("security_posture", {})),
            allowed_jurisdictions=[
                str(j).upper()
                for j in data.get(
                    "allowed_jurisdictions",
                    ["IN", "US", "EU", "UK", "SG", "AU", "CA", "JP", "DE", "IE", "NL"],
                )
            ],
            single_vendor_concentration_pct=float(data.get("single_vendor_concentration_pct", 0.0)),
        )

    @classmethod
    def from_directory(cls, directory: str | Path) -> VendorProfile:
        dir_path = Path(directory)
        if not dir_path.exists():
            raise FileNotFoundError(f"Vendor directory not found: {dir_path}")

        profile_file = dir_path / "vendor_profile.json"
        if not profile_file.exists():
            json_files = sorted(dir_path.glob("*.json"))
            if not json_files:
                raise FileNotFoundError(f"No vendor_profile.json or *.json found in {dir_path}")
            profile_file = json_files[0]

        with profile_file.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        return cls.from_dict(data)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    """A single TPRM compliance or security finding."""

    rule_id: str
    title: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    framework: str
    description: str
    evidence: list[str] = field(default_factory=list)
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RemediationAction:
    """Structured remediation action and vendor questionnaire item."""

    action_id: str
    rule_id: str
    priority: str
    owner: str
    question: str
    contract_clause: str
    due_days: int = 30

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TPRMScorecard:
    """Final TPRM assessment and governance gate decision."""

    vendor_id: str
    vendor_name: str
    vendor_tier: str
    risk_index: int  # 0 to 100 (100 = lowest risk / fully compliant)
    grade: str  # A+, A, B, C, D, F
    gate_decision: str  # APPROVED, CONDITIONAL, BLOCKED
    findings: list[Finding] = field(default_factory=list)
    remediation_actions: list[RemediationAction] = field(default_factory=list)
    questionnaire: list[dict[str, Any]] = field(default_factory=list)
    contract_clauses: list[dict[str, Any]] = field(default_factory=list)
    summary: str = ""
    assessed_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "vendor_id": self.vendor_id,
            "vendor_name": self.vendor_name,
            "vendor_tier": self.vendor_tier,
            "risk_index": self.risk_index,
            "grade": self.grade,
            "gate_decision": self.gate_decision,
            "findings_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "remediation_actions": [r.to_dict() for r in self.remediation_actions],
            "questionnaire": self.questionnaire,
            "contract_clauses": self.contract_clauses,
            "summary": self.summary,
            "assessed_at": self.assessed_at,
        }
