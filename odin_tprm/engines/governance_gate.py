"""Vendor Governance Gate Engine: Risk Index, Grade, Onboarding Gate, Questionnaires & Contract Clauses."""

from __future__ import annotations

from typing import Any

from odin_tprm.models import Finding, RemediationAction, TPRMScorecard, VendorProfile

SEVERITY_PENALTY = {
    "CRITICAL": 30,
    "HIGH": 20,
    "MEDIUM": 10,
    "LOW": 5,
}

RULE_QUESTIONNAIRE_MAP: dict[str, dict[str, Any]] = {
    "ODIN-TPRM-001": {
        "owner": "Vendor Compliance / GRC",
        "due_days": 14,
        "question": (
            "Please provide your current, unredacted SOC 2 Type II report (including bridge letter if >90 days) "
            "or accredited ISO/IEC 27001:2022 certificate covering the in-scope production environment."
        ),
        "contract_clause": (
            "Section 12.1 (Independent Security Assurance): Vendor shall maintain valid SOC 2 Type II and/or "
            "ISO/IEC 27001 certification throughout the Term and furnish annual audit attestations within 30 days of issuance "
            "(aligned with ISO 27001 A.5.19 & RBI IT Outsourcing Directions)."
        ),
    },
    "ODIN-TPRM-002": {
        "owner": "Vendor CISO / Vulnerability Management",
        "due_days": 7,
        "question": (
            "Confirm remediation status and patch verification evidence for all CVSS >= 9.0 vulnerabilities, "
            "and provide a CISO-signed root-cause & containment attestation for any security incidents in the past 12 months."
        ),
        "contract_clause": (
            "Section 12.2 (Vulnerability SLA & Breach Notification): Vendor shall remediate Critical (CVSS >= 9.0) "
            "vulnerabilities within 72 hours and notify Client within 24 hours of any confirmed or suspected security incident "
            "(aligned with NIST SP 800-161)."
        ),
    },
    "ODIN-TPRM-003": {
        "owner": "Vendor Infrastructure & SecOps",
        "due_days": 15,
        "question": (
            "Provide architectural evidence of AES-256 encryption at rest, TLS 1.2+/1.3 in transit, mandatory SSO + MFA "
            "for all administrative and user access, and your latest BCP/DR failover test report demonstrating RTO <= 24h."
        ),
        "contract_clause": (
            "Section 12.3 (Technical Safeguards & Operational Resilience): Vendor shall enforce encryption at rest and in transit, "
            "SAML/OIDC SSO with MFA, and conduct annual BCP/DR testing with Tier-1 RTO <= 24 hours "
            "(aligned with EU DORA & RBI Cyber Resilience Framework)."
        ),
    },
    "ODIN-TPRM-004": {
        "owner": "Vendor Legal & Supply Chain Risk",
        "due_days": 15,
        "question": (
            "Submit a complete fourth-party subprocessor register including data types processed, hosting jurisdictions, "
            "and exit/concentration mitigation plans; confirm removal of any unapproved or non-compliant subprocessors."
        ),
        "contract_clause": (
            "Section 12.4 (Subprocessor & Data Residency Governance): Vendor shall not onboard or transfer regulated data "
            "to any fourth-party subprocessor without 30 days prior written consent from Client and strict adherence to "
            "approved data residency jurisdictions (aligned with DORA Art. 28)."
        ),
    },
}


class VendorGovernanceEngine:
    """Computes Vendor Risk Index, Grade, Onboarding Gate, and Remediation Artifacts."""

    def evaluate(self, profile: VendorProfile, findings: list[Finding]) -> TPRMScorecard:
        """Evaluate findings into a TPRMScorecard with gate decision and contractual clauses."""
        penalty = sum(SEVERITY_PENALTY.get(f.severity.upper(), 10) for f in findings)
        risk_index = max(0, min(100, 100 - penalty))

        has_critical = any(f.severity.upper() == "CRITICAL" for f in findings)
        has_high = any(f.severity.upper() == "HIGH" for f in findings)

        if has_critical or risk_index < 55:
            gate_decision = "BLOCKED"
        elif has_high or risk_index < 85:
            gate_decision = "CONDITIONAL"
        else:
            gate_decision = "APPROVED"

        grade = self._compute_grade(risk_index, gate_decision)

        remediation_actions: list[RemediationAction] = []
        questionnaire: list[dict[str, Any]] = []
        contract_clauses: list[dict[str, Any]] = []

        for idx, finding in enumerate(findings, start=1):
            meta = RULE_QUESTIONNAIRE_MAP.get(finding.rule_id, {})
            owner = meta.get("owner", "Vendor Security Team")
            due_days = int(meta.get("due_days", 30))
            question = meta.get("question", finding.remediation)
            clause = meta.get("contract_clause", finding.remediation)

            action_id = f"REM-{idx:03d}"
            remediation_actions.append(
                RemediationAction(
                    action_id=action_id,
                    rule_id=finding.rule_id,
                    priority=finding.severity,
                    owner=owner,
                    question=question,
                    contract_clause=clause,
                    due_days=due_days,
                )
            )
            questionnaire.append(
                {
                    "item_id": f"Q-{idx:03d}",
                    "rule_id": finding.rule_id,
                    "priority": finding.severity,
                    "owner": owner,
                    "due_days": due_days,
                    "question": question,
                }
            )
            contract_clauses.append(
                {
                    "clause_id": f"ADDENDUM-{idx:03d}",
                    "rule_id": finding.rule_id,
                    "framework": finding.framework,
                    "clause": clause,
                }
            )

        if not findings:
            summary = (
                f"Vendor '{profile.name}' ({profile.tier}) passed all O.D.I.N. TPRM controls "
                f"with Risk Index {risk_index}/100 (Grade {grade}). Cleared for onboarding."
            )
        else:
            summary = (
                f"Vendor '{profile.name}' ({profile.tier}) scored {risk_index}/100 (Grade {grade}) "
                f"with {len(findings)} finding(s). Onboarding Gate: {gate_decision}."
            )

        return TPRMScorecard(
            vendor_id=profile.vendor_id,
            vendor_name=profile.name,
            vendor_tier=profile.tier,
            risk_index=risk_index,
            grade=grade,
            gate_decision=gate_decision,
            findings=findings,
            remediation_actions=remediation_actions,
            questionnaire=questionnaire,
            contract_clauses=contract_clauses,
            summary=summary,
        )

    @staticmethod
    def _compute_grade(risk_index: int, gate_decision: str) -> str:
        if risk_index >= 95:
            return "A+"
        if risk_index >= 90:
            return "A"
        if risk_index >= 80:
            return "B"
        if risk_index >= 70:
            return "C"
        if risk_index >= 55 and gate_decision != "BLOCKED":
            return "D"
        return "F"
