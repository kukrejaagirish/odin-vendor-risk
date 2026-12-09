"""Third-party vendor cyber risk auditor (O.D.I.N. TPRM Rules Engine)."""

from __future__ import annotations

from typing import Any

from odin_tprm.models import Finding, VendorProfile

SENSITIVE_DATA_CLASSES = {"PII", "PCI", "PCI-DSS", "FINANCIAL", "PHI", "PAYMENT", "CARDHOLDER"}
HIGH_CRITICAL_TIERS = {"TIER-1", "TIER_1", "CRITICAL", "TIER-2", "TIER_2", "HIGH"}
TIER_1_LABELS = {"TIER-1", "TIER_1", "CRITICAL"}
NON_COMPLIANT_JURISDICTIONS = {"RU", "KP", "IR", "BY", "SY", "CN", "UNKNOWN", "UNSPECIFIED"}


class VendorRiskAuditor:
    """Audits third-party vendor cyber risk against ISO 27001, NIST SP 800-161, DORA, and RBI."""

    def audit(self, profile: VendorProfile) -> list[Finding]:
        """Run all TPRM rules against a VendorProfile and return findings."""
        findings: list[Finding] = []
        for check in (
            self._check_certifications_and_assurance,
            self._check_cves_and_breach_history,
            self._check_technical_posture_and_bcp,
            self._check_fourth_party_supply_chain,
        ):
            finding = check(profile)
            if finding is not None:
                findings.append(finding)
        return findings

    def audit_subprocessors(self, profile: VendorProfile) -> dict[str, Any]:
        """Focused fourth-party subprocessor & concentration risk audit."""
        regulated = set(profile.data_classifications) & SENSITIVE_DATA_CLASSES
        flagged_subprocessors: list[dict[str, Any]] = []

        for sub in profile.subprocessors:
            reasons: list[str] = []
            sub_regulated = set(sub.data_classifications) & SENSITIVE_DATA_CLASSES
            if not sub.approved:
                reasons.append("Unapproved fourth-party subprocessor")
            if sub.jurisdiction in NON_COMPLIANT_JURISDICTIONS or (
                profile.allowed_jurisdictions
                and sub.jurisdiction not in profile.allowed_jurisdictions
            ):
                reasons.append(f"Non-compliant jurisdiction ({sub.jurisdiction})")
            if sub.concentration_risk:
                reasons.append("Fourth-party single-point concentration risk")
            if sub_regulated and not sub.approved:
                reasons.append(f"Hosts regulated data ({', '.join(sorted(sub_regulated))}) without approval")

            if reasons:
                flagged_subprocessors.append(
                    {
                        "name": sub.name,
                        "service": sub.service,
                        "jurisdiction": sub.jurisdiction,
                        "approved": sub.approved,
                        "data_classifications": sub.data_classifications,
                        "reasons": reasons,
                    }
                )

        finding = self._check_fourth_party_supply_chain(profile)
        return {
            "vendor_id": profile.vendor_id,
            "vendor_name": profile.name,
            "regulated_data_scope": sorted(regulated),
            "total_subprocessors": len(profile.subprocessors),
            "flagged_count": len(flagged_subprocessors),
            "single_vendor_concentration_pct": profile.single_vendor_concentration_pct,
            "flagged_subprocessors": flagged_subprocessors,
            "finding": finding.to_dict() if finding else None,
        }

    def _check_certifications_and_assurance(self, profile: VendorProfile) -> Finding | None:
        """ODIN-TPRM-001: High/Critical-tier vendor processing PII/PCI/financial without valid SOC 2 Type II or ISO 27001."""
        tier_norm = profile.tier.strip().upper()
        is_high_tier = tier_norm in HIGH_CRITICAL_TIERS
        sensitive = sorted(set(profile.data_classifications) & SENSITIVE_DATA_CLASSES)

        if not (is_high_tier and sensitive):
            return None

        has_valid_assurance = False
        cert_evidence: list[str] = []
        for cert in profile.certifications:
            cname = cert.name.upper()
            is_target_cert = ("SOC 2" in cname and "II" in cname) or ("SOC2" in cname and "II" in cname) or ("ISO 27001" in cname) or ("ISO/IEC 27001" in cname)
            if is_target_cert and cert.valid and cert.status == "valid":
                has_valid_assurance = True
            else:
                cert_evidence.append(
                    f"{cert.name}: status={cert.status}, valid={cert.valid}"
                    + (f", expired={cert.expiry_date}" if cert.expiry_date else "")
                )

        if has_valid_assurance:
            return None

        if not cert_evidence:
            cert_evidence.append("No SOC 2 Type II or ISO/IEC 27001 attestation provided")

        return Finding(
            rule_id="ODIN-TPRM-001",
            title="Missing Valid SOC 2 Type II or ISO 27001 Assurance for Sensitive Data Tier",
            severity="CRITICAL",
            framework="ISO 27001 A.5.19 / RBI IT Outsourcing",
            description=(
                f"{profile.tier} vendor '{profile.name}' processes regulated data "
                f"({', '.join(sensitive)}) without a current, valid SOC 2 Type II or ISO/IEC 27001 certification."
            ),
            evidence=cert_evidence,
            remediation=(
                "Obtain an unredacted, current SOC 2 Type II report (with bridge letter if >90 days) "
                "or accredited ISO/IEC 27001:2022 certificate before production data onboarding."
            ),
        )

    def _check_cves_and_breach_history(self, profile: VendorProfile) -> Finding | None:
        """ODIN-TPRM-002: Unpatched critical CVEs (CVSS >= 9.0) or undisclosed breach within 12 months without remediation attestation."""
        evidence: list[str] = []

        for cve in profile.cves:
            if not cve.patched and cve.cvss >= 9.0:
                evidence.append(
                    f"Unpatched Critical CVE {cve.cve_id} (CVSS {cve.cvss:.1f}) on {cve.component or 'vendor stack'}"
                )

        for breach in profile.breach_history:
            if breach.months_ago <= 12 and (not breach.disclosed or not breach.remediation_attested):
                evidence.append(
                    f"Recent breach {breach.incident_id} ({breach.months_ago}m ago): "
                    f"disclosed={breach.disclosed}, remediation_attested={breach.remediation_attested}"
                )

        if not evidence:
            return None

        return Finding(
            rule_id="ODIN-TPRM-002",
            title="Unpatched Critical CVEs or Unattested Recent Security Breach",
            severity="CRITICAL",
            framework="NIST SP 800-161",
            description=(
                f"Vendor '{profile.name}' exhibits unpatched critical vulnerabilities (CVSS >= 9.0) "
                "and/or an undisclosed or unattested security breach within the past 12 months."
            ),
            evidence=evidence,
            remediation=(
                "Require emergency patching of all CVSS >= 9.0 vulnerabilities with independent verification "
                "and a formal CISO-signed breach root-cause & remediation attestation."
            ),
        )

    def _check_technical_posture_and_bcp(self, profile: VendorProfile) -> Finding | None:
        """ODIN-TPRM-003: Missing encryption at rest/transit, missing SSO/MFA, or untested BCP/DR (rto_hours > 24 for Tier-1)."""
        posture = profile.security_posture
        tier_norm = profile.tier.strip().upper()
        is_tier_1 = tier_norm in TIER_1_LABELS
        evidence: list[str] = []

        if not posture.encryption_at_rest:
            evidence.append("Encryption at rest is NOT enforced")
        if not posture.encryption_in_transit:
            evidence.append("Encryption in transit (TLS 1.2+/1.3) is NOT enforced")
        if not posture.sso_enforced:
            evidence.append("Enterprise SSO (SAML 2.0 / OIDC) is NOT enforced")
        if not posture.mfa_enforced:
            evidence.append("Multi-Factor Authentication (MFA) is NOT enforced")
        if not posture.bcp_tested:
            evidence.append("BCP/DR plan has NOT been tested within the last 12 months")
        if is_tier_1 and posture.rto_hours > 24:
            evidence.append(f"Tier-1 RTO ({posture.rto_hours}h) exceeds maximum 24h threshold")

        if not evidence:
            return None

        return Finding(
            rule_id="ODIN-TPRM-003",
            title="Deficient Encryption, Identity Controls, or Business Continuity Posture",
            severity="HIGH",
            framework="DORA / RBI",
            description=(
                f"Vendor '{profile.name}' fails baseline technical resilience controls across "
                "cryptography, identity/access management, or business continuity/disaster recovery."
            ),
            evidence=evidence,
            remediation=(
                "Enforce AES-256 encryption at rest, TLS 1.2+ in transit, SAML/OIDC SSO with phishing-resistant MFA, "
                "and complete an annual BCP/DR failover test meeting Tier-1 RTO <= 24h."
            ),
        )

    def _check_fourth_party_supply_chain(self, profile: VendorProfile) -> Finding | None:
        """ODIN-TPRM-004: Fourth-party concentration / unapproved subprocessor hosting regulated data in non-compliant jurisdictions."""
        evidence: list[str] = []

        if profile.single_vendor_concentration_pct >= 70.0:
            evidence.append(
                f"High vendor concentration risk: {profile.single_vendor_concentration_pct:.0f}% critical workload dependency"
            )

        for sub in profile.subprocessors:
            sub_regulated = set(sub.data_classifications) & SENSITIVE_DATA_CLASSES
            non_compliant_geo = (
                sub.jurisdiction in NON_COMPLIANT_JURISDICTIONS
                or (profile.allowed_jurisdictions and sub.jurisdiction not in profile.allowed_jurisdictions)
            )
            if not sub.approved and sub_regulated:
                evidence.append(
                    f"Unapproved subprocessor '{sub.name}' ({sub.service}) hosting {', '.join(sorted(sub_regulated))} in {sub.jurisdiction}"
                )
            elif non_compliant_geo and sub_regulated:
                evidence.append(
                    f"Subprocessor '{sub.name}' hosting {', '.join(sorted(sub_regulated))} in non-compliant jurisdiction '{sub.jurisdiction}'"
                )
            elif sub.concentration_risk:
                evidence.append(
                    f"Fourth-party concentration risk identified on subprocessor '{sub.name}' ({sub.service})"
                )

        if not evidence:
            return None

        return Finding(
            rule_id="ODIN-TPRM-004",
            title="Fourth-Party Concentration & Unapproved Subprocessor Jurisdiction Risk",
            severity="HIGH",
            framework="Supply Chain / DORA Art. 28",
            description=(
                f"Vendor '{profile.name}' relies on unapproved fourth-party subprocessors, non-compliant "
                "data residency jurisdictions, or excessive supply-chain concentration."
            ),
            evidence=evidence,
            remediation=(
                "Remove or formally approve subprocessors via DPA, restrict regulated data to approved jurisdictions, "
                "and establish a fourth-party exit/failover strategy."
            ),
        )
