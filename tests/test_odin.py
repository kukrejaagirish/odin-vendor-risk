"""Unit tests for O.D.I.N. v1.0.0 Third-Party Vendor Cyber Risk Assessment System."""

from __future__ import annotations

import io
import json
import unittest
from pathlib import Path

from odin_tprm.engines.governance_gate import VendorGovernanceEngine
from odin_tprm.engines.vendor_auditor import VendorRiskAuditor
from odin_tprm.mcp_server import OdinMCPServer
from odin_tprm.models import VendorProfile

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"


class TestOdinTPRM(unittest.TestCase):
    """Comprehensive tests for TPRM rules, Governance Gate, and MCP JSON-RPC 2.0 server."""

    def setUp(self) -> None:
        self.auditor = VendorRiskAuditor()
        self.governance = VendorGovernanceEngine()
        self.mcp = OdinMCPServer()

    def test_01_rule_tprm_001_missing_certifications(self) -> None:
        """ODIN-TPRM-001 triggers for Tier-1/2 vendor with PII/PCI without valid SOC 2 Type II or ISO 27001."""
        profile = VendorProfile.from_dict(
            {
                "vendor_id": "VND-T1",
                "name": "Uncertified Pay",
                "tier": "Tier-1",
                "data_classifications": ["PII", "PCI"],
                "certifications": [
                    {"name": "SOC 2 Type II", "status": "expired", "valid": False, "expiry_date": "2024-01-01"}
                ],
                "security_posture": {
                    "encryption_at_rest": True,
                    "encryption_in_transit": True,
                    "sso_enforced": True,
                    "mfa_enforced": True,
                    "bcp_tested": True,
                    "rto_hours": 4,
                },
            }
        )
        findings = self.auditor.audit(profile)
        rule_ids = [f.rule_id for f in findings]
        self.assertEqual(rule_ids, ["ODIN-TPRM-001"])
        self.assertEqual(findings[0].severity, "CRITICAL")

    def test_02_rule_tprm_002_unpatched_cves_and_breach(self) -> None:
        """ODIN-TPRM-002 triggers on unpatched CVSS >= 9.0 CVEs and undisclosed recent breach."""
        profile = VendorProfile.from_dict(
            {
                "vendor_id": "VND-T2",
                "name": "VulnVendor",
                "tier": "Tier-3",
                "data_classifications": ["PUBLIC"],
                "cves": [{"cve_id": "CVE-2025-9999", "cvss": 9.8, "patched": False, "component": "API"}],
                "breach_history": [
                    {"incident_id": "INC-1", "months_ago": 4, "disclosed": False, "remediation_attested": False}
                ],
                "security_posture": {
                    "encryption_at_rest": True,
                    "encryption_in_transit": True,
                    "sso_enforced": True,
                    "mfa_enforced": True,
                    "bcp_tested": True,
                    "rto_hours": 8,
                },
            }
        )
        findings = self.auditor.audit(profile)
        self.assertEqual([f.rule_id for f in findings], ["ODIN-TPRM-002"])
        self.assertEqual(findings[0].severity, "CRITICAL")

    def test_03_rule_tprm_003_posture_and_bcp_rto(self) -> None:
        """ODIN-TPRM-003 triggers on missing MFA/encryption or Tier-1 RTO > 24h."""
        profile = VendorProfile.from_dict(
            {
                "vendor_id": "VND-T3",
                "name": "WeakPosture SaaS",
                "tier": "Tier-1",
                "data_classifications": ["INTERNAL"],
                "security_posture": {
                    "encryption_at_rest": False,
                    "encryption_in_transit": True,
                    "sso_enforced": True,
                    "mfa_enforced": False,
                    "bcp_tested": False,
                    "rto_hours": 36,
                },
            }
        )
        findings = self.auditor.audit(profile)
        self.assertEqual([f.rule_id for f in findings], ["ODIN-TPRM-003"])
        self.assertEqual(findings[0].severity, "HIGH")

    def test_04_rule_tprm_004_fourth_party_subprocessors(self) -> None:
        """ODIN-TPRM-004 triggers on unapproved subprocessors in non-compliant jurisdictions."""
        profile = VendorProfile.from_dict(
            {
                "vendor_id": "VND-T4",
                "name": "ChainRisk SaaS",
                "tier": "Tier-2",
                "data_classifications": ["PII"],
                "certifications": [{"name": "ISO/IEC 27001", "status": "valid", "valid": True}],
                "security_posture": {
                    "encryption_at_rest": True,
                    "encryption_in_transit": True,
                    "sso_enforced": True,
                    "mfa_enforced": True,
                    "bcp_tested": True,
                    "rto_hours": 8,
                },
                "subprocessors": [
                    {
                        "name": "ShadowProc",
                        "service": "Analytics",
                        "jurisdiction": "UNKNOWN",
                        "data_classifications": ["PII"],
                        "approved": False,
                    }
                ],
            }
        )
        findings = self.auditor.audit(profile)
        self.assertEqual([f.rule_id for f in findings], ["ODIN-TPRM-004"])
        self.assertEqual(findings[0].severity, "HIGH")

    def test_05_high_risk_sample_blocked_grade_f(self) -> None:
        """High-risk sample vendor triggers all 4 rules and receives BLOCKED / Grade F."""
        profile = VendorProfile.from_directory(SAMPLES_DIR / "high_risk_vendor")
        findings = self.auditor.audit(profile)
        self.assertEqual(len(findings), 4)
        scorecard = self.governance.evaluate(profile, findings)
        self.assertEqual(scorecard.gate_decision, "BLOCKED")
        self.assertEqual(scorecard.grade, "F")
        self.assertEqual(scorecard.risk_index, 0)
        self.assertEqual(len(scorecard.questionnaire), 4)
        self.assertEqual(len(scorecard.contract_clauses), 4)

    def test_06_conditional_gate_decision(self) -> None:
        """Vendor with a single HIGH finding (score 80) receives CONDITIONAL / Grade B."""
        profile = VendorProfile.from_dict(
            {
                "vendor_id": "VND-COND",
                "name": "ConditionalCloud",
                "tier": "Tier-2",
                "data_classifications": ["PII"],
                "certifications": [{"name": "SOC 2 Type II", "status": "valid", "valid": True}],
                "security_posture": {
                    "encryption_at_rest": True,
                    "encryption_in_transit": True,
                    "sso_enforced": False,
                    "mfa_enforced": True,
                    "bcp_tested": True,
                    "rto_hours": 12,
                },
            }
        )
        findings = self.auditor.audit(profile)
        scorecard = self.governance.evaluate(profile, findings)
        self.assertEqual(scorecard.risk_index, 80)
        self.assertEqual(scorecard.grade, "B")
        self.assertEqual(scorecard.gate_decision, "CONDITIONAL")

    def test_07_compliant_sample_approved_100_a_plus(self) -> None:
        """Compliant sample vendor scores 100/100, Grade A+, APPROVED, with 0 findings."""
        profile = VendorProfile.from_directory(SAMPLES_DIR / "compliant_vendor")
        findings = self.auditor.audit(profile)
        self.assertEqual(len(findings), 0)
        scorecard = self.governance.evaluate(profile, findings)
        self.assertEqual(scorecard.risk_index, 100)
        self.assertEqual(scorecard.grade, "A+")
        self.assertEqual(scorecard.gate_decision, "APPROVED")

    def test_08_mcp_jsonrpc_initialize_list_and_call(self) -> None:
        """MCP JSON-RPC 2.0 server handles initialize, tools/list, and all 3 tools/call requests."""
        stream_in = io.StringIO(
            "\n".join(
                [
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                    json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                    json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {
                                "name": "odin_assess_vendor_risk",
                                "arguments": {"vendor_dir": str(SAMPLES_DIR / "high_risk_vendor")},
                            },
                        }
                    ),
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {
                                "name": "odin_audit_subprocessors",
                                "arguments": {"vendor_dir": str(SAMPLES_DIR / "high_risk_vendor")},
                            },
                        }
                    ),
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 5,
                            "method": "tools/call",
                            "params": {
                                "name": "odin_generate_tprm_gate",
                                "arguments": {"vendor_dir": str(SAMPLES_DIR / "compliant_vendor")},
                            },
                        }
                    ),
                ]
            )
            + "\n"
        )
        stream_out = io.StringIO()
        self.mcp.serve_stdio(stdin=stream_in, stdout=stream_out)

        responses = [json.loads(line) for line in stream_out.getvalue().strip().splitlines()]
        self.assertEqual(len(responses), 5)

        # 1: initialize
        self.assertEqual(responses[0]["id"], 1)
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "odin-vendor-risk")

        # 2: tools/list
        tool_names = [t["name"] for t in responses[1]["result"]["tools"]]
        self.assertEqual(
            tool_names,
            ["odin_assess_vendor_risk", "odin_audit_subprocessors", "odin_generate_tprm_gate"],
        )

        # 3: odin_assess_vendor_risk
        assess_payload = json.loads(responses[2]["result"]["content"][0]["text"])
        self.assertEqual(assess_payload["findings_count"], 4)

        # 4: odin_audit_subprocessors
        sub_payload = json.loads(responses[3]["result"]["content"][0]["text"])
        self.assertEqual(sub_payload["flagged_count"], 2)

        # 5: odin_generate_tprm_gate (compliant)
        gate_payload = json.loads(responses[4]["result"]["content"][0]["text"])
        self.assertEqual(gate_payload["gate_decision"], "APPROVED")
        self.assertEqual(gate_payload["grade"], "A+")
        self.assertEqual(gate_payload["risk_index"], 100)


if __name__ == "__main__":
    unittest.main()
