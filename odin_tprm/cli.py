"""Command-line interface for O.D.I.N. v1.0.0."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from odin_tprm import __version__
from odin_tprm.engines.governance_gate import VendorGovernanceEngine
from odin_tprm.engines.vendor_auditor import VendorRiskAuditor
from odin_tprm.mcp_server import OdinMCPServer
from odin_tprm.models import TPRMScorecard, VendorProfile

BANNER = (
    "========================================================================\n"
    "  O.D.I.N. v1.0.0 — Third-Party Vendor Cyber Risk Assessment System\n"
    "  ISO 27001 A.5.19 | NIST SP 800-161 | EU DORA | RBI IT Outsourcing\n"
    "========================================================================"
)


def _format_assess(profile: VendorProfile, scorecard: TPRMScorecard) -> str:
    lines: list[str] = [
        BANNER,
        f"Vendor      : {profile.name} ({profile.vendor_id})",
        f"Tier / Geo  : {profile.tier} | {profile.jurisdiction} | Category: {profile.category}",
        f"Data Scope  : {', '.join(profile.data_classifications) or 'NONE'}",
        f"Subprocessors: {len(profile.subprocessors)} | CVEs: {len(profile.cves)} | Breaches: {len(profile.breach_history)}",
        "------------------------------------------------------------------------",
        f"Risk Index  : {scorecard.risk_index}/100  |  Grade: {scorecard.grade}  |  Gate: {scorecard.gate_decision}",
        f"Findings    : {len(scorecard.findings)} rule(s) triggered",
        "------------------------------------------------------------------------",
    ]
    if not scorecard.findings:
        lines.append("[PASS] Zero TPRM findings. All baseline controls verified.")
    else:
        for f in scorecard.findings:
            lines.append(f"[{f.severity}] {f.rule_id}: {f.title}")
            lines.append(f"  Framework : {f.framework}")
            lines.append(f"  Summary   : {f.description}")
            for ev in f.evidence:
                lines.append(f"  - Evidence: {ev}")
            lines.append(f"  Fix       : {f.remediation}")
            lines.append("")
    lines.append("========================================================================")
    return "\n".join(lines)


def _format_gate(profile: VendorProfile, scorecard: TPRMScorecard) -> str:
    lines: list[str] = [
        BANNER,
        f"VENDOR SECURITY GATE — {profile.name} ({profile.vendor_id})",
        f"Tier: {profile.tier} | Risk Index: {scorecard.risk_index}/100 | Grade: {scorecard.grade} | Decision: {scorecard.gate_decision}",
        "------------------------------------------------------------------------",
        f"Summary: {scorecard.summary}",
    ]
    if scorecard.questionnaire:
        lines.append("")
        lines.append("[REMEDIATION QUESTIONNAIRE]")
        for q in scorecard.questionnaire:
            lines.append(
                f"  {q['item_id']} ({q['rule_id']} | {q['priority']} | Due: {q['due_days']}d | Owner: {q['owner']})"
            )
            lines.append(f"    Q: {q['question']}")

    if scorecard.contract_clauses:
        lines.append("")
        lines.append("[CONTRACT SECURITY ADDENDUM CLAUSES]")
        for c in scorecard.contract_clauses:
            lines.append(f"  {c['clause_id']} ({c['rule_id']} | {c['framework']})")
            lines.append(f"    {c['clause']}")

    lines.append("========================================================================")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="odin",
        description="O.D.I.N. v1.0.0 — Third-Party Vendor Cyber Risk Assessment System",
    )
    parser.add_argument("--version", action="version", version=f"O.D.I.N. v{__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_assess = sub.add_parser("assess", help="Run TPRM cyber risk audit on a vendor directory")
    p_assess.add_argument("vendor_dir", type=Path, help="Path to vendor directory")
    p_assess.add_argument("--json", action="store_true", help="Output JSON instead of text report")

    p_gate = sub.add_parser("gate", help="Run Vendor Governance Gate & generate remediation/contract clauses")
    p_gate.add_argument("vendor_dir", type=Path, help="Path to vendor directory")
    p_gate.add_argument("--json", action="store_true", help="Output JSON instead of text report")

    sub.add_parser("mcp", help="Start JSON-RPC 2.0 stdio MCP server")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "mcp":
        server = OdinMCPServer()
        server.serve_stdio()
        return 0

    try:
        profile = VendorProfile.from_directory(args.vendor_dir)
    except Exception as exc:
        print(f"Error loading vendor profile: {exc}", file=sys.stderr)
        return 1

    auditor = VendorRiskAuditor()
    governance = VendorGovernanceEngine()
    findings = auditor.audit(profile)
    scorecard = governance.evaluate(profile, findings)

    if args.command == "assess":
        if args.json:
            print(json.dumps(scorecard.to_dict(), indent=2))
        else:
            print(_format_assess(profile, scorecard))
        return 0

    if args.command == "gate":
        if args.json:
            print(json.dumps(scorecard.to_dict(), indent=2))
        else:
            print(_format_gate(profile, scorecard))
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
