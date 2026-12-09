"""JSON-RPC 2.0 stdio MCP Server for O.D.I.N. Third-Party Vendor Cyber Risk Assessment."""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from odin_tprm.engines.governance_gate import VendorGovernanceEngine
from odin_tprm.engines.vendor_auditor import VendorRiskAuditor
from odin_tprm.models import VendorProfile

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "odin-vendor-risk"
SERVER_VERSION = "1.0.0"


class OdinMCPServer:
    """JSON-RPC 2.0 stdio MCP server exposing O.D.I.N. TPRM tools."""

    def __init__(self) -> None:
        self.auditor = VendorRiskAuditor()
        self.governance = VendorGovernanceEngine()

    def list_tools(self) -> list[dict[str, Any]]:
        """Return MCP tool definitions."""
        common_schema = {
            "type": "object",
            "properties": {
                "vendor_dir": {
                    "type": "string",
                    "description": "Path to directory containing vendor_profile.json",
                },
                "vendor_profile": {
                    "type": "object",
                    "description": "Inline VendorProfile JSON object (alternative to vendor_dir)",
                },
            },
        }
        return [
            {
                "name": "odin_assess_vendor_risk",
                "description": (
                    "Audit a third-party vendor against ISO 27001 A.5.19, NIST SP 800-161, "
                    "DORA, and RBI IT Outsourcing controls (ODIN-TPRM-001 through ODIN-TPRM-004)."
                ),
                "inputSchema": common_schema,
            },
            {
                "name": "odin_audit_subprocessors",
                "description": (
                    "Audit fourth-party subprocessors, data residency jurisdictions, "
                    "and supply-chain concentration risk for a vendor."
                ),
                "inputSchema": common_schema,
            },
            {
                "name": "odin_generate_tprm_gate",
                "description": (
                    "Compute 0-100 Vendor Risk Index, A+-F Grade, APPROVED/CONDITIONAL/BLOCKED "
                    "onboarding gate, remediation questionnaire, and contract security addendum clauses."
                ),
                "inputSchema": common_schema,
            },
        ]

    def _load_profile(self, arguments: dict[str, Any]) -> VendorProfile:
        if "vendor_profile" in arguments and isinstance(arguments["vendor_profile"], dict):
            return VendorProfile.from_dict(arguments["vendor_profile"])
        if "vendor_dir" in arguments and arguments["vendor_dir"]:
            return VendorProfile.from_directory(str(arguments["vendor_dir"]))
        raise ValueError("Either 'vendor_dir' or 'vendor_profile' must be provided.")

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        """Execute one of the O.D.I.N. MCP tools."""
        args = arguments or {}
        profile = self._load_profile(args)

        if name == "odin_assess_vendor_risk":
            findings = self.auditor.audit(profile)
            return {
                "vendor_id": profile.vendor_id,
                "vendor_name": profile.name,
                "vendor_tier": profile.tier,
                "findings_count": len(findings),
                "findings": [f.to_dict() for f in findings],
            }

        if name == "odin_audit_subprocessors":
            return self.auditor.audit_subprocessors(profile)

        if name == "odin_generate_tprm_gate":
            findings = self.auditor.audit(profile)
            scorecard = self.governance.evaluate(profile, findings)
            return scorecard.to_dict()

        raise KeyError(f"Unknown tool: {name}")

    def handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        """Process a single JSON-RPC 2.0 request and return a response (or None for notifications)."""
        req_id = request.get("id")
        method = request.get("method", "")
        params = request.get("params") or {}

        if req_id is None and method.startswith("notifications/"):
            return None

        try:
            if method == "initialize":
                result = {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION,
                    },
                }
                return {"jsonrpc": "2.0", "id": req_id, "result": result}

            if method == "ping":
                return {"jsonrpc": "2.0", "id": req_id, "result": {}}

            if method == "tools/list":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"tools": self.list_tools()},
                }

            if method == "tools/call":
                tool_name = params.get("name", "")
                tool_args = params.get("arguments") or {}
                try:
                    payload = self.call_tool(tool_name, tool_args)
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [
                                {"type": "text", "text": json.dumps(payload, indent=2)}
                            ],
                            "isError": False,
                        },
                    }
                except KeyError as exc:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32601, "message": str(exc)},
                    }
                except Exception as exc:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{"type": "text", "text": f"Error: {exc}"}],
                            "isError": True,
                        },
                    }

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32603, "message": f"Internal error: {exc}"},
            }

    def serve_stdio(
        self, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout
    ) -> None:
        """Run the blocking JSON-RPC 2.0 stdio loop."""
        for raw_line in stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
            except json.JSONDecodeError as exc:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                stdout.write(json.dumps(err_resp) + "\n")
                stdout.flush()
                continue

            response = self.handle_request(request)
            if response is not None:
                stdout.write(json.dumps(response) + "\n")
                stdout.flush()
