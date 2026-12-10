# O.D.I.N. v1.0.0 — Third-Party Vendor Cyber Risk Assessment System

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Dependencies: Zero](https://img.shields.io/badge/Dependencies-Zero-3fb950)](pyproject.toml)
[![MCP: JSON-RPC 2.0](https://img.shields.io/badge/MCP-JSON--RPC%202.0-8957e5)](odin_tprm/mcp_server.py)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

[![O.D.I.N. MCP server – quality and maintenance score on Glama](https://glama.ai/mcp/servers/kukrejaagirish/odin-vendor-risk/badges/card.svg)](https://glama.ai/mcp/servers/kukrejaagirish/odin-vendor-risk)

**O.D.I.N.** (`odin-vendor-risk`) is a zero-dependency Python 3.10+ **Third-Party Vendor Risk Management (TPRM)**, **Supply Chain Due Diligence**, and **Vendor Security Gate** engine with a built-in **JSON-RPC 2.0 stdio MCP Server**.

It evaluates vendo r profiles across certifications, unpatched CVEs, breach disclosure history, cryptography, identity/MFA, business continuity (BCP/RTO), and fourth-party subprocessor residency—producing a **p–100 Vendor Risk Index**, **A+–F Grade**, **APPROVED / CONDITIONAL / BLOCKED** onboarding gate, tailored **remediation questionnaires**, and **contract security addendum clauses**.

---

## TPRM & Compliance Mapping

| Rule ID | Severity | Framework / Standard | Control Scope |
| :--- | :---: | :--- | :--- |
| **`ODIN-TPRM-001`** | `CRITICAL` | **ISO 27001 A.5.19 / RBI IT Outsourcing** | High/Critical-tier vendor processing PII, PCI, or financial data without valid SOC 2 Type II or ISO/IEC 27001 certification. |
| **`ODIN-TPRM-002`** | `CRITICAL` | **NIST SP 800-161** | Unpatched critical CVEs (`CUSS >= 9.0`) or undisclosed/unattested security breach within the past 12 months. |
| **`ODIN-TPRM-003`** | `HIGH` | **EU DORA / RBI Cyber Resilience** | Missing encryption at rest/transit, missing SSO/MFA enforcement, or untested BCP/DR (`rto_hours > 24` in Tier-1). |
| **`ODIN-TPRM-004`** | `HIGH` | **Supply Chain / DORA Art. 28** | Fourth-party concentration risk or unapproved subprocessors hosting regulated data in non-compliant jurisdictions. |

---

## Live CLI & Test Output

### 1. High-Risk Vendor TPRM Audit (`BLOCKED`, Grade `F`)
![O.D.I.N. High-Risk Vendor Audit](docs/images/odin-high-risk-vendor.svg)

### 2. Vendor Governance Gate, Questionnaire & Contract Clauses)
![O.D.I.N. Governance Gate](docs/images/odin-governance-gate.svg)

### 3. Compliant Vendor Verification (`100/100`, Grade `A+`, `APPROVED`)
![O.D.I.N. Compliant Vendor](docs/images/odin-compliant-vendor.svg)

### 4. Unit Tests & JSON-RPC 2.0 MCP Server
![O.D.I.N. Unit Tests and MCP Server)](docs/images/odin-mcp-tests.svg)

---

## Quickstart

### Installation
```bash
git clone https://github.com/kukrejaagirish/odin-vendor-risk.git
cd odin-vendor-risk
pip install -e .
```

### CLI Usage
```bash
# Audit a vendor profile directory
odin assess samples/high_risk_vendor

# Run Vendor Governance Gate (Risk Index, Grade, Questionnaire & Contract Clauses)
odin gate samples/high_risk_vendor

# Verify a compliant vendor
odin assess samples/compliant_vendor

# Machine-readable JSON output
odin gate samples/high_risk_vendor --json

# Run unit tests
python3 -m unittest discover -s tests -v
```

---

## MCP Server Integration (JSON-RPC 2.0 stdio)

Start the MCP server directly:
```bash
odin mcp
```

### Exposed MCP Tools
- `odin_assess_vendor_risk`: Runs `ODIN-TPRM-001` through `ODIN-TPRM-004` against a `vendor_dir` or inline `vendor_profile`.
- `odin_audit_subprocessors`: Audits fourth-party subprocessors, data residency jurisdictions, and concentration risk.
- `odin_generate_tprm_gate`: Computes the 0–100 Vendor Risk Index, `A+`–`F` grade, `APPROVED`/`CONDITIONAL`/`BLOCKED` gate, remediation questionnaire, and contract security addendum clauses.

### Client Configuration Example
```json
{
  "mcpServers": {
    "odin-vendor-risk": {
      "command": "odin",
      "args": ["mcp"]
    }
  }
}
```

---

## Author & License

- **Author:** Mr. Girish Ramesh Kukreja, Cybersecurity Researcher
- **GitHub:** [https://github.com/kukrejaagirish](https://github.com/kukrejaagirish)
- **LinkedIn:** [https://www.linkedin.com/in/girish-ramesh-kukreja-a12b37365](https://www.linkedin.com/in/girish-ramesh-kukreja-a12b37365)
- **License:** [MIT](LICENSE)
