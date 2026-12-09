"""O.D.I.N. v1.0.0 — Third-Party Vendor Cyber Risk Assessment System.

Author: Mr. Girish Ramesh Kukreja, Cybersecurity Researcher
License: MIT
"""

__version__ = "1.0.0"
__author__ = "Mr. Girish Ramesh Kukreja, Cybersecurity Researcher"

from odin_tprm.models import (
    BreachRecord,
    Certification,
    CVEEntry,
    Finding,
    RemediationAction,
    SecurityPosture,
    Subprocessor,
    TPRMScorecard,
    VendorProfile,
)
from odin_tprm.engines.vendor_auditor import VendorRiskAuditor
from odin_tprm.engines.governance_gate import VendorGovernanceEngine

__all__ = [
    "__version__",
    "__author__",
    "BreachRecord",
    "Certification",
    "CVEEntry",
    "Finding",
    "RemediationAction",
    "SecurityPosture",
    "Subprocessor",
    "TPRMScorecard",
    "VendorProfile",
    "VendorRiskAuditor",
    "VendorGovernanceEngine",
]
