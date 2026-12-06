"""
Vaultora: Zero-dependency environment contract validation, secret masking, and policy audit engine.
"""

from vaultora.schema import ConfigSchema, VarSpec, VarType
from vaultora.auditor import ConfigAuditor, AuditResult, AuditViolation
from vaultora.formatter import Redactor, export_dotenv_template

__version__ = "0.1.0"

__all__ = [
    "ConfigSchema",
    "VarSpec",
    "VarType",
    "ConfigAuditor",
    "AuditResult",
    "AuditViolation",
    "Redactor",
    "export_dotenv_template",
]
