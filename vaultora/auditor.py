import json
import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Sequence
from urllib.parse import urlparse

from vaultora.schema import ConfigSchema, VarSpec, VarType


@dataclass
class AuditViolation:
    var_name: str
    error_type: str
    message: str


@dataclass
class AuditResult:
    is_valid: bool
    cleaned_data: dict[str, Any] = field(default_factory=dict)
    violations: list[AuditViolation] = field(default_factory=list)
    warnings: list[AuditViolation] = field(default_factory=list)


class ConfigAuditor:
    HEURISTIC_SECRET_PATTERNS: Sequence[str] = (
        r"KEY",
        r"SECRET",
        r"PASSWORD",
        r"TOKEN",
        r"AUTH",
        r"PRIVATE",
        r"CREDENTIAL",
    )

    def __init__(self, schema: ConfigSchema, strict_undeclared: bool = False):
        self.schema = schema
        self.strict_undeclared = strict_undeclared

    def audit(self, env_data: Mapping[str, str]) -> AuditResult:
        cleaned: dict[str, Any] = {}
        violations: list[AuditViolation] = []
        warnings: list[AuditViolation] = []

        for spec in self.schema.specs():
            val = env_data.get(spec.name)

            if val is None or val == "":
                if spec.required and spec.default is None:
                    violations.append(
                        AuditViolation(
                            var_name=spec.name,
                            error_type="MISSING_REQUIRED",
                            message=f"Required environment variable '{spec.name}' is missing or empty.",
                        )
                    )
                    continue
                elif spec.default is not None:
                    cleaned[spec.name] = spec.default
                    continue
                else:
                    cleaned[spec.name] = None
                    continue

            parsed_val, parse_err = self._parse_and_validate_type(val, spec)
            if parse_err:
                violations.append(
                    AuditViolation(
                        var_name=spec.name,
                        error_type="TYPE_MISMATCH",
                        message=parse_err,
                    )
                )
                continue

            if spec.pattern and isinstance(parsed_val, str):
                if not re.search(spec.pattern, parsed_val):
                    violations.append(
                        AuditViolation(
                            var_name=spec.name,
                            error_type="PATTERN_MISMATCH",
                            message=f"Value for '{spec.name}' does not match pattern r'{spec.pattern}'.",
                        )
                    )
                    continue

            if spec.allowed_values is not None:
                if parsed_val not in spec.allowed_values:
                    violations.append(
                        AuditViolation(
                            var_name=spec.name,
                            error_type="DISALLOWED_VALUE",
                            message=f"Value '{parsed_val}' for '{spec.name}' is not in allowed values: {spec.allowed_values}.",
                        )
                    )
                    continue

            if not spec.secret and self._is_heuristic_secret_name(spec.name):
                warnings.append(
                    AuditViolation(
                        var_name=spec.name,
                        error_type="UNMARKED_SECRET",
                        message=f"Variable '{spec.name}' appears to hold sensitive data but is not marked as secret=True.",
                    )
                )

            cleaned[spec.name] = parsed_val

        for key in env_data:
            if key not in self.schema:
                if self.strict_undeclared:
                    violations.append(
                        AuditViolation(
                            var_name=key,
                            error_type="UNDECLARED_VARIABLE",
                            message=f"Undeclared variable '{key}' found under strict policy.",
                        )
                    )
                elif self._is_heuristic_secret_name(key):
                    warnings.append(
                        AuditViolation(
                            var_name=key,
                            error_type="UNTRACKED_SECRET",
                            message=f"Undeclared variable '{key}' matches potential secret naming pattern.",
                        )
                    )

        return AuditResult(
            is_valid=len(violations) == 0,
            cleaned_data=cleaned,
            violations=violations,
            warnings=warnings,
        )

    def _is_heuristic_secret_name(self, name: str) -> bool:
        upper_name = name.upper()
        return any(re.search(pat, upper_name) for pat in self.HEURISTIC_SECRET_PATTERNS)

    def _parse_and_validate_type(self, value: str, spec: VarSpec) -> tuple[Optional[Any], Optional[str]]:
        vtype = spec.var_type

        if vtype == VarType.STRING:
            return value, None

        if vtype == VarType.INT:
            try:
                return int(value), None
            except ValueError:
                return None, f"Variable '{spec.name}' with value '{value}' cannot be parsed as integer."

        if vtype == VarType.FLOAT:
            try:
                return float(value), None
            except ValueError:
                return None, f"Variable '{spec.name}' with value '{value}' cannot be parsed as float."

        if vtype == VarType.BOOL:
            lower = value.strip().lower()
            if lower in ("true", "1", "yes", "on", "t"):
                return True, None
            if lower in ("false", "0", "no", "off", "f"):
                return False, None
            return None, f"Variable '{spec.name}' with value '{value}' cannot be parsed as boolean."

        if vtype == VarType.JSON:
            try:
                return json.loads(value), None
            except Exception as e:
                return None, f"Variable '{spec.name}' has invalid JSON string: {e}"

        if vtype == VarType.URL:
            parsed = urlparse(value)
            if not parsed.scheme or not parsed.netloc:
                return None, f"Variable '{spec.name}' with value '{value}' is not a valid URL (missing scheme or host)."
            return value, None

        if vtype == VarType.PATH:
            if not value.strip():
                return None, f"Variable '{spec.name}' contains empty path string."
            return value, None

        return value, None
