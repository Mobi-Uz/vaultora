from typing import Any, Mapping
from vaultora.schema import ConfigSchema


class Redactor:
    def __init__(self, mask: str = "***REDACTED***"):
        self.mask = mask

    def redact(self, data: Mapping[str, Any], schema: ConfigSchema, auto_detect: bool = True) -> dict[str, Any]:
        result: dict[str, Any] = {}
        secret_keywords = {"KEY", "SECRET", "PASSWORD", "TOKEN", "AUTH", "PRIVATE", "CREDENTIAL"}

        for k, v in data.items():
            if v is None:
                result[k] = None
                continue

            spec = schema.get(k)
            is_secret = spec.secret if spec else False

            if not is_secret and auto_detect:
                upper_k = k.upper()
                if any(kw in upper_k for kw in secret_keywords):
                    is_secret = True

            if is_secret:
                result[k] = self.mask
            else:
                result[k] = v

        return result


def export_dotenv_template(schema: ConfigSchema, include_comments: bool = True) -> str:
    lines: list[str] = []

    for spec in schema.specs():
        if include_comments:
            comments: list[str] = []
            if spec.description:
                comments.append(f"# Description: {spec.description}")
            comments.append(f"# Type: {spec.var_type.value} | Required: {spec.required} | Secret: {spec.secret}")
            if spec.allowed_values:
                comments.append(f"# Allowed values: {', '.join(str(x) for x in spec.allowed_values)}")
            lines.extend(comments)

        val_str = ""
        if spec.default is not None:
            val_str = str(spec.default)

        lines.append(f"{spec.name}={val_str}")
        lines.append("")

    return "\n".join(lines).strip() + "\n"
