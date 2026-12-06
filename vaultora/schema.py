import enum
import re
from dataclasses import dataclass
from typing import Any, Optional


class VarType(enum.Enum):
    STRING = "STRING"
    INT = "INT"
    FLOAT = "FLOAT"
    BOOL = "BOOL"
    JSON = "JSON"
    URL = "URL"
    PATH = "PATH"


@dataclass
class VarSpec:
    name: str
    var_type: VarType = VarType.STRING
    required: bool = True
    default: Optional[Any] = None
    secret: bool = False
    pattern: Optional[str] = None
    allowed_values: Optional[list[Any]] = None
    description: str = ""

    def __post_init__(self) -> None:
        if not self.name or not isinstance(self.name, str):
            raise ValueError("VarSpec name must be a non-empty string.")
        if self.pattern is not None:
            re.compile(self.pattern)


class ConfigSchema:
    def __init__(self) -> None:
        self._specs: dict[str, VarSpec] = {}

    def add(self, spec: VarSpec) -> "ConfigSchema":
        self._specs[spec.name] = spec
        return self

    def get(self, name: str) -> Optional[VarSpec]:
        return self._specs.get(name)

    def remove(self, name: str) -> bool:
        if name in self._specs:
            del self._specs[name]
            return True
        return False

    def specs(self) -> list[VarSpec]:
        return list(self._specs.values())

    def __contains__(self, name: str) -> bool:
        return name in self._specs

    def __len__(self) -> int:
        return len(self._specs)
