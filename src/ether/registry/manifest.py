"""Pydantic models for Ether-native tool manifests."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Mapping, Optional, Union

from pydantic import BaseModel, Field, field_validator, model_validator

FlagValueType = Literal[
    "none",
    "bool",
    "int",
    "float",
    "port",
    "port_spec",
    "url",
    "domain",
    "ip",
    "cidr",
    "target",
    "wordlist",
    "enum",
    "string",
]

_ZERO_ARITY_TYPES = frozenset({"none", "bool"})
_VALID_FLAG_VALUE_TYPES = frozenset(
    {
        "none",
        "bool",
        "int",
        "float",
        "port",
        "port_spec",
        "url",
        "domain",
        "ip",
        "cidr",
        "target",
        "wordlist",
        "enum",
        "string",
    }
)


class FlagContract(BaseModel):
    """Typed contract for a single CLI flag."""

    type: FlagValueType = "string"
    arity: int = Field(default=1, ge=0)
    min: Optional[float] = None
    max: Optional[float] = None
    choices: List[str] = Field(default_factory=list)
    allow_joined: bool = True

    @model_validator(mode="before")
    @classmethod
    def _default_arity_for_switch(cls, data: Any) -> Any:
        if isinstance(data, Mapping):
            raw = dict(data)
            if "arity" not in raw and raw.get("type") in _ZERO_ARITY_TYPES:
                raw["arity"] = 0
            return raw
        return data


def parse_flag_contract(spec: Union[str, FlagContract, Mapping[str, Any]]) -> FlagContract:
    """Parse a string shorthand (e.g. 'int:1:65535', 'enum:a,b', 'none') or dict into FlagContract."""
    if isinstance(spec, FlagContract):
        return spec
    if isinstance(spec, Mapping):
        return FlagContract.model_validate(spec)
    if not isinstance(spec, str):
        raise ValueError(f"Unsupported flag contract specification: {spec!r}")

    raw = spec.strip()
    if not raw:
        raise ValueError("Empty flag contract specification.")

    lowered = raw.lower()
    if lowered in ("none", "bool", "flag"):
        return FlagContract(type="none" if lowered != "bool" else "bool", arity=0)
    if lowered in ("str", "string"):
        return FlagContract(type="string", arity=1)
    if lowered == "port":
        return FlagContract(type="port", arity=1, min=1, max=65535)
    if lowered in _VALID_FLAG_VALUE_TYPES:
        return FlagContract(type=lowered, arity=1)  # type: ignore[arg-type]

    if ":" in raw:
        kind, rest = raw.split(":", 1)
        kind_l = kind.strip().lower()
        if kind_l in ("int", "float", "port"):
            parts = rest.split(":")
            if len(parts) > 2:
                raise ValueError(f"Invalid numeric range contract '{raw}'.")
            min_val = float(parts[0]) if parts[0].strip() else None
            max_val = float(parts[1]) if len(parts) == 2 and parts[1].strip() else None
            if kind_l == "port":
                min_val = 1.0 if min_val is None else min_val
                max_val = 65535.0 if max_val is None else max_val
            if min_val is not None and max_val is not None and min_val > max_val:
                raise ValueError(f"Invalid range in contract '{raw}': min > max.")
            return FlagContract(type=kind_l, arity=1, min=min_val, max=max_val)  # type: ignore[arg-type]
        if kind_l == "enum":
            choices = [c.strip() for c in rest.split(",") if c.strip()]
            if not choices:
                raise ValueError(f"Enum contract '{raw}' must specify at least one choice.")
            return FlagContract(type="enum", arity=1, choices=choices)

    raise ValueError(f"Unknown flag contract specification '{spec}'.")


class ToolMeta(BaseModel):
    """Core metadata identifying a tool adapter."""

    name: str
    description: str
    one_line_summary: str = ""
    category: str = "Misc"
    categories: List[str] = Field(default_factory=list)
    binary: str = ""
    execution_tier: str = "subprocess"  # "coroutine" | "subprocess"
    theory: str = ""


class FlagsConfig(BaseModel):
    """Declarative CLI flag contract enforced by FlagFirewall under GatePolicy.SAFE."""

    allowed: List[str] = Field(default_factory=list)
    blocked: List[str] = Field(default_factory=list)
    value_types: Dict[str, Union[str, FlagContract]] = Field(default_factory=dict)
    compound_delimiters: List[str] = Field(default_factory=lambda: ["=", ":", ","])

    @field_validator("value_types")
    @classmethod
    def _validate_value_types(
        cls, v: Dict[str, Union[str, FlagContract]]
    ) -> Dict[str, Union[str, FlagContract]]:
        for flag_name, spec in v.items():
            parse_flag_contract(spec)
            if not flag_name.startswith("-"):
                raise ValueError(f"Flag contract key '{flag_name}' must start with '-'.")
        return v

    def resolved_contracts(self) -> Dict[str, FlagContract]:
        """Return normalized FlagContract mapping for all declared value_types."""
        return {k: parse_flag_contract(v) for k, v in self.value_types.items()}


class ExecutionConfig(BaseModel):
    """Execution tier and stream-parsing hints for the Ether supervisor."""

    tier: Literal["coroutine", "subprocess"] = "subprocess"
    output_format: Literal["ndjson", "json", "xml", "text", "coroutine"] = "text"
    supports_streaming_parse: bool = True
    default_timeout_sec: float = 120.0


class Manifest(BaseModel):
    """Structure of tools/<name>/manifest.toml."""

    meta: ToolMeta
    input: Dict[str, List[str]]
    output: Dict[str, List[str]]
    flags: FlagsConfig = Field(default_factory=FlagsConfig)
    execution: ExecutionConfig = Field(default_factory=ExecutionConfig)
    profiles: Dict[str, List[str]] = Field(default_factory=dict)

    @field_validator("profiles")
    @classmethod
    def _validate_profiles(cls, v: Dict[str, List[str]]) -> Dict[str, List[str]]:
        if len(v) > 3:
            raise ValueError("Manifest [profiles] must contain at most 3 concise preset vectors.")
        return v
