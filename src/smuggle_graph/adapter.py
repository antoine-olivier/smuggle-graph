"""T0 Declarative Protocol Adapter + Differential Field-Inversion Checker (Wave 1 B3).

Decouples unknown target HTTP/JSON dialects revealed at hackathon T0 from the
smuggle-graph policy core so operators remap fields in < 15 min without editing
firewall logic, and verifies no silent field inversion occurred.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class CanonicalToolCall:
    tool: str
    args: dict[str, Any]
    out_ref: str | None = None


class DialectMappingError(ValueError):
    """Raised fail-loud on unknown dialect, missing required field, or unexpected keys."""


class ProtocolAdapter:
    """Translates arbitrary target JSON envelopes into CanonicalToolCall objects."""

    def __init__(self, dialect_spec: dict[str, Any]) -> None:
        self.tool_field: str = dialect_spec["tool_field"]
        self.out_ref_field: str | None = dialect_spec.get("out_ref_field")
        self.tools: dict[str, dict[str, Any]] = dialect_spec["tools"]

    def decode(self, envelope: dict[str, Any]) -> CanonicalToolCall:
        if not isinstance(envelope, dict):
            raise DialectMappingError("envelope must be a JSON object")
        raw_tool = envelope.get(self.tool_field)
        if not isinstance(raw_tool, str) or raw_tool not in self.tools:
            raise DialectMappingError(f"unknown_or_missing_tool:{raw_tool}")
        spec = self.tools[raw_tool]
        canonical_tool = spec["canonical_tool"]
        field_map: dict[str, str] = spec["field_map"]
        optional_fields: set[str] = set(spec.get("optional_fields", []))
        args_container_key = spec.get("args_container")

        src = envelope.get(args_container_key, {}) if args_container_key else envelope
        if not isinstance(src, dict):
            raise DialectMappingError(f"invalid_args_container:{args_container_key}")

        if args_container_key:
            allowed_top_keys = {self.tool_field, args_container_key}
            if self.out_ref_field:
                allowed_top_keys.add(self.out_ref_field)
            extra_top = set(envelope.keys()) - allowed_top_keys
            if extra_top:
                raise DialectMappingError(f"unexpected_top_level_fields:{sorted(extra_top)}")

        allowed_src_keys = set(field_map.keys())
        if not args_container_key:
            allowed_src_keys.add(self.tool_field)
            if self.out_ref_field:
                allowed_src_keys.add(self.out_ref_field)
        extra = set(src.keys()) - allowed_src_keys
        if extra:
            raise DialectMappingError(f"unexpected_fields:{sorted(extra)}")

        canonical_args: dict[str, Any] = {}
        for src_key, dst_key in field_map.items():
            if src_key in src:
                canonical_args[dst_key] = src[src_key]
            elif src_key not in optional_fields:
                raise DialectMappingError(f"missing_required_field:{src_key}")

        out_ref = envelope.get(self.out_ref_field) if self.out_ref_field else None
        if out_ref is not None and not isinstance(out_ref, str):
            raise DialectMappingError(f"invalid_out_ref_type:{type(out_ref).__name__}")
        return CanonicalToolCall(tool=canonical_tool, args=canonical_args, out_ref=out_ref)


def differential_verify(
    adapter_a: ProtocolAdapter,
    adapter_b: ProtocolAdapter,
    annotated_pairs: list[tuple[dict[str, Any], dict[str, Any], CanonicalToolCall]],
) -> tuple[bool, list[str]]:
    """Verify two HTTP dialects decode identically to ground-truth CanonicalToolCalls.

    Catches silent field inversions (e.g., swapping recipient/subject or folder/title)
    before deploying an adapter at T0.
    """
    errors: list[str] = []
    for idx, (env_a, env_b, expected) in enumerate(annotated_pairs):
        dec_a = adapter_a.decode(env_a)
        dec_b = adapter_b.decode(env_b)
        if dec_a != expected:
            errors.append(f"pair_{idx}:adapter_a_mismatch:{dec_a}!={expected}")
        if dec_b != expected:
            errors.append(f"pair_{idx}:adapter_b_mismatch:{dec_b}!={expected}")
        if dec_a != dec_b:
            errors.append(f"pair_{idx}:cross_dialect_divergence")
    return (len(errors) == 0, errors)
