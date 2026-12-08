"""Information-flow security lattice (Bell-LaPadula confidentiality x Biba integrity)."""
from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum


class Sensitivity(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    SECRET = 3

    @classmethod
    def parse(cls, value: str) -> "Sensitivity":
        return cls[value.strip().upper()]


class Integrity(IntEnum):
    UNTRUSTED = 0
    TRUSTED = 1

    @classmethod
    def parse(cls, value: str) -> "Integrity":
        return cls[value.strip().upper()]


@dataclass(frozen=True)
class SecurityLabel:
    """Product lattice element: (sensitivity, integrity)."""

    sensitivity: Sensitivity = Sensitivity.PUBLIC
    integrity: Integrity = Integrity.TRUSTED

    def join(self, other: "SecurityLabel") -> "SecurityLabel":
        """Least upper bound: highest sensitivity, lowest integrity."""
        return SecurityLabel(
            sensitivity=Sensitivity(max(self.sensitivity, other.sensitivity)),
            integrity=Integrity(min(self.integrity, other.integrity)),
        )

    @classmethod
    def from_strings(cls, sensitivity: str, integrity: str) -> "SecurityLabel":
        return cls(Sensitivity.parse(sensitivity), Integrity.parse(integrity))

    def to_dict(self) -> dict[str, str]:
        return {
            "sensitivity": self.sensitivity.name.lower(),
            "integrity": self.integrity.name.lower(),
        }
