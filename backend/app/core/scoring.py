"""CVSS v3.1 base score calculator and platform risk score.

CVSS vectors are assessor-assigned per check (documented in the check) and
only attached where the weakness is a directly exploitable exposure. The score
is *computed* from the vector here, never typed in by hand.
"""
from __future__ import annotations

import math

_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def _roundup(x: float) -> float:
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def parse_vector(vector: str) -> dict[str, str]:
    if not vector.startswith("CVSS:3.1/"):
        raise ValueError("only CVSS:3.1 vectors are supported")
    parts = dict(p.split(":", 1) for p in vector.split("/")[1:])
    for k in ("AV", "AC", "PR", "UI", "S", "C", "I", "A"):
        if k not in parts:
            raise ValueError(f"missing metric {k}")
    return parts


def cvss31_base(vector: str) -> float:
    m = parse_vector(vector)
    scope = m["S"]
    iss = 1 - (1 - _W["C"][m["C"]]) * (1 - _W["I"][m["I"]]) * (1 - _W["A"][m["A"]])
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    expl = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * _PR[scope][m["PR"]] * _W["UI"][m["UI"]]
    if impact <= 0:
        return 0.0
    if scope == "U":
        return _roundup(min(impact + expl, 10))
    return _roundup(min(1.08 * (impact + expl), 10))


_SEV_BASE = {"critical": 9.0, "high": 7.0, "medium": 5.0, "low": 3.0, "info": 0.5}
_VAL_MULT = {"confirmed": 1.0, "potential": 0.8, "informational": 0.3}


def risk_score(severity: str, validation: str, exposure: str = "unknown", cvss: float | None = None) -> float:
    """0-100 prioritisation score: severity (or CVSS), validation certainty, exposure."""
    base = cvss if cvss is not None else _SEV_BASE.get(severity, 1.0)
    exp = {"public": 1.0, "restricted": 0.85, "unknown": 0.8, "private": 0.65}.get(exposure, 0.8)
    return round(min(100.0, base * 10 * _VAL_MULT.get(validation, 0.5) * exp), 1)


def posture_score(open_counts: dict[str, int], assessed_resources: int) -> int | None:
    """Simple, explainable posture score (100 = no open weighted risk).

    Returns None when nothing has been assessed: we never show a score that
    isn't backed by scan data.
    """
    if assessed_resources <= 0:
        return None
    weights = {"critical": 25, "high": 10, "medium": 4, "low": 1}
    penalty = sum(weights.get(k, 0) * v for k, v in open_counts.items())
    density = penalty / max(assessed_resources, 1)
    return max(0, round(100 - min(100, density * 12)))
