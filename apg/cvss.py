"""CVSS base-score calculator (v3.x and v2), implemented from the FIRST specifications.

We compute scores from the vector string instead of trusting a stored number,
so the same code can later score every CVE pulled from the NVD feed.
The Exploitability sub-score (max 3.9 in v3, 10.0 in v2) is what drives attack-path
probability.

CVSS v2 (O11): CVEs published before about 2016 often carry only a v2 score in NVD, and
real scans of old systems report many of them (417 on Metasploitable 2). A v2 vector has
no "CVSS:" prefix, e.g. "AV:N/AC:L/Au:N/C:P/I:P/A:P". v2 and v3 scores are on different
scales and are not interchangeable; each Vuln records which version scored it.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

MAX_EXPLOITABILITY = 3.9          # v3.x

# CVSS v2 (FIRST, "A Complete Guide to the Common Vulnerability Scoring System Version 2.0")
_V2_AV = {"L": 0.395, "A": 0.646, "N": 1.0}
_V2_AC = {"H": 0.35, "M": 0.61, "L": 0.71}
_V2_AU = {"M": 0.45, "S": 0.56, "N": 0.704}
_V2_CIA = {"N": 0.0, "P": 0.275, "C": 0.660}
MAX_EXPLOITABILITY_V2 = 10.0      # 20 x 1.0 x 0.71 x 0.704 = 9.997, reported as 10.0


@dataclass(frozen=True)
class CvssScore:
    base: float
    exploitability: float
    impact: float
    version: str = "3"


def version(vector: str) -> str:
    """"3" for a CVSS:3.x vector, "2" for a v2 vector; ValueError otherwise."""
    if vector.startswith("CVSS:3"):
        return "3"
    if vector.startswith("CVSS:2/"):
        return "2"
    if vector.startswith("AV:") and "/Au:" in vector:
        return "2"
    raise ValueError(f"Not a CVSS v3 or v2 vector: {vector!r}")


def max_exploitability(vector: str) -> float:
    return MAX_EXPLOITABILITY if version(vector) == "3" else MAX_EXPLOITABILITY_V2


def _round1(x: float) -> float:
    """v2 rounds to one decimal, half up."""
    return float(Decimal(repr(round(x, 9))).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))


def _roundup(x: float) -> float:
    """CVSS 3.1 Roundup: smallest number with one decimal >= x (float-safe)."""
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def parse_vector(vector: str) -> dict[str, str]:
    parts = vector.split("/")
    if version(vector) == "3" or parts[0] == "CVSS:2":
        parts = parts[1:]
    m = dict(p.split(":", 1) for p in parts)
    need = ("AV", "AC", "PR", "UI", "S", "C", "I", "A") if version(vector) == "3" else \
           ("AV", "AC", "Au", "C", "I", "A")
    missing = [k for k in need if k not in m]
    if missing:
        raise ValueError(f"CVSS vector {vector!r} lacks {missing}")
    return m


def _score_v2(m: dict[str, str]) -> CvssScore:
    impact = 10.41 * (1 - (1 - _V2_CIA[m["C"]]) * (1 - _V2_CIA[m["I"]]) * (1 - _V2_CIA[m["A"]]))
    exploitability = 20 * _V2_AV[m["AV"]] * _V2_AC[m["AC"]] * _V2_AU[m["Au"]]
    f = 0.0 if impact == 0 else 1.176
    base = _round1(((0.6 * impact) + (0.4 * exploitability) - 1.5) * f)
    return CvssScore(base=max(base, 0.0), exploitability=_round1(exploitability),
                     impact=_round1(impact), version="2")


def score(vector: str) -> CvssScore:
    m = parse_vector(vector)
    if version(vector) == "2":
        return _score_v2(m)
    changed = m["S"] == "C"
    pr = (_PR_CHANGED if changed else _PR_UNCHANGED)[m["PR"]]
    exploitability = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]
    iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    if impact <= 0:
        base = 0.0
    elif changed:
        base = _roundup(min(1.08 * (impact + exploitability), 10))
    else:
        base = _roundup(min(impact + exploitability, 10))
    return CvssScore(base=base, exploitability=round(exploitability, 1), impact=round(impact, 1))
