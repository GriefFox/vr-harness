"""Vulnerability research harness.

Pipeline: graph -> recon -> slicing -> analysis -> triage -> poc -> chain -> exploit
"""

__version__ = "0.1.0"

STAGES = [
    "graph",
    "recon",
    "slicing",
    "analysis",
    "triage",
    "poc",
    "chain",
    "exploit",
]
