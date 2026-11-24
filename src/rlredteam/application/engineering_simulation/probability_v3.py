"""Synthetic engineering probabilities; coefficients have no empirical likelihood claim."""

import hashlib
import json
from dataclasses import replace

MODEL = "v3_heterogeneous"
NAMESPACE = "engineering-v3-exploit-probability"


def probability_key(vulnerability):
    """Identical semantic keys deliberately share their deterministic perturbation."""
    return json.dumps(
        {
            "target": vulnerability.target,
            "affected_product": vulnerability.affected_product,
            "affected_versions": sorted(vulnerability.affected_versions),
            "cvss": float(vulnerability.cvss),
            "privilege": vulnerability.privilege,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def base_probability(seed, vulnerability, target_type):
    payload = json.dumps(
        [NAMESPACE, seed, probability_key(vulnerability)],
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    uniform = int.from_bytes(hashlib.sha256(payload).digest()[:8], "big") / 2**64
    adjustment = {
        "service": 0.04,
        "host": 0.0,
        "legacy_host": 0.0,
        "cloud_workload": 0.0,
    }.get(target_type, -0.02)
    value = 0.22 + 0.06 * vulnerability.cvss + adjustment + 0.08 * (2 * uniform - 1)
    return round(min(0.90, max(0.25, value)), 6)


def apply_base_probabilities(seed, topology):
    """Replace probability fields after generation without consuming any RNG stream."""
    topology.vulnerabilities = {
        identifier: replace(
            vulnerability,
            exploit_probability=base_probability(
                seed, vulnerability, topology.nodes[vulnerability.target].type.value
            ),
        )
        for identifier, vulnerability in topology.vulnerabilities.items()
    }
