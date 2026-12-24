"""Engineering v3 reserves two isolated synthetic entities before applying controls."""

import json
from dataclasses import replace

from rlredteam.enterprise.model import EnterpriseNode, NodeType

from . import topology_v2
from .probability_v3 import MODEL, apply_base_probabilities


def build_base(spec, catalogue=None):
    base = topology_v2.build_base(spec, catalogue)
    topology = base.materialize()
    for role, kind, label in (
        ("gateway", NodeType.NETWORK_DEVICE, "Synthetic gateway"),
        ("session", NodeType.IDENTITY, "Synthetic session identity"),
    ):
        identifier = f"v3-inert-{role}"
        if identifier in topology.nodes:
            raise ValueError(f"Synthetic v3 entity ID already exists: {identifier}")
        topology.nodes[identifier] = EnterpriseNode(
            identifier, kind, label, {"synthetic": True, "inert_role": role}
        )
    apply_base_probabilities(spec.seed, topology)
    topology.validate()
    encoded = json.dumps(topology.to_dict(), sort_keys=True, separators=(",", ":")).encode()
    return replace(base, topology_json=encoded)


def generate_with_metadata(spec, catalogue=None):
    if spec.controls.mfa:
        raise ValueError("MFA is descriptive only in engineering v3; no causal MFA overlay is available.")
    base = build_base(spec, catalogue)
    effective, assignments, catalogue_hash = topology_v2.apply_overlays(spec, base)
    metadata = topology_v2.generation_metadata(spec, base, effective)
    metadata.update(
        generator_version="v3",
        control_model_version="v3",
        exploit_probability_model=MODEL,
        base_exploit_probabilities={
            identifier: vulnerability.exploit_probability
            for identifier, vulnerability in base.materialize().vulnerabilities.items()
        },
    )
    for denial in metadata["firewall_denials"]:
        denial["control_model_version"] = "v3"
    return effective, assignments, catalogue_hash, metadata
