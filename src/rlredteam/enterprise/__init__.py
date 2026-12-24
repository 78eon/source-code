"""Typed, simulation-only enterprise cyber environment.

This package models the broader research environment (network, compute,
services, applications, identities, data and controls) without sending any
network traffic.  The older NASim adapter remains available for benchmark
compatibility.
"""

from importlib import import_module

# Import simulation dependencies only when a caller requests their public names.
_MODULES = {
    "AgentKnowledge": "state",
    "DeploymentProfile": "profiles",
    "EdgeType": "model",
    "EnterpriseCyberEnv": "environment",
    "EnterpriseGeneratorConfig": "generator",
    "EnterpriseGraph": "model",
    "EnterpriseNode": "model",
    "EnterpriseProfileConfig": "profiles",
    "GeneralisationSplit": "hybrid",
    "HybridCurriculumEnv": "hybrid",
    "HybridFamily": "hybrid",
    "HybridGeneratorConfig": "hybrid",
    "InfrastructureCurriculumEnv": "profiles",
    "NodeType": "model",
    "Observation": "state",
    "OnPremCurriculumEnv": "onprem",
    "OnPremGeneralisationSplit": "onprem",
    "OnPremTopologyConfig": "onprem",
    "TrueTopology": "model",
    "Vulnerability": "model",
    "generate_enterprise": "generator",
    "generate_hybrid_enterprise": "hybrid",
    "generate_onprem_topology": "onprem",
    "generate_profile_topology": "profiles",
    "topology_digest": "onprem",
}

__all__ = list(_MODULES)


def __getattr__(name):
    if name not in _MODULES:
        raise AttributeError(name)
    value = getattr(import_module(f".{_MODULES[name]}", __name__), name)
    globals()[name] = value
    return value


def __dir__():
    return sorted(set(globals()) | set(__all__))
