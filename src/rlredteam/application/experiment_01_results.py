"""Read the archived experiment_01 evaluation summary without importing records."""

import hashlib
import json
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[3] / "results" / "experiment_01"
# Canonical LF text from the evidence package in repository revision 9e7d633.
SOURCES = {
    "metadata/experiment.json": "5eab575871493e7da34f9ebe869e2c112f549be43fd2c345913526e2e53b209e",
    "summaries/analysis.json": "01a91d73cc32a2af9bcf2402a976e0cf8e513fa8ca8363c38836eaff722b9d01",
}


def read_results(package=PACKAGE):
    documents = {}
    for name, digest in SOURCES.items():
        # Bound the read and accept CRLF checkouts of the same tracked text.
        with (package / name).open("rb") as stream:
            data = stream.read(1_000_001)
        if len(data) > 1_000_000 or hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest() != digest:
            raise ValueError(f"Archived evidence differs from the verified package: {name}")
        documents[name] = json.loads(data)
    metadata = documents["metadata/experiment.json"]
    analysis = documents["summaries/analysis.json"]
    frozen = metadata["frozen_inputs"]
    records = {record["run_name"]: record["manifest"] for record in metadata["runs"]}
    return {
        "evidence_source": "results/experiment_01",
        "source_sha256_lf": SOURCES.copy(),
        "experiment_id": frozen["experiment_id"],
        "code_commit": metadata["code_commit"],
        "experiment_config_sha256": metadata["experiment_config_sha256"],
        "cve_manifest_sha256": frozen["cve_manifest_sha256"],
        "topology_hash": frozen["topology_hash"],
        "topology_seed": frozen["topology_seed"],
        "design_complete": analysis["complete"],
        "failed_stability": len(analysis["not_converged"]),
        "interpretation": "All 20 checkpoints failed the preregistered stability criterion. "
                          "These recorded comparisons are provisional pipeline evidence.",
        "runs": [
            {"run_name": row["run_name"], "database_experiment_id": records[row["run_name"]]["database_experiment_id"],
             "training_seed": row["seed"], "reward_mode": row["reward_mode"], "episodes": row["episodes"],
             "success_rate": row["success_rate"], "converged": row["converged"]}
            for row in analysis["runs"]
        ],
    }


if __name__ == "__main__":
    print(json.dumps(read_results(), indent=2))
