"""F1's read-only adapter for complete, pre-bound SR-B3 forward/replay runs."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .errors import InputError
from .io import read_json, read_jsonl, sha256_file
from .sr_contract import SR_CONTRACT_ID
from .sr_ledger import require_identity
from .sr_verify_fn import load_function_candidates, measure_function_campaign_exact_pc_gate


@dataclass(frozen=True)
class DCampaign:
    plan: Path
    run: Path
    replay: Path

    def artifact_paths(self) -> dict[str, Path]:
        return {"plan": self.plan / "pilot-functions.jsonl", "plan_summary": self.plan / "pilot-summary.json",
                "forward": self.run / "pilot-evidence.jsonl", "forward_summary": self.run / "pilot-summary.json",
                "replay": self.replay / "pilot-evidence.jsonl", "replay_summary": self.replay / "pilot-summary.json"}

    def artifact_bindings(self) -> dict[str, str]:
        return {key: sha256_file(path) for key, path in self.artifact_paths().items()}


def validate_run_build_binding(summary: dict, build_bindings: dict) -> dict:
    receipt = summary.get("ledger_build_binding")
    if not isinstance(receipt, dict):
        raise InputError("SR_LEDGER_D_BUILD_REQUIRED: campaign did not capture its build before execution")
    require_identity(receipt, "artifact_identity", "B3 build binding")
    environment = receipt.get("environment_identity")
    if (receipt.get("schema") != "armport_sr_function_build_binding_v1"
            or receipt.get("sr_contract_id") != SR_CONTRACT_ID
            or receipt.get("libraries") != build_bindings
            or not isinstance(environment, str) or len(environment) != 64
            or any(char not in "0123456789abcdef" for char in environment)):
        raise InputError("SR_LEDGER_D_BUILD: campaign build differs from F1's verified inputs")
    return receipt


def load_d_campaign(campaign: DCampaign, *, libraries, build_bindings: dict, s_owners: set) -> tuple[set, dict]:
    if campaign.run.resolve() == campaign.replay.resolve():
        raise InputError("SR_LEDGER_D_REPLAY: independent fresh replay namespace required")
    paths = campaign.artifact_paths()
    before = campaign.artifact_bindings()
    plan = list(read_jsonl(paths["plan"]))
    planned = {(row.get("library"), row.get("function_id")) for row in plan}
    if planned != s_owners or len(planned) != len(plan):
        raise InputError("SR_LEDGER_D_COHORT: the complete fresh S-tier owner cohort is required")
    candidates = {}
    for item in libraries:
        for candidate in load_function_candidates(library=item.library.name, packets=item.library.packets,
                                                   emit_library_dir=item.emitted):
            key = candidate.library, candidate.function_id
            if key in candidates:
                raise InputError("SR_LEDGER_D_COHORT: duplicate candidate owner")
            candidates[key] = candidate
    plan_summary = read_json(paths["plan_summary"])
    gates, receipts = [], []
    for prefix in ("forward", "replay"):
        summary = read_json(paths[f"{prefix}_summary"])
        receipts.append(validate_run_build_binding(summary, build_bindings))
        gates.append(measure_function_campaign_exact_pc_gate(
            plan, plan_summary, list(read_jsonl(paths[prefix])), summary, candidates, scope="all_s_tier",
        ))
    if gates[0] != gates[1] or receipts[0] != receipts[1]:
        raise InputError("SR_LEDGER_D_REPLAY: canonical fresh replay or build binding differs; STOP")
    if before != campaign.artifact_bindings():
        raise InputError("SR_LEDGER_INPUT_CHANGED: D evidence changed during verification")
    return planned, {"producer": "SR_B3_COMPLETE_FRESH_REPLAY", "artifacts": before,
                     "build_binding_identity": receipts[0]["artifact_identity"],
                     "canonical_evidence_identity": gates[0]["canonical_evidence_identity"],
                     "exact_pcs": gates[0]["exact_pc"]}
