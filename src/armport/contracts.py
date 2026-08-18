"""Typed catalog for artifact and external-boundary contract versions."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ContractVersion:
    """One named positive integer contract version."""

    name: str
    version: int

    def __post_init__(self) -> None:
        if not self.name or self.version <= 0:
            raise ValueError("contract name and version must be positive")


APK_PLAN_SCHEMA_VERSION = 1
APK_REPORT_SCHEMA_VERSION = 2
APPLICATION_RUNNER_CONTRACT_VERSION = 1
COMPATIBILITY_REPORT_SCHEMA_VERSION = 2
COMPATIBILITY_CORPUS_SCHEMA_VERSION = 1
FUNCTION_PACKET_SCHEMA_VERSION = 1
FUNCTION_SHARD_SCHEMA_VERSION = 1
LAYOUT_PLANNER_CONTRACT_VERSION = 2
LOADER_RUNNER_CONTRACT_VERSION = 1
PROJECT_JOB_SCHEMA_VERSION = 1
PROJECT_SERVICE_SCHEMA_VERSION = 3
TRANSLATION_CONTRACT_VERSION = 2
TRANSLATION_CACHE_CONTRACT_VERSION = 6
TRANSLATION_ENGINE_CONTRACT_VERSION = 2
TRANSLATION_ARTIFACT_SCHEMA_VERSION = 1
VALIDATION_RUNNER_CONTRACT_VERSION = 2


ARTIFACT_CONTRACTS = (
    ContractVersion("apk_plan", APK_PLAN_SCHEMA_VERSION),
    ContractVersion("apk_report", APK_REPORT_SCHEMA_VERSION),
    ContractVersion("application_runner", APPLICATION_RUNNER_CONTRACT_VERSION),
    ContractVersion("compatibility_report", COMPATIBILITY_REPORT_SCHEMA_VERSION),
    ContractVersion("compatibility_corpus", COMPATIBILITY_CORPUS_SCHEMA_VERSION),
    ContractVersion("function_packet", FUNCTION_PACKET_SCHEMA_VERSION),
    ContractVersion("function_shards", FUNCTION_SHARD_SCHEMA_VERSION),
    ContractVersion("layout_planner", LAYOUT_PLANNER_CONTRACT_VERSION),
    ContractVersion("loader_runner", LOADER_RUNNER_CONTRACT_VERSION),
    ContractVersion("project_job", PROJECT_JOB_SCHEMA_VERSION),
    ContractVersion("project_service", PROJECT_SERVICE_SCHEMA_VERSION),
    ContractVersion("translation", TRANSLATION_CONTRACT_VERSION),
    ContractVersion("translation_cache", TRANSLATION_CACHE_CONTRACT_VERSION),
    ContractVersion("translation_engine", TRANSLATION_ENGINE_CONTRACT_VERSION),
    ContractVersion("translation_artifacts", TRANSLATION_ARTIFACT_SCHEMA_VERSION),
    ContractVersion("validation_runner", VALIDATION_RUNNER_CONTRACT_VERSION),
)


def artifact_contract_versions() -> dict[str, int]:
    """Return the canonical manifest representation of the contract catalog."""

    result = {item.name: item.version for item in ARTIFACT_CONTRACTS}
    if len(result) != len(ARTIFACT_CONTRACTS):
        raise RuntimeError("artifact contract names must be unique")
    return result
