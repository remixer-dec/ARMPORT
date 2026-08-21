from __future__ import annotations

import unittest

from armport import apk, models, project_jobs, project_service, sharding
from armport.contracts import artifact_contract_versions
from armport.release import CONTRACT_VERSIONS, build_runtime_identity
from armport.translation_artifacts import TRANSLATION_ARTIFACT_SCHEMA_VERSION
from armport.translation_engine import ENGINE_CONTRACT_VERSION


class ContractCatalogTests(unittest.TestCase):
    def test_manifest_catalog_matches_artifact_producers(self) -> None:
        expected = artifact_contract_versions()

        self.assertEqual(CONTRACT_VERSIONS, expected)
        self.assertEqual(expected["apk_plan"], apk.APK_PLAN_SCHEMA_VERSION)
        self.assertEqual(expected["apk_report"], apk.APK_REPORT_SCHEMA_VERSION)
        self.assertEqual(expected["function_packet"], models.SCHEMA_VERSION)
        self.assertEqual(
            expected["function_shards"], sharding.FUNCTION_SHARD_SCHEMA_VERSION
        )
        self.assertEqual(expected["project_job"], project_jobs.JOB_SCHEMA_VERSION)
        self.assertEqual(
            expected["project_service"], project_service.PROJECT_SERVICE_SCHEMA_VERSION
        )
        self.assertEqual(expected["translation_engine"], ENGINE_CONTRACT_VERSION)
        self.assertEqual(
            expected["translation_artifacts"], TRANSLATION_ARTIFACT_SCHEMA_VERSION
        )

    def test_runtime_identity_is_stable_and_records_decoder_versions(self) -> None:
        first = build_runtime_identity()
        second = build_runtime_identity()

        self.assertEqual(first, second)
        self.assertEqual(len(first["identity_id"]), 64)
        self.assertGreater(first["source"]["files"], 1)
        self.assertEqual(
            set(first["dependencies"]), {"capstone", "pyelftools", "unicorn"}
        )


if __name__ == "__main__":
    unittest.main()
