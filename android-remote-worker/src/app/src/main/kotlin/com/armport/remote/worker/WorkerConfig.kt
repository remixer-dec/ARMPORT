package com.armport.remote.worker

import android.os.Build

internal object WorkerConfig {
    const val protocolVersion = 1L
    const val jobSchemaVersion = 1L
    const val caseSchemaVersion = 1L
    const val resultSchemaVersion = 1L
    const val lifecycleSchemaVersion = 1L
    const val providerProfile = "android-arm32-source"
    const val providerIdentity = "armport-android-worker"
    const val engineName = "android-arm32-native"
    const val engineVersion = "3"
    const val engineBuildPrefix = "armport-android-worker-v3"
    const val runnerVersion = "android-worker-control-v1"
    const val executorIdentity = "android-arm32-source-v1"
    const val caseCodec = "direct-rule"
    const val caseCodecVersion = "direct-rule-execution-case-v1"
    const val observationCodec = "direct-rule-observation-v1"
    const val oracleProviderProfile = "a32_instance_batch_v1"
    const val oracleAbiVersion = 1L
    const val oracleVectorGeneratorVersion = 6L
    const val oracleExecutionSemanticsVersion = 10L
    const val oracleAddressReservationAttempts = 3L
    const val oracleMaxConcurrency = 2L
    // Each admitted census is an immutable artifact-bound class. Fmodex
    // fallback-lookup words remain held out; MBExp's full structural census
    // retains its separately labelled SR_UNOWNED ownership without granting
    // those PCs module-emission ownership.
    private val oracleCensusBindings = listOf(
        jObject(
            "census_identity" to jString("sr-0.4-census-fmodex-v2-accepted"),
            "library" to jString("libfmodex.so"),
            "qualification_class" to jString("accepted"),
            "accepted_pc_count" to jNumber(98_016L),
            "fallback_pc_count" to jNumber(0L),
        ),
        jObject(
            "census_identity" to jString("sr-0.4-census-mbexp-v4-canonical-structural"),
            "library" to jString("libMBExpMobile.so"),
            "qualification_class" to jString("accepted"),
            "accepted_pc_count" to jNumber(840_289L),
            "fallback_pc_count" to jNumber(0L),
        ),
    )

    fun oracleCensusBindingAdmitted(binding: JObject): Boolean =
        oracleCensusBindings.any { it.canonical() == binding.canonical() }

    // Intended logical map. Native address capture/binding is still required;
    // these constants alone are not evidence that the source case executed.
    const val sourceCodeBase = 0x100000L
    const val sourceSentinel = 0x300000L
    const val fixtureAbiVersion = "armport-arm32-entry-v1"
    const val fixtureLibraryName = "libarmport_fixture.so"
    const val fixtureEntrySymbol = "armport_fixture_entry_v1"
    const val fixtureSourceArtifactIdentity = "android-arm32-fixture-source-v1"
    const val fixtureSourceArchitecture = "elf32-arm-arm-little"
    const val fixtureSourceRegionName = "source-function"
    const val fixtureSourceRegionId = "android-arm32-fixture-region-v1"
    val fixtureSourceInstructionIds = listOf("instruction-0", "instruction-1")
    val fixtureSourceBoundaryEvidence = listOf("trusted-fixture-exact-span-v1")
    const val fixtureSourceBytesHex = "010080e21eff2fe1"
    const val sourceEntryState = "arm32-entry-state-v1"
    const val sourceExitState = "arm32-return-state-v1"
    const val frozenTargetAbiName = "AAPCS64"
    const val frozenTargetStackAlignment = 16L

    const val maxArtifactBytes = 4L * 1024L * 1024L
    const val maxRequestBytes = 8L * 1024L * 1024L
    const val maxResponseBytes = 8L * 1024L * 1024L
    const val maxMemoryBytes = 4096L
    const val maxInstructions = 1000L
    const val maxWallTimeMs = 5000L
    const val maxConcurrency = 1L
    const val retainedJobLifetimeSeconds = 3600L
    const val maxLedgerBytes = 32 * 1024 * 1024
    const val maxRetainedRequestBytes = 8L * 1024L * 1024L
    const val maxRetainedArtifactBytes = 16L * 1024L * 1024L
    const val maxExpiredRequestIdentities = 4096
    const val requestDeadlineMs = 10_000L

    fun capabilities(
        pageSize: Long,
        processArchitecture: String,
        execution: Boolean,
        engineBuild: String,
    ): JObject {
        require(pageSize > 0L && pageSize and (pageSize - 1L) == 0L) {
            "OS page size is not a supported power of two"
        }
        val observationNames = (0..12).map { "guest_r$it" } + listOf(
            "nzcv", "stack_contract", "callee_saved", "memory",
            "completed_memory_effects", "outcome",
        )
        val observation = jObject(
            "projected_components" to jArray(if (execution) observationNames.map {
                jObject("name" to jString(it), "classification" to jString("architectural"))
            } else emptyList()),
            "registers" to jBool(execution),
            "integer_flags" to jBool(execution),
            "fp_flags" to jBool(false),
            "fp_state" to jBool(false),
            "vector_state" to jBool(false),
            "memory_before_after" to jBool(false),
            "ordered_completed_effects" to jBool(execution),
            "typed_exits" to jBool(execution),
            "fault_kind_address_pc" to jBool(false),
            "partial_fault_state" to jBool(false),
            "restart_metadata" to jBool(true),
            "runtime_effects" to jBool(false),
        )
        val source = jObject(
            "side" to jString("source"),
            "isa" to jString("armv7"),
            "byte_order" to jString("little"),
            "modes" to jArray(listOf(jString("arm"))),
            "abi_profile" to jString("AAPCS32"),
            "executable_memory" to jBool(execution),
            "page_size" to jNumber(pageSize),
            "address_min" to jNumber(0),
            "address_max" to jNumber(0xffffffffL),
            "observations" to observation,
            "executor_identity" to jString(executorIdentity),
            "runtime_services" to jArray(emptyList()),
            "allowed_side_effects" to jArray(emptyList()),
        )
        val limits = jObject(
            "max_artifact_bytes" to jNumber(maxArtifactBytes),
            "max_request_bytes" to jNumber(maxRequestBytes),
            "max_response_bytes" to jNumber(maxResponseBytes),
            "max_memory_bytes" to jNumber(maxMemoryBytes),
            "max_instructions" to jNumber(maxInstructions),
            "max_wall_time_ms" to jNumber(maxWallTimeMs),
            "max_concurrency" to jNumber(maxConcurrency),
            "retained_job_lifetime_s" to jNumber(retainedJobLifetimeSeconds),
        )
        val body = jObject(
            "protocol_version" to jNumber(protocolVersion),
            "provider_profile" to jString(providerProfile),
            "provider_identity" to jString(providerIdentity),
            "engine_name" to jString(engineName),
            "engine_version" to jString(engineVersion),
            "engine_build" to jString(engineBuild),
            "runner_version" to jString(runnerVersion),
            "operating_system" to jString("Android ${Build.VERSION.RELEASE}"),
            "host_architecture" to jString(processArchitecture),
            "sides" to jArray(listOf(source)),
            "limits" to limits,
        )
        val capabilityIdentity = sha256Hex(body.canonical().toByteArray(Charsets.US_ASCII))
        return JObject(body.values + ("capability_identity" to jString(capabilityIdentity)))
    }

    fun engineManifest(capabilities: JObject): ByteArray {
        val fields = capabilities.values
        return jObject(
            "schema_version" to jNumber(resultSchemaVersion),
            "provider_identity" to fields.getValue("provider_identity"),
            "engine_name" to fields.getValue("engine_name"),
            "engine_version" to fields.getValue("engine_version"),
            "engine_build" to fields.getValue("engine_build"),
            "runner_version" to fields.getValue("runner_version"),
            "operating_system" to fields.getValue("operating_system"),
            "host_architecture" to fields.getValue("host_architecture"),
        ).canonical().toByteArray(Charsets.US_ASCII)
    }

    fun oracleCapabilities(
        pageSize: Long,
        processArchitecture: String,
        nativeReadinessCode: String,
        workerSessionGeneration: Long,
    ): JObject {
        require(workerSessionGeneration > 0L) { "worker session generation must be positive" }
        val body = jObject(
            "protocol_version" to jNumber(protocolVersion),
            "provider_profile" to jString(oracleProviderProfile),
            "provider_identity" to jString(providerIdentity),
            "oracle_abi_version" to jNumber(oracleAbiVersion),
            "vector_generator_version" to jNumber(oracleVectorGeneratorVersion),
            "execution_semantics_version" to jNumber(oracleExecutionSemanticsVersion),
            "host_architecture" to jString(processArchitecture),
            "page_size" to jNumber(pageSize),
            "native_child_available" to jBool(nativeReadinessCode == "READY"),
            "job_submission_available" to jBool(nativeReadinessCode == "READY"),
            "readiness_code" to jString(
                if (nativeReadinessCode == "READY") "READY"
                else nativeReadinessCode,
            ),
            "census_bindings" to jArray(oracleCensusBindings),
            "limits" to jObject(
                "max_batch_bytes" to jNumber(16L * 1024L * 1024L),
                "max_output_bytes" to jNumber(64L * 1024L * 1024L),
                "max_vectors" to jNumber(1_000_000L),
                "max_wall_time_ms" to jNumber(5L * 60L * 1000L),
                "max_concurrency" to jNumber(oracleMaxConcurrency),
                "max_address_reservation_attempts" to
                    jNumber(oracleAddressReservationAttempts),
            ),
        )
        return JObject(body.values + mapOf(
            "capability_identity" to jString(
                sha256Hex(body.canonical().toByteArray(Charsets.US_ASCII)),
            ),
            // A live-session binding is intentionally outside the stable
            // semantic capability identity so restarts do not invalidate
            // reusable, identity-validated result-cache bytes.
            "worker_session_generation" to jNumber(workerSessionGeneration),
        ))
    }
}
