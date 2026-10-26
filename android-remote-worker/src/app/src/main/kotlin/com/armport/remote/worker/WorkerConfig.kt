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
    const val oracleVectorGeneratorVersion = 7L
    const val oracleExecutionSemanticsVersion = 11L
    const val oracleAddressReservationAttempts = 3L
    const val nativeMaxConcurrency = 4L
    const val controlThreadCount = nativeMaxConcurrency * 2L
    const val oracleMaxConcurrency = nativeMaxConcurrency
    const val functionProviderProfile = "a32_function_batch_v1"
    const val functionAbiVersion = 1L
    const val functionVectorGeneratorVersion = 2L
    const val functionExecutionSemanticsVersion = 6L
    const val functionAddressReservationAttempts = 3L
    const val functionMaxConcurrency = nativeMaxConcurrency
    const val functionMaxBatchBytes = 128L * 1024L * 1024L
    const val functionArtifactChunkBytes = 2L * 1024L * 1024L
    // SR-C1 device equivalence of the guest support image against the
    // device's own libc.so.  Batches travel as ordinary runtime artifacts.
    const val supportProviderProfile = "a32_support_equivalence_v1"
    const val supportAbiVersion = 1L
    const val supportExecutionSemanticsVersion = 1L
    const val supportAddressReservationAttempts = 3L
    const val supportMaxConcurrency = nativeMaxConcurrency
    // Hex transport through /v1/artifacts must stay under maxRequestBytes.
    const val supportMaxBatchBytes = 2L * 1024L * 1024L
    const val supportMaxOutputBytes = 1024L * 1024L
    const val supportMaxTrialsPerFamily = 4_000_000L
    // SR-C2 comparison against Android's real ARM32 dynamic linker. The two
    // product ELFs are immutable APK native artifacts; the request carries
    // their expected artifact-boundary identities.
    const val loaderProviderProfile = "a32_loader_dump_v1"
    const val loaderAbiVersion = 1L
    const val loaderExecutionSemanticsVersion = 2L
    const val loaderMaxConcurrency = nativeMaxConcurrency
    const val loaderMaxBatchBytes = 4096L
    // The result is hex-encoded inside JSON; retain 16 KiB response overhead.
    const val loaderMaxOutputBytes = (8L * 1024L * 1024L - 16L * 1024L) / 2L
    // Admitted census classes come from the census-bindings asset written by
    // tools/sr_worker_census_manifest.py. Admission fails closed until loaded.
    private var oracleCensusBindings: List<JObject> = emptyList()

    fun loadOracleCensusBindings(bytes: ByteArray) {
        val body = parseCanonicalJson(bytes, "census bindings", maxBytes = 64 * 1024)
        check(body.number("schema_version") == 1L) { "census binding manifest schema is unsupported" }
        val bindings = body.array("bindings").values.map { value ->
            val binding = value as? JObject ?: error("census binding must be an object")
            binding.exactKeys(
                setOf("census_identity", "library", "qualification_class", "accepted_pc_count", "fallback_pc_count"),
            )
        }
        check(bindings.isNotEmpty()) { "census binding manifest is empty" }
        check(bindings.map { it.string("library") }.toSet().size == bindings.size) {
            "census binding manifest repeats a library"
        }
        oracleCensusBindings = bindings
    }

    fun oracleCensusBindingAdmitted(binding: JObject): Boolean =
        censusBindings().any { it.canonical() == binding.canonical() }

    // Bindings the authenticated client registers at runtime, kept in
    // filesDir, so a new census needs no APK rebuild. The cache-identity
    // product censuses stay asset-only so published identities never move.
    private const val maxRuntimeCensusBindings = 256
    private const val maxRuntimeCensusBytes = 256 * 1024
    private var runtimeCensusBindings: List<JObject> = emptyList()
    private var runtimeCensusFile: java.io.File? = null

    @Synchronized
    fun loadRuntimeCensusBindings(file: java.io.File) {
        runtimeCensusFile = file
        if (!file.isFile) return
        val body = parseCanonicalJson(readBounded(file, maxRuntimeCensusBytes),
            "runtime census bindings", maxRuntimeCensusBytes)
        check(body.number("schema_version") == 1L) { "runtime census binding schema is unsupported" }
        runtimeCensusBindings = body.array("bindings").values.map {
            runtimeCensusBinding(it as? JObject ?: error("census binding must be an object"))
        }
    }

    @Synchronized
    fun censusBindings(): List<JObject> = oracleCensusBindings + runtimeCensusBindings

    /** Admits one accepted census class; returns false when it is already admitted. */
    @Synchronized
    fun registerCensusBinding(binding: JObject): Boolean {
        val checked = runtimeCensusBinding(binding)
        if (oracleCensusBindingAdmitted(checked)) return false
        require(runtimeCensusBindings.size < maxRuntimeCensusBindings) { "runtime census binding limit reached" }
        val file = runtimeCensusFile ?: error("runtime census binding store is unavailable")
        val next = runtimeCensusBindings + checked
        val bytes = jObject("schema_version" to jNumber(1L), "bindings" to jArray(next))
            .canonical().toByteArray(Charsets.US_ASCII)
        require(bytes.size <= maxRuntimeCensusBytes) { "runtime census bindings exceed their limit" }
        durableReplace(file, bytes)
        runtimeCensusBindings = next
        return true
    }

    private fun runtimeCensusBinding(value: JObject): JObject {
        val binding = value.exactKeys(
            setOf("census_identity", "library", "qualification_class", "accepted_pc_count", "fallback_pc_count"),
        )
        val library = binding.string("library", 128)
        require(Regex("lib[A-Za-z0-9_+.-]+\\.so").matches(library)) { "census library name is invalid" }
        require(library !in batchCapabilityIdentityCensusLibraries) {
            "cache-identity census bindings are fixed by the installed worker"
        }
        require(Regex("sr-[A-Za-z0-9._+-]{1,120}").matches(binding.string("census_identity", 128))) {
            "census identity is invalid"
        }
        require(binding.string("qualification_class", 32) == "accepted") { "only accepted census classes are admitted" }
        require(binding.number("accepted_pc_count", 1) > 0L && binding.number("fallback_pc_count") == 0L) {
            "census PC counts are invalid"
        }
        return binding
    }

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
    const val functionMaxOutputBytes = (maxResponseBytes - 16L * 1024L) / 2L
    const val maxMemoryBytes = 4096L
    const val maxInstructions = 1000L
    const val maxWallTimeMs = 5000L
    const val maxConcurrency = 1L
    const val retainedJobLifetimeSeconds = 3600L
    const val maxLedgerBytes = 32 * 1024 * 1024
    const val maxRetainedRequestBytes = 8L * 1024L * 1024L
    const val maxRetainedArtifactBytes = 256L * 1024L * 1024L
    // Native-resident function payloads (batches, uploads, output reservations,
    // results): a third of the memory available at startup, capped to leave the
    // low-memory killer ample headroom for native children.
    const val maxNativePayloadBytes = 1024L * 1024L * 1024L
    const val minNativePayloadBytes = 128L * 1024L * 1024L
    // A 32-bit parent shares ~3 GiB of address space with the Java heap and
    // ART; ~26 MiB batch blocks failed malloc at 784 MiB reserved. Keep the
    // ledger well inside the contiguous space the allocator can serve.
    const val maxNativePayloadBytes32 = 512L * 1024L * 1024L
    fun nativePayloadBudgetBytes(availableMemory: Long, is64Bit: Boolean = true): Long =
        minOf(if (is64Bit) maxNativePayloadBytes else maxNativePayloadBytes32, availableMemory / 3L)
            .coerceAtLeast(minNativePayloadBytes)
    const val maxExpiredRequestIdentities = 4096
    const val requestDeadlineMs = 10_000L

    // Concurrency is an operational scheduler limit, not a result-semantic
    // property.  The original v1 capability identity included the value 2;
    // normalize only that field when computing the stable identity so raising
    // the live ceiling does not invalidate compatible result-cache records.
    private const val batchCapabilityIdentityConcurrency = 2L
    private val batchCapabilityIdentityCensusLibraries = setOf(
        "libfmodex.so",
        "libMBExpMobile.so",
    )

    private fun stableBatchCapabilityIdentity(body: JObject): String {
        val limits = body.obj("limits")
        val identityLimits = JObject(
            limits.values + (
                "max_concurrency" to jNumber(batchCapabilityIdentityConcurrency)
            ),
        )
        var identityValues = body.values + ("limits" to identityLimits)
        val censusBindings = body.values["census_bindings"]
        if (censusBindings != null) {
            require(censusBindings is JArray) {
                "batch capability census bindings must be an array"
            }
            val bindings = censusBindings.values.map {
                require(it is JObject) {
                    "batch capability census binding must be an object"
                }
                it
            }
            val identityBindings = bindings.filter {
                it.string("library") in batchCapabilityIdentityCensusLibraries
            }
            require(
                identityBindings.size == batchCapabilityIdentityCensusLibraries.size &&
                    identityBindings.map { it.string("library") }.toSet() ==
                    batchCapabilityIdentityCensusLibraries
            ) {
                "batch capability identity product census set is incomplete"
            }
            identityValues = identityValues + (
                "census_bindings" to JArray(identityBindings)
            )
        }
        val identityBody = JObject(identityValues)
        return sha256Hex(identityBody.canonical().toByteArray(Charsets.US_ASCII))
    }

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
                "max_output_bytes" to jNumber(functionMaxOutputBytes),
                "max_vectors" to jNumber(1_000_000L),
                "max_wall_time_ms" to jNumber(5L * 60L * 1000L),
                "max_concurrency" to jNumber(oracleMaxConcurrency),
                "max_address_reservation_attempts" to
                    jNumber(oracleAddressReservationAttempts),
            ),
        )
        return JObject(body.values + mapOf(
            "capability_identity" to jString(
                stableBatchCapabilityIdentity(body),
            ),
            // A live-session binding is intentionally outside the stable
            // semantic capability identity so restarts do not invalidate
            // reusable, identity-validated result-cache bytes.
            "worker_session_generation" to jNumber(workerSessionGeneration),
        ))
    }

    fun supportCapabilities(
        pageSize: Long,
        processArchitecture: String,
        nativeReadinessCode: String,
        workerSessionGeneration: Long,
    ): JObject {
        require(workerSessionGeneration > 0L) { "worker session generation must be positive" }
        val body = jObject(
            "protocol_version" to jNumber(protocolVersion),
            "provider_profile" to jString(supportProviderProfile),
            "provider_identity" to jString(providerIdentity),
            "support_abi_version" to jNumber(supportAbiVersion),
            "execution_semantics_version" to jNumber(supportExecutionSemanticsVersion),
            "host_architecture" to jString(processArchitecture),
            "page_size" to jNumber(pageSize),
            "native_child_available" to jBool(nativeReadinessCode == "READY"),
            "job_submission_available" to jBool(nativeReadinessCode == "READY"),
            "readiness_code" to jString(nativeReadinessCode),
            "limits" to jObject(
                "max_batch_bytes" to jNumber(supportMaxBatchBytes),
                "max_output_bytes" to jNumber(supportMaxOutputBytes),
                "max_trials_per_family" to jNumber(supportMaxTrialsPerFamily),
                "max_wall_time_ms" to jNumber(5L * 60L * 1000L),
                "max_concurrency" to jNumber(supportMaxConcurrency),
                "max_address_reservation_attempts" to
                    jNumber(supportAddressReservationAttempts),
            ),
        )
        return JObject(body.values + mapOf(
            "capability_identity" to jString(
                stableBatchCapabilityIdentity(body),
            ),
            "worker_session_generation" to jNumber(workerSessionGeneration),
        ))
    }

    fun loaderCapabilities(
        pageSize: Long,
        processArchitecture: String,
        nativeReadinessCode: String,
        workerSessionGeneration: Long,
    ): JObject {
        require(workerSessionGeneration > 0L) { "worker session generation must be positive" }
        val body = jObject(
            "protocol_version" to jNumber(protocolVersion),
            "provider_profile" to jString(loaderProviderProfile),
            "provider_identity" to jString(providerIdentity),
            "loader_abi_version" to jNumber(loaderAbiVersion),
            "execution_semantics_version" to jNumber(loaderExecutionSemanticsVersion),
            "host_architecture" to jString(processArchitecture),
            "page_size" to jNumber(pageSize),
            "native_child_available" to jBool(nativeReadinessCode == "READY"),
            "job_submission_available" to jBool(nativeReadinessCode == "READY"),
            "readiness_code" to jString(nativeReadinessCode),
            "packaged_images" to jArray(listOf(
                jString("libfmodex.so"), jString("libMBExpMobile.so"),
            )),
            "limits" to jObject(
                "max_batch_bytes" to jNumber(loaderMaxBatchBytes),
                "max_output_bytes" to jNumber(loaderMaxOutputBytes),
                "max_wall_time_ms" to jNumber(5L * 60L * 1000L),
                "max_concurrency" to jNumber(loaderMaxConcurrency),
            ),
        )
        return JObject(body.values + mapOf(
            "capability_identity" to jString(stableBatchCapabilityIdentity(body)),
            "worker_session_generation" to jNumber(workerSessionGeneration),
        ))
    }

    fun functionCapabilities(
        pageSize: Long,
        processArchitecture: String,
        nativeReadinessCode: String,
        workerSessionGeneration: Long,
    ): JObject {
        require(workerSessionGeneration > 0L) { "worker session generation must be positive" }
        val body = jObject(
            "protocol_version" to jNumber(protocolVersion),
            "provider_profile" to jString(functionProviderProfile),
            "provider_identity" to jString(providerIdentity),
            "function_abi_version" to jNumber(functionAbiVersion),
            "vector_generator_version" to jNumber(functionVectorGeneratorVersion),
            "execution_semantics_version" to jNumber(functionExecutionSemanticsVersion),
            "host_architecture" to jString(processArchitecture),
            "page_size" to jNumber(pageSize),
            "native_child_available" to jBool(nativeReadinessCode == "READY"),
            "job_submission_available" to jBool(nativeReadinessCode == "READY"),
            "readiness_code" to jString(nativeReadinessCode),
            "artifact_upload" to jObject(
                "sequential_chunks" to jBool(true),
                "artifact_boundary_sha256" to jBool(true),
                "max_chunk_bytes" to jNumber(functionArtifactChunkBytes),
            ),
            "limits" to jObject(
                "max_batch_bytes" to jNumber(functionMaxBatchBytes),
                "max_output_bytes" to jNumber(64L * 1024L * 1024L),
                "max_vectors" to jNumber(4096L),
                // The native function oracle accepts the full frozen-pilot
                // bound.  Advertising the old 4,096 value would make a
                // current worker look stale and could admit an undersized
                // campaign contract.
                "max_events_per_vector" to jNumber(32768L),
                "max_wall_time_ms" to jNumber(5L * 60L * 1000L),
                "max_concurrency" to jNumber(functionMaxConcurrency),
                "max_address_reservation_attempts" to
                    jNumber(functionAddressReservationAttempts),
            ),
        )
        return JObject(body.values + mapOf(
            "capability_identity" to jString(
                stableBatchCapabilityIdentity(body),
            ),
            "worker_session_generation" to jNumber(workerSessionGeneration),
            // Transport negotiation is not result semantics: deliberately
            // outside the unchanged semantic capability/cache identity body.
            // The additive fixture is selected by the immutable batch flags.
            // Legacy flags-zero bytes and their cache identity stay unchanged.
            "function_cpu_affinity" to jObject(
                "policy" to jString("same-model-performance-class-v1"),
            ),
            "function_input_profiles" to jObject(
                "bounded_object_version" to jNumber(1),
                "bounded_stack_arguments_version" to jNumber(1),
            ),
            "function_boundary_profiles" to jObject(
                "noreturn_version" to jNumber(1),
            ),
            // Only inputs declaring kernel-range guards select these semantics.
            // Unaffected batches retain their existing capability/cache identity.
            "function_memory_guards" to jObject(
                "kernel_range_version" to jNumber(1),
            ),
            "function_transport" to jObject(
                "http_keepalive_version" to jNumber(1),
                "binary_chunk_version" to jNumber(1),
                "artifact_copy_version" to jNumber(1),
                "artifact_patch_version" to jNumber(1),
                "combined_submission_version" to jNumber(1),
                "artifact_admission_lease_version" to jNumber(1),
                "artifact_release_version" to jNumber(1),
                "result_recovery_lease_version" to jNumber(1),
                "binary_result_version" to jNumber(1),
            ),
        ))
    }
}
