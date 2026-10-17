package com.armport.remote.worker

private fun validSource() = FixtureSourceShape(
    WorkerConfig.executorIdentity,
    "entry",
    WorkerConfig.fixtureSourceArtifactIdentity,
    WorkerConfig.fixtureSourceArchitecture,
    WorkerConfig.fixtureSourceRegionName,
    0,
    WorkerConfig.fixtureSourceBytesHex,
    8,
    setOf("read", "execute"),
    WorkerConfig.fixtureSourceRegionId,
    "full_function",
    0,
    8,
    WorkerConfig.sourceEntryState,
    WorkerConfig.sourceExitState,
    listOf("instruction-0", "instruction-1"),
    listOf("instruction-0", "instruction-1"),
    listOf(
        FixtureInstructionShape(0, 4, 4, "arm"),
        FixtureInstructionShape(4, 8, 4, "arm"),
    ),
    WorkerConfig.fixtureSourceBoundaryEvidence,
    true,
)

private fun validObservation(): FixtureObservationShape {
    val projection = FixtureAdmissionRules.projectionNames.map { it to "architectural" }
    return FixtureObservationShape(
        projection, projection,
        registers = true, integerFlags = true,
        fpFlags = false, fpState = false, vectorState = false,
        memoryBeforeAfter = false, orderedCompletedEffects = true, typedExits = true,
        faultKindAddressPc = false, partialFaultState = false, restartMetadata = false,
        runtimeEffects = false, memoryRequirementCount = 0, runtimeRequirementCount = 0,
        faultDetail = false,
    )
}

private fun validState() = FixtureStateShape(
    registerCount = 13,
    registersInRange = true,
    nzcv = 10,
    stackPointer = 0x401000,
    stackSize = 4096,
    memoryRegionCount = 0,
    instructionLimit = 64,
    requestedMemoryBytes = 4096,
    requestedInstructions = 64,
    initialProjectionMatches = true,
)

private fun expectRejected(label: String, block: () -> Unit) {
    try {
        block()
    } catch (_: ProtocolFailure) {
        return
    }
    error("near-miss was admitted: $label")
}

private fun legacyBatchCapabilityIdentity(capability: JObject): String {
    val body = capability.values - setOf(
        "capability_identity", "worker_session_generation", "function_transport", "function_input_profiles",
        "function_boundary_profiles", "function_memory_guards",
    )
    val limits = body.getValue("limits") as JObject
    val legacyLimits = JObject(
        limits.values + ("max_concurrency" to jNumber(2L)),
    )
    var legacyValues = body + ("limits" to legacyLimits)
    val censusBindings = body["census_bindings"]
    if (censusBindings != null) {
        check(censusBindings is JArray)
        val productLibraries = setOf("libfmodex.so", "libMBExpMobile.so")
        val productBindings = censusBindings.values.filter {
            it is JObject && it.string("library") in productLibraries
        }
        check(productBindings.size == productLibraries.size)
        check(productBindings.map { (it as JObject).string("library") }.toSet() ==
            productLibraries)
        legacyValues = legacyValues + ("census_bindings" to JArray(productBindings))
    }
    val legacyBody = JObject(legacyValues)
    return sha256Hex(legacyBody.canonical().toByteArray(Charsets.US_ASCII))
}

fun main() {
    val binaryMetadata = jObject(
        "status" to jString("completed"), "request_identity" to jString("a".repeat(64)),
        "job_id" to jString(functionJobId(7L,1L)), "output_bytes" to jNumber(9L*1024*1024),
        "wall_time_ms" to jNumber(100), "queue_wait_ms" to jNumber(2),
    )
    val binaryHeaders = String(functionBinaryHeaders(binaryMetadata,9*1024*1024,true),Charsets.US_ASCII)
    check(binaryHeaders.contains("Content-Length: 9437184\r\n"))
    check(binaryHeaders.contains("Content-Type: application/octet-stream\r\n"))
    check(binaryHeaders.contains("Connection: keep-alive\r\n"))
    check(!binaryHeaders.contains("output_hex"))
    expectRejected("binary result size mismatch") { functionBinaryHeaders(binaryMetadata,96,false) }
    expectRejected("binary result oversize") { functionBinaryHeaders(binaryMetadata,65*1024*1024,false) }
    expectRejected("binary header injection") { functionBinaryHeaders(
        JObject(binaryMetadata.values+("job_id" to jString("bad\r\nheader"))),9*1024*1024,false) }
    println("binary_result_vectors=PASS large_frame=1 exact_size=1 job_binding=1 header_injection_rejected=1")
    checkReferenceCaptureStorage()
    checkReferenceExit()
    checkReferencePackage()
    checkReferenceGlStatus()
    check(WorkerHttpConnections.retain("KEEP-ALIVE",1))
    check(!WorkerHttpConnections.retain("close",1))
    check(!WorkerHttpConnections.retain(null,1))
    check(!WorkerHttpConnections.retain("keep-alive",WorkerHttpConnections.maxRequests))
    val channels = WorkerHttpConnections()
    repeat(8) { check(channels.acquire(4)) }
    check(!channels.acquire(4))
    channels.release()
    check(channels.acquire(4))
    repeat(8) { channels.release() }
    println("http_channel_vectors=PASS opt_in=1 legacy_close=1 request_bound=1 control_reserve=1 release=1")
    val recovery = FunctionResultRecovery("one",100)
    recovery.completed(10)
    check(recovery.protects(20))
    expectRejected("recovery wrong nonce") { recovery.acknowledge("two",true) }
    expectRejected("recovery unfinished") { recovery.acknowledge("one",false) }
    check(recovery.protects(109))
    check(!recovery.protects(110))
    recovery.acknowledge("one",true)
    recovery.acknowledge("one",true)
    check(!recovery.protects(20))
    check(!FunctionResultRecovery(null).protects(0))
    println("result_recovery_vectors=PASS protected=1 wrong_nonce=1 unfinished=1 idempotent=1 expiry=1 legacy=1")
    check(WorkerScheduling.maximum(2L * 1024 * 1024 * 1024, false) == 10)
    check(WorkerScheduling.maximum(1024L * 1024 * 1024, false) == 4)
    check(WorkerScheduling.maximum(2L * 1024 * 1024 * 1024, true) == 0)
    for (count in WorkerScheduling.presets) WorkerScheduling.requireCount(count, 10, false)
    expectRejected("worker busy") { WorkerScheduling.requireCount(4, 10, true) }
    expectRejected("worker memory") { WorkerScheduling.requireCount(8, 4, false) }
    expectRejected("worker unsupported") { WorkerScheduling.requireCount(3, 10, false) }
    check(WorkerScheduling.startupCount(10,4) == 4)
    check(WorkerScheduling.startupCount(8,6) == 6)
    check(WorkerScheduling.startupCount(3,10) == 4)
    check(WorkerScheduling.startupCount(8,0) == 1)
    check(WorkerScheduling.connectionLimit(10) == 28)
    check(WorkerScheduling.connectionLimit(4) == 16)
    runFunctionTransportChecks()
    check(oracleJobId(7L, 1L) == "oracle-7-00000001")
    check(oracleJobId(8L, 1L) != oracleJobId(7L, 1L))
    check(runCatching { oracleJobId(0L, 1L) }.isFailure)
    val oracleReady = WorkerConfig.oracleCapabilities(
        4096, "armeabi-v7a/32-bit", "READY", 7L,
    )
    check(oracleReady.string("provider_profile") == WorkerConfig.oracleProviderProfile)
    check(oracleReady.bool("native_child_available"))
    check(oracleReady.bool("job_submission_available"))
    check(oracleReady.string("readiness_code") == "READY")
    check(oracleReady.number("vector_generator_version") ==
        WorkerConfig.oracleVectorGeneratorVersion)
    check(oracleReady.number("execution_semantics_version") ==
        WorkerConfig.oracleExecutionSemanticsVersion)
    check(oracleReady.obj("limits").number("max_address_reservation_attempts") ==
        WorkerConfig.oracleAddressReservationAttempts)
    check(oracleReady.obj("limits").number("max_concurrency") ==
        WorkerConfig.oracleMaxConcurrency)
    check(WorkerConfig.oracleMaxConcurrency == 4L)
    check(WorkerConfig.controlThreadCount >= WorkerConfig.nativeMaxConcurrency * 2L)
    check(oracleReady.string("capability_identity") ==
        legacyBatchCapabilityIdentity(oracleReady))
    check(oracleReady.number("worker_session_generation") == 7L)
    check(oracleReady.array("census_bindings").values.size == 4)
    check(WorkerConfig.oracleCensusBindingAdmitted(
        oracleReady.array("census_bindings").values[0] as JObject,
    ))
    check(WorkerConfig.oracleCensusBindingAdmitted(
        oracleReady.array("census_bindings").values[1] as JObject,
    ))
    check(WorkerConfig.oracleCensusBindingAdmitted(
        oracleReady.array("census_bindings").values[2] as JObject,
    ))
    check(WorkerConfig.oracleCensusBindingAdmitted(
        oracleReady.array("census_bindings").values[3] as JObject,
    ))
    check(!WorkerConfig.oracleCensusBindingAdmitted(jObject(
        "census_identity" to jString("other"),
        "library" to jString("libMBExpMobile.so"),
        "qualification_class" to jString("accepted"),
        "accepted_pc_count" to jNumber(840_289L),
        "fallback_pc_count" to jNumber(0L),
    )))
    val oracleBusy = WorkerConfig.oracleCapabilities(
        4096, "armeabi-v7a/32-bit", "ORACLE_ADDRESS_BUSY", 7L,
    )
    check(!oracleBusy.bool("native_child_available"))
    check(!oracleBusy.bool("job_submission_available"))
    check(oracleBusy.string("readiness_code") == "ORACLE_ADDRESS_BUSY")
    println("oracle_capability_vectors=PASS native_ready=1 accepted_only=1")

    check(functionJobId(7L, 1L) == "function-7-00000001")
    check(functionJobId(8L, 1L) != functionJobId(7L, 1L))
    check(runCatching { functionJobId(0L, 1L) }.isFailure)
    val functionReady = WorkerConfig.functionCapabilities(
        4096L, "armeabi-v7a/32-bit", "READY", 7L,
    )
    check(functionReady.string("provider_profile") == WorkerConfig.functionProviderProfile)
    check(functionReady.bool("native_child_available"))
    check(functionReady.bool("job_submission_available"))
    check(functionReady.string("readiness_code") == "READY")
    check(functionReady.obj("artifact_upload").bool("sequential_chunks"))
    check(functionReady.obj("limits").number("max_batch_bytes") ==
        WorkerConfig.functionMaxBatchBytes)
    check(functionReady.obj("limits").number("max_concurrency") ==
        WorkerConfig.functionMaxConcurrency)
    check(functionReady.obj("limits").number("max_events_per_vector") == 32768L)
    check(functionReady.number("execution_semantics_version") == 6L)
    check(functionReady.obj("function_input_profiles").number("bounded_object_version") == 1L)
    check(functionReady.obj("function_input_profiles").number("bounded_stack_arguments_version") == 1L)
    check(functionReady.obj("function_boundary_profiles").number("noreturn_version") == 1L)
    check(functionReady.obj("function_memory_guards").number("kernel_range_version") == 1L)
    check(functionReady.obj("function_transport").number("binary_result_version") == 1L)
    check(WorkerConfig.functionMaxConcurrency == 4L)
    check(functionReady.string("capability_identity") ==
        legacyBatchCapabilityIdentity(functionReady))
    for (count in WorkerScheduling.presets) {
        val configured = WorkerScheduling.capabilities(functionReady,count)
        check(configured.obj("limits").number("max_concurrency") == count.toLong())
        check(configured.string("capability_identity") == functionReady.string("capability_identity"))
        check(configured.string("capability_identity") == legacyBatchCapabilityIdentity(configured))
    }
    println("worker_scheduling_vectors=PASS presets=6 busy_rejection=1 memory_rejection=1 stable_cache_identity=1")
    check(functionReady.number("worker_session_generation") == 7L)
    val functionBusy = WorkerConfig.functionCapabilities(
        4096L, "armeabi-v7a/32-bit", "FUNCTION_ADDRESS_BUSY", 8L,
    )
    check(!functionBusy.bool("native_child_available"))
    check(!functionBusy.bool("job_submission_available"))
    println("function_capability_vectors=PASS native_ready=1 chunked_artifact=1")

    check(supportJobId(7L, 1L) == "support-7-00000001")
    check(supportJobId(8L, 1L) != supportJobId(7L, 1L))
    check(runCatching { supportJobId(0L, 1L) }.isFailure)
    val supportReady = WorkerConfig.supportCapabilities(
        4096L, "armeabi-v7a/32-bit", "READY", 7L,
    )
    check(supportReady.string("provider_profile") == WorkerConfig.supportProviderProfile)
    check(supportReady.number("support_abi_version") == WorkerConfig.supportAbiVersion)
    check(supportReady.number("execution_semantics_version") ==
        WorkerConfig.supportExecutionSemanticsVersion)
    check(supportReady.bool("native_child_available"))
    check(supportReady.bool("job_submission_available"))
    check(supportReady.string("readiness_code") == "READY")
    check(supportReady.obj("limits").number("max_batch_bytes") ==
        WorkerConfig.supportMaxBatchBytes)
    // A batch must fit /v1/artifacts hex transport inside one request.
    check(WorkerConfig.supportMaxBatchBytes * 2L + 4096L < WorkerConfig.maxRequestBytes)
    check(WorkerConfig.supportMaxBatchBytes <= WorkerConfig.maxArtifactBytes)
    check(supportReady.obj("limits").number("max_address_reservation_attempts") ==
        WorkerConfig.supportAddressReservationAttempts)
    check(supportReady.string("capability_identity") ==
        legacyBatchCapabilityIdentity(supportReady))
    check(supportReady.number("worker_session_generation") == 7L)
    check(supportReady.string("capability_identity") != functionReady.string("capability_identity"))
    val supportBusy = WorkerConfig.supportCapabilities(
        4096L, "armeabi-v7a/32-bit", "SUPPORT_ADDRESS_BUSY", 8L,
    )
    check(!supportBusy.bool("native_child_available"))
    check(!supportBusy.bool("job_submission_available"))
    check(supportBusy.string("readiness_code") == "SUPPORT_ADDRESS_BUSY")
    println("support_capability_vectors=PASS native_ready=1 runtime_artifact=1")

    check(loaderJobId(7L, 1L) == "loader-7-00000001")
    check(loaderJobId(8L, 1L) != loaderJobId(7L, 1L))
    check(runCatching { loaderJobId(0L, 1L) }.isFailure)
    val loaderReady = WorkerConfig.loaderCapabilities(
        4096L, "armeabi-v7a/32-bit", "READY", 7L,
    )
    check(loaderReady.string("provider_profile") == WorkerConfig.loaderProviderProfile)
    check(loaderReady.number("loader_abi_version") == WorkerConfig.loaderAbiVersion)
    check(loaderReady.number("execution_semantics_version") ==
        WorkerConfig.loaderExecutionSemanticsVersion)
    check(WorkerConfig.loaderExecutionSemanticsVersion == 2L)
    check(loaderReady.bool("native_child_available"))
    check(loaderReady.bool("job_submission_available"))
    check(loaderReady.string("readiness_code") == "READY")
    check(loaderReady.obj("limits").number("max_batch_bytes") ==
        WorkerConfig.loaderMaxBatchBytes)
    check(loaderReady.obj("limits").number("max_output_bytes") ==
        WorkerConfig.loaderMaxOutputBytes)
    check(WorkerConfig.loaderMaxOutputBytes * 2L + 16L * 1024L <=
        WorkerConfig.maxResponseBytes)
    check(loaderReady.string("capability_identity") ==
        legacyBatchCapabilityIdentity(loaderReady))
    check(loaderReady.number("worker_session_generation") == 7L)
    check(loaderReady.string("capability_identity") != supportReady.string("capability_identity"))
    check(loaderReady.array("packaged_images").values.size == 2)
    val loaderFailed = WorkerConfig.loaderCapabilities(
        4096L, "armeabi-v7a/32-bit", "LOADER_PROBE_FAILED", 8L,
    )
    check(!loaderFailed.bool("native_child_available"))
    check(!loaderFailed.bool("job_submission_available"))
    println("loader_capability_vectors=PASS native_ready=1 packaged_images=2")

    check(NativeReadiness.parse("READY") == NativeReadiness("READY", null))
    check(NativeReadiness.parse("POST_CRASH_CAPTURE_FAILED|BASELINE_TIMEOUT") ==
        NativeReadiness("POST_CRASH_CAPTURE_FAILED", "BASELINE_TIMEOUT"))
    check(runCatching { NativeReadiness.parse("READY|BASELINE_TIMEOUT") }.isFailure)
    check(runCatching { NativeReadiness.parse("POST_CRASH_CAPTURE_FAILED|unexpected") }.isFailure)
    check(NativeChildLifecycle.parse(longArrayOf(12, 1, 11, 3, 2, 1, 1, 5, 0)) ==
        NativeChildLifecycle(12, 1, 11, 3, 2, 1, 1, 5, 0))
    check(runCatching { NativeChildLifecycle.parse(longArrayOf(1, 0, 0, 0, 0, 0, 0, 0, 0)) }.isFailure)
    check(runCatching { NativeChildLifecycle.parse(longArrayOf(1, 0, 1, 1, 1, 0, 0, 0, 0)) }.isFailure)
    check(runCatching { NativeChildLifecycle.parse(longArrayOf(1, 0, 1, 0, 0, 0, 0, 2, 0)) }.isFailure)
    check(WorkerQualificationRules.executionMode("ordinary-case", false) == NativeExecutionMode.NORMAL)
    check(WorkerQualificationRules.executionMode(
        "armport-worker-qualification-v1:timeout:cohort-01", true,
    ) == NativeExecutionMode.QUALIFICATION_TIMEOUT)
    check(WorkerQualificationRules.executionMode(
        "armport-worker-qualification-v1:crash:cohort-01", true,
    ) == NativeExecutionMode.QUALIFICATION_CRASH)
    check(WorkerQualificationRules.executionMode(
        "armport-worker-qualification-v1:restart-hold:cohort-01", true,
    ) == NativeExecutionMode.QUALIFICATION_RESTART_HOLD)
    check(WorkerQualificationRules.executionMode(
        "armport-worker-qualification-v1:failure:cohort-01", true,
    ) == NativeExecutionMode.QUALIFICATION_FAILURE)
    check(WorkerQualificationRules.executionMode(
        "armport-worker-qualification-v1:isolation-success:cohort-01", true,
    ) == NativeExecutionMode.QUALIFICATION_ISOLATION_SUCCESS)
    expectRejected("disabled-qualification-mode") {
        WorkerQualificationRules.executionMode(
            "armport-worker-qualification-v1:crash:cohort-01", false,
        )
    }
    expectRejected("invalid-qualification-mode") {
        WorkerQualificationRules.executionMode(
            "armport-worker-qualification-v1:other:cohort-01", true,
        )
    }

    val source = validSource()
    val observation = validObservation()
    val state = validState()
    FixtureAdmissionRules.validate(source, observation, state)
    fun checkTargetAbi(
        name: String = WorkerConfig.frozenTargetAbiName,
        alignment: Long = WorkerConfig.frozenTargetStackAlignment,
        entry: String = WorkerConfig.sourceEntryState,
        exit: String = WorkerConfig.sourceExitState,
    ) = FixtureAdmissionRules.validateTargetAbi(
        name, alignment, entry, exit,
    )
    checkTargetAbi()
    expectRejected("target-abi-name") { checkTargetAbi(name = "AAPCS32") }
    expectRejected("target-abi-alignment") { checkTargetAbi(alignment = 8) }
    expectRejected("target-abi-entry") { checkTargetAbi(entry = "other-entry-state") }
    expectRejected("target-abi-exit") { checkTargetAbi(exit = "other-exit-state") }

    val nearMisses = listOf<Pair<String, () -> Unit>>(
        "source-artifact-identity" to { FixtureAdmissionRules.validate(source.copy(artifactIdentity = "other-source-artifact"), observation, state) },
        "source-bytes" to { FixtureAdmissionRules.validate(source.copy(sourceBytesHex = "000080e21eff2fe1"), observation, state) },
        "source-architecture" to { FixtureAdmissionRules.validate(source.copy(architecture = "elf32-arm-thumb-little"), observation, state) },
        "source-permissions" to { FixtureAdmissionRules.validate(source.copy(permissions = setOf("read", "write", "execute")), observation, state) },
        "translation-region-id" to { FixtureAdmissionRules.validate(source.copy(translationRegionId = "other-region"), observation, state) },
        "translation-kind" to { FixtureAdmissionRules.validate(source.copy(translationKind = "instruction_run"), observation, state) },
        "entry-state" to { FixtureAdmissionRules.validate(source.copy(entryState = "other-entry-state"), observation, state) },
        "exit-state" to { FixtureAdmissionRules.validate(source.copy(exitState = "other-exit-state"), observation, state) },
        "boundary-evidence" to { FixtureAdmissionRules.validate(source.copy(boundaryEvidence = listOf("other-boundary-proof")), observation, state) },
        "instruction-ids" to { FixtureAdmissionRules.validate(source.copy(instructionIds = listOf("other-0", "other-1"), translationInstructionIds = listOf("other-0", "other-1")), observation, state) },
        "executor" to { FixtureAdmissionRules.validate(source.copy(executorIdentity = "wrong"), observation, state) },
        "entry" to { FixtureAdmissionRules.validate(source.copy(entryId = "other"), observation, state) },
        "mode" to { FixtureAdmissionRules.validate(source.copy(instructions = source.instructions.mapIndexed { index, item -> if (index == 0) item.copy(mode = "thumb") else item }), observation, state) },
        "instruction-cover" to { FixtureAdmissionRules.validate(source.copy(instructions = source.instructions.dropLast(1)), observation, state) },
        "target-binding" to { FixtureAdmissionRules.validate(source.copy(targetBindingMatches = false), observation, state) },
        "fault-observation" to { FixtureAdmissionRules.validate(source, observation.copy(faultDetail = true), state) },
        "fp-observation" to { FixtureAdmissionRules.validate(source, observation.copy(fpState = true), state) },
        "vector-observation" to { FixtureAdmissionRules.validate(source, observation.copy(vectorState = true), state) },
        "memory-observation" to { FixtureAdmissionRules.validate(source, observation.copy(memoryBeforeAfter = true), state) },
        "missing-effects" to { FixtureAdmissionRules.validate(source, observation.copy(orderedCompletedEffects = false), state) },
        "missing-typed-exit" to { FixtureAdmissionRules.validate(source, observation.copy(typedExits = false), state) },
        "runtime-requirement" to { FixtureAdmissionRules.validate(source, observation.copy(runtimeRequirementCount = 1), state) },
        "projection" to { FixtureAdmissionRules.validate(source, observation.copy(targetProjection = observation.targetProjection.dropLast(1)), state) },
        "register-range" to { FixtureAdmissionRules.validate(source, observation, state.copy(registersInRange = false)) },
        "nzcv-range" to { FixtureAdmissionRules.validate(source, observation, state.copy(nzcv = 16)) },
        "stack-size" to { FixtureAdmissionRules.validate(source, observation, state.copy(stackSize = 2048)) },
        "requested-memory" to { FixtureAdmissionRules.validate(source, observation, state.copy(requestedMemoryBytes = 2048)) },
        "stack-alignment" to { FixtureAdmissionRules.validate(source, observation, state.copy(stackPointer = 0x401004)) },
        "stack-overlap" to { FixtureAdmissionRules.validate(source, observation, state.copy(stackPointer = WorkerConfig.sourceCodeBase + 4096)) },
        "named-memory" to { FixtureAdmissionRules.validate(source, observation, state.copy(memoryRegionCount = 1)) },
        "instruction-limit" to { FixtureAdmissionRules.validate(source, observation, state.copy(requestedInstructions = 1)) },
        "initial-projection" to { FixtureAdmissionRules.validate(source, observation, state.copy(initialProjectionMatches = false)) },
    )
    nearMisses.forEach { (label, check) -> expectRejected(label, check) }
    println("fixture_contract_vectors=PASS positive=1 near_miss=${nearMisses.size}")
    println("target_abi_contract_vectors=PASS positive=1 near_miss=4")

    check(WorkerLifecycleRules.start("queued") == "running")
    check(WorkerLifecycleRules.cancel("queued") == "cancelled")
    check(WorkerLifecycleRules.cancel("running") == "cancel_requested")
    check(WorkerLifecycleRules.complete("running") == "completed")
    check(WorkerLifecycleRules.complete("cancel_requested") == "cancelled")
    check(WorkerLifecycleRules.fail("running", "EXECUTION_TIMEOUT") == "failed")
    check(WorkerLifecycleRules.fail("cancel_requested", "CANCELLED") == "cancelled")
    listOf("queued", "running", "cancel_requested").forEach {
        check(WorkerLifecycleRules.recover(it) == "failed")
    }
    listOf("completed", "failed", "cancelled").forEach {
        check(WorkerLifecycleRules.recover(it) == it)
        check(WorkerLifecycleRules.cancel(it) == it)
    }
    expectRejected("invalid-lifecycle-start") { WorkerLifecycleRules.start("running") }
    expectRejected("invalid-lifecycle-completion") { WorkerLifecycleRules.complete("queued") }
    listOf("queued", "running", "cancel_requested", "failed", "cancelled").forEach {
        check(!WorkerLifecycleRules.canPublishResult(it, false))
        check(!WorkerLifecycleRules.canPublishResult(it, true))
    }
    check(!WorkerLifecycleRules.canPublishResult("completed", false))
    check(WorkerLifecycleRules.canPublishResult("completed", true))
    listOf("queued", "running", "cancel_requested").forEach {
        check(!WorkerLifecycleRules.isTerminal(it))
    }
    listOf("completed", "failed", "cancelled").forEach {
        check(WorkerLifecycleRules.isTerminal(it))
    }
    expectRejected("invalid-result-publication-state") {
        WorkerLifecycleRules.canPublishResult("unknown", true)
    }
    expectRejected("invalid-terminal-state") {
        WorkerLifecycleRules.isTerminal("unknown")
    }
    println("lifecycle_contract_vectors=PASS transitions=16 publication=12 retention=6 invalid=4")

    fun clockDisposition(
        currentBoot: Long = 8,
        currentWall: Long = 1_010_000,
        currentElapsed: Long = 510_000,
        savedBoot: Long = 8,
        savedWall: Long = 1_000_000,
        savedElapsed: Long = 500_000,
    ) = LedgerRecoveryRules.clockDisposition(
        currentBoot, currentWall, currentElapsed, savedBoot, savedWall, savedElapsed,
    )
    check(clockDisposition() == LedgerClockDisposition.RETAIN)
    check(clockDisposition(currentWall = 1_012_000) == LedgerClockDisposition.RETAIN)
    check(clockDisposition(savedBoot = 7) == LedgerClockDisposition.EXPIRE)
    check(clockDisposition(currentWall = 999_999) == LedgerClockDisposition.EXPIRE)
    check(clockDisposition(currentElapsed = 499_999) == LedgerClockDisposition.EXPIRE)
    check(clockDisposition(currentWall = 1_012_001) == LedgerClockDisposition.EXPIRE)
    check(runCatching { clockDisposition(savedElapsed = -1) }.isFailure)
    println("ledger_clock_contract_vectors=PASS retain=2 expire=4 invalid=1")

    val expiredA = "0".repeat(64)
    val expiredB = "1".repeat(64)
    check(LedgerRetentionRules.mergeExpired(
        listOf(expiredA), listOf(expiredA, expiredB), 2,
    ) == linkedSetOf(expiredA, expiredB))
    check(runCatching {
        LedgerRetentionRules.mergeExpired(listOf(expiredA), listOf(expiredB), 1)
    }.isFailure)
    check(runCatching {
        LedgerRetentionRules.mergeExpired(emptyList(), listOf("not-an-identity"), 2)
    }.isFailure)
    println("ledger_retention_contract_vectors=PASS merge=1 capacity=1 invalid=1")

    val canonical = "{\"a\":1,\"b\":[true,false,null]}".toByteArray(Charsets.US_ASCII)
    check(parseCanonicalJson(canonical, "vector", 128).canonical().toByteArray().contentEquals(canonical))
    expectRejected("noncanonical-json") {
        parseCanonicalJson("{ \"a\":1}".toByteArray(), "vector", 128)
    }
    expectRejected("duplicate-json") {
        parseCanonicalJson("{\"a\":1,\"a\":2}".toByteArray(), "vector", 128)
    }
    expectRejected("unknown-json-field") {
        parseCanonicalJson("{\"a\":1,\"b\":2}".toByteArray(), "vector", 128).exactKeys(setOf("a"))
    }
    expectRejected("coerced-json-scalar") {
        parseCanonicalJson("{\"a\":true}".toByteArray(), "vector", 128).number("a")
    }
    expectRejected("oversize-json") {
        parseCanonicalJson(canonical, "vector", canonical.size - 1)
    }
    println("json_contract_vectors=PASS positive=1 near_miss=5")
}

private fun runFunctionTransportChecks() {
    val leases = ArtifactAdmissionLeases(100L)
    leases.acquire("batch","first",0L)
    leases.acquire("batch","second",0L)
    leases.acquire("batch","first",10L) // Idempotent retry, not a new pin.
    check(leases.protects("batch",50L))
    leases.release("batch","first")
    check(leases.protects("batch",50L)) // Independent client still protected.
    leases.release("batch","second")
    check(!leases.protects("batch",50L))
    leases.acquire("batch","abandoned",0L)
    check(!leases.protects("batch",100L)) // Bounded abandoned admission.
    leases.acquire("batch","slow-upload",0L)
    leases.renew("batch",99L)
    check(leases.protects("batch",110L))
    leases.forget("batch")
    check(!leases.protects("batch",110L))
    for (i in 0 until 64) leases.acquire("bounded","client-$i",0L)
    leases.acquire("bounded","client-0",1L) // Existing token is still idempotent at capacity.
    expectRejected("excess artifact lease") { leases.acquire("bounded","overflow",1L) }
    leases.acquire("bounded","after-expiry",101L)
    check(leases.protects("bounded",101L))
    println("function_artifact_lease_vectors=PASS overlap=1 idempotent=1 expiry=1 renewal=1 release=1")
    val base = ByteArray(8192) { (it*7).toByte() }
    val prefix = ByteArray(256) { (it*13).toByte() }
    val result = prefix + base.copyOfRange(128,base.size)
    val identity = java.security.MessageDigest.getInstance("SHA-256").digest(result)
    val copyBytes = java.nio.ByteBuffer.allocate(84+prefix.size).order(java.nio.ByteOrder.LITTLE_ENDIAN)
        .put("SRCOPY1\u0000".toByteArray()).put(identity)
        .put(java.security.MessageDigest.getInstance("SHA-256").digest(base))
        .putInt(128).putInt(prefix.size).putInt(result.size).put(prefix).array()
    val copy = parseFunctionArtifactCopy(copyBytes)
    val reconstructed = ByteArray(result.size)
    reconstructFunctionArtifact(copy,base,reconstructed)
    check(result.contentEquals(reconstructed))
    requireFunctionArtifactIdentity(copy.identity,reconstructed)
    expectRejected("corrupt copied bytes") {
        reconstructed[0] = (reconstructed[0].toInt() xor 1).toByte()
        requireFunctionArtifactIdentity(copy.identity,reconstructed)
    }
    expectRejected("missing base suffix") { reconstructFunctionArtifact(copy,base.copyOf(4096),ByteArray(result.size)) }
    expectRejected("wrong destination size") { reconstructFunctionArtifact(copy,base,ByteArray(result.size-1)) }
    for (field in listOf(72,76,80)) {
        for (value in listOf(-1,Int.MAX_VALUE)) {
            expectRejected("invalid copy extent") {
                val bad = copyBytes.copyOf()
                java.nio.ByteBuffer.wrap(bad).order(java.nio.ByteOrder.LITTLE_ENDIAN).putInt(field,value)
                val parsed = parseFunctionArtifactCopy(bad)
                reconstructFunctionArtifact(parsed,base,ByteArray(result.size))
            }
        }
    }
    val chunkBytes = java.nio.ByteBuffer.allocate(48+prefix.size).order(java.nio.ByteOrder.LITTLE_ENDIAN)
        .put("SRCHNK1\u0000".toByteArray()).put(identity).putInt(0).putInt(prefix.size).put(prefix).array()
    val chunk = parseFunctionBinaryChunk(chunkBytes)
    check(chunk.bytes.copyOfRange(chunk.contentOffset,chunk.bytes.size).contentEquals(prefix))
    for (bad in listOf(chunkBytes.copyOf(47), chunkBytes.copyOf(chunkBytes.size-1),
        chunkBytes.copyOf().also { it[0] = 0 })) {
        expectRejected("invalid chunk framing") { parseFunctionBinaryChunk(bad) }
    }
    expectRejected("negative chunk offset") {
        val bad = chunkBytes.copyOf()
        java.nio.ByteBuffer.wrap(bad).order(java.nio.ByteOrder.LITTLE_ENDIAN).putInt(40,-1)
        parseFunctionBinaryChunk(bad)
    }
    println("function_transport_vectors=PASS copy=1 binary=1 identity_rejection=1 extent_rejection=12")
}
