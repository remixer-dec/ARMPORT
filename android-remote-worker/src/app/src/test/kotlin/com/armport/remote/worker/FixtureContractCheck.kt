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

fun main() {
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
    check(oracleReady.number("worker_session_generation") == 7L)
    check(oracleReady.array("census_bindings").values.size == 2)
    check(WorkerConfig.oracleCensusBindingAdmitted(
        oracleReady.array("census_bindings").values[0] as JObject,
    ))
    check(WorkerConfig.oracleCensusBindingAdmitted(
        oracleReady.array("census_bindings").values[1] as JObject,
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
    expectRejected("invalid-result-publication-state") {
        WorkerLifecycleRules.canPublishResult("unknown", true)
    }
    println("lifecycle_contract_vectors=PASS transitions=16 publication=12 invalid=3")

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
