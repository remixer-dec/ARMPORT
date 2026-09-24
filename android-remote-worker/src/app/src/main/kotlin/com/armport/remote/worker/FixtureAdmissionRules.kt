package com.armport.remote.worker

internal data class FixtureInstructionShape(
    val start: Long,
    val end: Long,
    val alignment: Long,
    val mode: String,
)

internal data class FixtureSourceShape(
    val executorIdentity: String,
    val entryId: String,
    val artifactIdentity: String,
    val architecture: String,
    val regionName: String,
    val regionStart: Long,
    val sourceBytesHex: String,
    val memorySize: Long,
    val permissions: Set<String>,
    val translationRegionId: String,
    val translationKind: String,
    val translationStart: Long,
    val translationEnd: Long,
    val entryState: String,
    val exitState: String,
    val instructionIds: List<String>,
    val translationInstructionIds: List<String>,
    val instructions: List<FixtureInstructionShape>,
    val boundaryEvidence: List<String>,
    val targetBindingMatches: Boolean,
)

internal data class FixtureObservationShape(
    val requiredProjection: List<Pair<String, String>>,
    val targetProjection: List<Pair<String, String>>,
    val registers: Boolean,
    val integerFlags: Boolean,
    val fpFlags: Boolean,
    val fpState: Boolean,
    val vectorState: Boolean,
    val memoryBeforeAfter: Boolean,
    val orderedCompletedEffects: Boolean,
    val typedExits: Boolean,
    val faultKindAddressPc: Boolean,
    val partialFaultState: Boolean,
    val restartMetadata: Boolean,
    val runtimeEffects: Boolean,
    val memoryRequirementCount: Int,
    val runtimeRequirementCount: Int,
    val faultDetail: Boolean,
)

internal data class FixtureStateShape(
    val registerCount: Int,
    val registersInRange: Boolean,
    val nzcv: Long,
    val stackPointer: Long,
    val stackSize: Long,
    val memoryRegionCount: Int,
    val instructionLimit: Long,
    val requestedMemoryBytes: Long,
    val requestedInstructions: Long,
    val initialProjectionMatches: Boolean,
)

/** Semantic allowlist shared by production admission and focused CD0 vectors. */
internal object FixtureAdmissionRules {
    val projectionNames: List<String> = (0..12).map { "guest_r$it" } + listOf(
        "nzcv", "stack_contract", "callee_saved", "memory", "completed_memory_effects", "outcome",
    )

    fun validateTargetAbi(
        name: String,
        stackAlignment: Long,
        entryState: String,
        exitState: String,
    ) {
        if (name != WorkerConfig.frozenTargetAbiName ||
            stackAlignment != WorkerConfig.frozenTargetStackAlignment ||
            entryState != WorkerConfig.sourceEntryState || exitState != WorkerConfig.sourceExitState) {
            throw ProtocolFailure("UNSUPPORTED_CASE", "frozen target ABI is unsupported")
        }
    }

    fun validate(
        source: FixtureSourceShape,
        observation: FixtureObservationShape,
        state: FixtureStateShape,
    ) {
        if (source.executorIdentity != WorkerConfig.executorIdentity || source.entryId != "entry") {
            throw ProtocolFailure("STALE_EXECUTOR_BINDING", "fixture executor or entry binding is stale")
        }
        if (source.artifactIdentity != WorkerConfig.fixtureSourceArtifactIdentity ||
            source.architecture != WorkerConfig.fixtureSourceArchitecture ||
            source.regionName != WorkerConfig.fixtureSourceRegionName || source.regionStart != 0L ||
            source.sourceBytesHex != WorkerConfig.fixtureSourceBytesHex || source.memorySize != 8L ||
            source.permissions != setOf("read", "execute") ||
            source.translationRegionId != WorkerConfig.fixtureSourceRegionId ||
            source.translationKind != "full_function" ||
            source.translationStart != 0L || source.translationEnd != 8L ||
            source.entryState != WorkerConfig.sourceEntryState ||
            source.exitState != WorkerConfig.sourceExitState ||
            source.boundaryEvidence != WorkerConfig.fixtureSourceBoundaryEvidence ||
            source.instructionIds != WorkerConfig.fixtureSourceInstructionIds ||
            source.translationInstructionIds != source.instructionIds || !source.targetBindingMatches ||
            source.instructions.size != 2 || source.instructions.withIndex().any { (index, instruction) ->
                instruction.start != index * 4L || instruction.end != (index + 1L) * 4L ||
                    instruction.alignment != 4L || instruction.mode != "arm"
            }) {
            throw ProtocolFailure("UNSUPPORTED_CASE", "source fixture shape is unsupported")
        }

        val expectedProjection = projectionNames.map { it to "architectural" }
        if (observation.requiredProjection != expectedProjection ||
            observation.targetProjection != expectedProjection || !observation.registers ||
            !observation.integerFlags || observation.fpFlags || observation.fpState ||
            observation.vectorState || observation.memoryBeforeAfter ||
            !observation.orderedCompletedEffects || !observation.typedExits ||
            observation.faultKindAddressPc || observation.partialFaultState ||
            observation.restartMetadata || observation.runtimeEffects ||
            observation.memoryRequirementCount != 0 || observation.runtimeRequirementCount != 0 ||
            observation.faultDetail) {
            throw ProtocolFailure("UNSUPPORTED_CASE", "observation obligation is unsupported")
        }

        if (state.registerCount != 13 || !state.registersInRange || state.nzcv !in 0..15 ||
            state.stackSize != WorkerConfig.maxMemoryBytes ||
            state.stackSize > state.requestedMemoryBytes || state.memoryRegionCount != 0 ||
            state.instructionLimit !in 2..WorkerConfig.maxInstructions ||
            state.instructionLimit > state.requestedInstructions || state.stackPointer > 0xffffffffL ||
            state.stackPointer < state.stackSize || (state.stackPointer and 0xfffL) != 0L ||
            overlapsFixedMap(state.stackPointer - state.stackSize, state.stackPointer) ||
            !state.initialProjectionMatches) {
            throw ProtocolFailure("PROTOCOL_STATE_INVALID", "fixture state is unsupported")
        }
    }

    private fun overlapsFixedMap(start: Long, end: Long): Boolean = listOf(
        WorkerConfig.sourceCodeBase to WorkerConfig.sourceCodeBase + 4096L,
        0x200000L to 0x201000L,
        WorkerConfig.sourceSentinel to WorkerConfig.sourceSentinel + 4096L,
        0x310000L to 0x311000L,
    ).any { start < it.second && it.first < end }
}
