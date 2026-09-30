package com.armport.remote.worker

/** Pure lifecycle decisions shared by production scheduling and build vectors. */
internal object WorkerLifecycleRules {
    private val terminal = setOf("completed", "failed", "cancelled")
    private val nonterminal = setOf("queued", "running", "cancel_requested")

    fun start(state: String): String {
        if (state != "queued") throw ProtocolFailure("LIFECYCLE_TRANSITION_INVALID", "only a queued job can start")
        return "running"
    }

    fun cancel(state: String): String = when (state) {
        "queued" -> "cancelled"
        "running" -> "cancel_requested"
        "cancel_requested", in terminal -> state
        else -> throw ProtocolFailure("LIFECYCLE_TRANSITION_INVALID", "job state is invalid")
    }

    fun complete(state: String): String = when (state) {
        "running" -> "completed"
        "cancel_requested" -> "cancelled"
        else -> throw ProtocolFailure("LIFECYCLE_TRANSITION_INVALID", "job cannot complete from its state")
    }

    fun fail(state: String, reason: String): String = when {
        state in terminal -> state
        state !in nonterminal -> throw ProtocolFailure("LIFECYCLE_TRANSITION_INVALID", "job state is invalid")
        state == "cancel_requested" && reason == "CANCELLED" -> "cancelled"
        else -> "failed"
    }

    fun recover(state: String): String = when {
        state in nonterminal -> "failed"
        state in terminal -> state
        else -> throw ProtocolFailure("LIFECYCLE_TRANSITION_INVALID", "retained job state is invalid")
    }

    fun canPublishResult(state: String, hasCompleteResult: Boolean): Boolean {
        if (state !in nonterminal && state !in terminal) {
            throw ProtocolFailure("LIFECYCLE_TRANSITION_INVALID", "job state is invalid")
        }
        return state == "completed" && hasCompleteResult
    }

    fun isTerminal(state: String): Boolean {
        if (state !in nonterminal && state !in terminal) {
            throw ProtocolFailure("LIFECYCLE_TRANSITION_INVALID", "job state is invalid")
        }
        return state in terminal
    }
}

internal enum class NativeExecutionMode(val nativeCode: Int) {
    NORMAL(0),
    QUALIFICATION_TIMEOUT(1),
    QUALIFICATION_CRASH(2),
    QUALIFICATION_RESTART_HOLD(3),
    QUALIFICATION_FAILURE(4),
    QUALIFICATION_ISOLATION_SUCCESS(5),
}

/** Authenticated debug-build controls for proving terminal failure handling. */
internal object WorkerQualificationRules {
    private const val PREFIX = "armport-worker-qualification-v1:"
    private val cohortPattern = Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,39}")

    fun executionMode(recipeLabel: String, enabled: Boolean): NativeExecutionMode {
        if (!recipeLabel.startsWith(PREFIX)) return NativeExecutionMode.NORMAL
        if (!enabled) {
            throw ProtocolFailure("UNSUPPORTED_CASE", "worker qualification mode is unavailable")
        }
        val fields = recipeLabel.removePrefix(PREFIX).split(':')
        if (fields.size != 2 || !cohortPattern.matches(fields[1])) {
            throw ProtocolFailure("PROTOCOL_STATE_INVALID", "worker qualification label is invalid")
        }
        return when (fields[0]) {
            "timeout" -> NativeExecutionMode.QUALIFICATION_TIMEOUT
            "crash" -> NativeExecutionMode.QUALIFICATION_CRASH
            "restart-hold" -> NativeExecutionMode.QUALIFICATION_RESTART_HOLD
            "failure" -> NativeExecutionMode.QUALIFICATION_FAILURE
            "isolation-success" -> NativeExecutionMode.QUALIFICATION_ISOLATION_SUCCESS
            else -> throw ProtocolFailure("UNSUPPORTED_CASE", "worker qualification mode is unsupported")
        }
    }
}

internal enum class LedgerClockDisposition { RETAIN, EXPIRE }

/** Bounded durable tombstones prevent an expired request from being rerun implicitly. */
internal object LedgerRetentionRules {
    private val requestIdentityPattern = Regex("[0-9a-f]{64}")

    fun mergeExpired(
        retained: Collection<String>,
        additions: Collection<String>,
        limit: Int,
    ): LinkedHashSet<String> {
        require(limit > 0) { "expired request identity limit is invalid" }
        val merged = LinkedHashSet<String>()
        for (identity in retained + additions) {
            check(requestIdentityPattern.matches(identity)) {
                "expired request identity is invalid"
            }
            merged += identity
            check(merged.size <= limit) {
                "expired request identity capacity is exhausted"
            }
        }
        return merged
    }
}

/** Pure restart-clock policy used before any retained ledger record is restored. */
internal object LedgerRecoveryRules {
    private const val CLOCK_TOLERANCE_MS = 2000L

    fun clockDisposition(
        currentBootCount: Long,
        currentWallTimeMs: Long,
        currentElapsedTimeMs: Long,
        savedBootCount: Long,
        savedWallTimeMs: Long,
        savedElapsedTimeMs: Long,
    ): LedgerClockDisposition {
        require(currentBootCount >= 0L && currentWallTimeMs >= 0L && currentElapsedTimeMs >= 0L)
        require(savedBootCount >= 0L && savedWallTimeMs >= 0L && savedElapsedTimeMs >= 0L)
        if (savedBootCount != currentBootCount || savedWallTimeMs > currentWallTimeMs ||
            savedElapsedTimeMs > currentElapsedTimeMs) {
            return LedgerClockDisposition.EXPIRE
        }
        val wallDelta = currentWallTimeMs - savedWallTimeMs
        val elapsedDelta = currentElapsedTimeMs - savedElapsedTimeMs
        val drift = if (wallDelta >= elapsedDelta) wallDelta - elapsedDelta else elapsedDelta - wallDelta
        return if (drift <= CLOCK_TOLERANCE_MS) {
            LedgerClockDisposition.RETAIN
        } else {
            LedgerClockDisposition.EXPIRE
        }
    }
}
