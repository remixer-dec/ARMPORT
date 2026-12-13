package com.armport.remote.worker

import java.util.concurrent.atomic.AtomicBoolean

internal data class NativeReadiness(val code: String, val probeReasonCode: String?) {
    companion object {
        fun parse(raw: String): NativeReadiness {
            val parts = raw.split('|')
            require(parts.size in 1..2 && parts.all { it.matches(Regex("[A-Z][A-Z0-9_]{2,63}")) }) {
                "native readiness status is malformed"
            }
            if (parts.size == 2) {
                require(parts[0] in setOf(
                    "POST_FAILURE_CAPTURE_FAILED", "POST_CRASH_CAPTURE_FAILED", "POST_TIMEOUT_CAPTURE_FAILED",
                ) && parts[1].startsWith("BASELINE_")) {
                    "native readiness detail is not bound to a capture stage"
                }
            }
            return NativeReadiness(parts[0], parts.getOrNull(1))
        }
    }
}

internal data class NativeChildLifecycle(
    val started: Long,
    val active: Long,
    val reaped: Long,
    val cancelledReaped: Long,
    val timedOutReaped: Long,
    val crashedReaped: Long,
) {
    companion object {
        fun parse(values: LongArray): NativeChildLifecycle {
            require(values.size == 6 && values.all { it >= 0L }) {
                "native child lifecycle snapshot is malformed"
            }
            val result = NativeChildLifecycle(
                values[0], values[1], values[2], values[3], values[4], values[5],
            )
            require(result.started >= result.reaped &&
                result.started - result.reaped == result.active &&
                result.cancelledReaped <= result.reaped &&
                result.timedOutReaped <= result.reaped &&
                result.crashedReaped <= result.reaped &&
                result.cancelledReaped + result.timedOutReaped + result.crashedReaped <= result.reaped) {
                "native child lifecycle snapshot is inconsistent"
            }
            return result
        }
    }
}

internal object Arm32Adapter {
    const val readyReadinessCode = "READY"

    init {
        System.loadLibrary("armport_worker_native")
    }

    private external fun nativeProcessArchitecture(): String
    private external fun nativePageSize(): Long
    private external fun nativeFixtureBuildIdentity(): String
    private external fun nativeReadinessStatus(fixturePath: String): String
    private external fun nativeChildLifecycleSnapshot(): LongArray
    private external fun nativeSrEnvironmentProbe(fixturePath: String): ByteArray
    private external fun nativeSrEhReference(fixturePath: String): ByteArray
    private external fun nativeOracleReadinessStatus(fixturePath: String): String
    private external fun nativeFunctionReadinessStatus(fixturePath: String): String
    private external fun nativeSupportReadinessStatus(fixturePath: String): String
    private external fun nativeLoaderReadinessStatus(fixturePath: String): String
    private external fun nativeExecuteLoader(
        input: ByteArray, fixturePath: String, timeoutMs: Int, maximumOutputBytes: Int,
        cancellation: AtomicBoolean,
    ): ByteArray
    private external fun nativeExecuteSupport(
        input: ByteArray, fixturePath: String, timeoutMs: Int, maximumOutputBytes: Int,
        cancellation: AtomicBoolean,
    ): ByteArray
    private external fun nativeExecuteOracle(
        input: ByteArray, fixturePath: String, timeoutMs: Int, maximumOutputBytes: Int,
        cancellation: AtomicBoolean,
    ): ByteArray
    private external fun nativeExecuteFunctionPayload(
        input: Long, outputLimit: Int, fixturePath: String, timeoutMs: Int,
        cancellation: AtomicBoolean,
    ): Long
    fun processArchitecture(): String = nativeProcessArchitecture()
    fun pageSize(): Long = nativePageSize()
    fun fixtureBuildIdentity(): String = nativeFixtureBuildIdentity()
    fun readinessStatus(fixturePath: String): NativeReadiness =
        NativeReadiness.parse(nativeReadinessStatus(fixturePath))
    fun childLifecycleSnapshot(): NativeChildLifecycle =
        NativeChildLifecycle.parse(nativeChildLifecycleSnapshot())
    fun srEnvironmentProbe(fixturePath: String): ByteArray =
        nativeSrEnvironmentProbe(fixturePath)
    fun srEhReference(fixturePath: String): ByteArray =
        nativeSrEhReference(fixturePath)

    fun oracleReadinessStatus(fixturePath: String): String =
        nativeOracleReadinessStatus(fixturePath).also { code ->
            require(code in setOf("READY", "ORACLE_PATH_INVALID", "ORACLE_ADDRESS_BUSY", "ORACLE_PROBE_FAILED")) {
                "native oracle readiness status is malformed"
            }
        }

    fun functionReadinessStatus(fixturePath: String): String =
        nativeFunctionReadinessStatus(fixturePath).also { code ->
            require(code in setOf(
                "READY", "FUNCTION_PATH_INVALID", "FUNCTION_ADDRESS_BUSY", "FUNCTION_PROBE_FAILED",
            )) { "native function readiness status is malformed" }
        }

    fun supportReadinessStatus(fixturePath: String): String =
        nativeSupportReadinessStatus(fixturePath).also { code ->
            require(code in setOf(
                "READY", "SUPPORT_PATH_INVALID", "SUPPORT_ADDRESS_BUSY", "SUPPORT_PROBE_FAILED",
            )) { "native support readiness status is malformed" }
        }

    fun loaderReadinessStatus(fixturePath: String): String =
        nativeLoaderReadinessStatus(fixturePath).also { code ->
            require(code in setOf(
                "READY", "LOADER_PATH_INVALID", "LOADER_PROBE_FAILED",
            )) { "native loader readiness status is malformed" }
        }

    fun executeLoader(
        input: ByteArray,
        fixturePath: String,
        timeoutMs: Int,
        maximumOutputBytes: Int,
        cancellation: AtomicBoolean,
    ): ByteArray = nativeExecuteLoader(
        input, fixturePath, timeoutMs, maximumOutputBytes, cancellation,
    )

    fun executeSupport(
        input: ByteArray,
        fixturePath: String,
        timeoutMs: Int,
        maximumOutputBytes: Int,
        cancellation: AtomicBoolean,
    ): ByteArray = nativeExecuteSupport(
        input, fixturePath, timeoutMs, maximumOutputBytes, cancellation,
    )

    fun executeOracle(
        input: ByteArray,
        fixturePath: String,
        timeoutMs: Int,
        maximumOutputBytes: Int,
        cancellation: AtomicBoolean,
    ): ByteArray = nativeExecuteOracle(
        input, fixturePath, timeoutMs, maximumOutputBytes, cancellation,
    )

    /** Run under the admitted output limit; transfer the demand-sized result. */
    fun executeFunctionPayload(
        input: Long,
        outputLimit: Int,
        lease: NativeMemoryBudget.Lease,
        fixturePath: String,
        timeoutMs: Int,
        cancellation: AtomicBoolean,
        reclaim: () -> Boolean,
    ): NativePayload {
        val handle = nativeExecuteFunctionPayload(input, outputLimit, fixturePath, timeoutMs, cancellation)
        return NativePayloadMemory.adoptResult(handle, outputLimit, lease, reclaim)
    }
}
