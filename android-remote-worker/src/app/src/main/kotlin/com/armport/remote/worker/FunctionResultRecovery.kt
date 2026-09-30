package com.armport.remote.worker

/** Protect an unrecovered terminal result, not every peer in a host window. */
internal class FunctionResultRecovery(private val nonce: String?, private val lifetimeNanos: Long = 1_200_000_000_000L) {
    private var deadline: Long = Long.MAX_VALUE
    private var acknowledged = false
    init { require(nonce == null || nonce.isNotEmpty() && nonce.length <= 64) }
    fun completed(now: Long) { deadline = now + lifetimeNanos }
    fun protects(now: Long): Boolean = nonce != null && !acknowledged && now < deadline
    fun acknowledge(token: String, terminal: Boolean) {
        if (nonce == null || token != nonce) throw ProtocolFailure("RESULT_RECOVERY_BINDING", "result recovery nonce differs")
        if (!terminal) throw ProtocolFailure("RESULT_NOT_TERMINAL", "cannot acknowledge unfinished result")
        acknowledged = true
    }
}
