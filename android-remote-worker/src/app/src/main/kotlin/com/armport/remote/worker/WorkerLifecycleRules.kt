package com.armport.remote.worker

internal fun isTerminalJob(state: String): Boolean = when (state) {
    "completed", "failed", "cancelled" -> true
    "queued", "running", "cancel_requested" -> false
    else -> throw ProtocolFailure("LIFECYCLE_TRANSITION_INVALID", "job state is invalid")
}
