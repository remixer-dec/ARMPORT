package com.armport.remote.worker

internal data class SrReferenceProcess(val pid: Int, val uid: Int)

// The authenticated shim supplies the identity; package metadata supplies the
// expected UID. Never probe or stop the worker, a process group, or an arbitrary PID.
internal fun parseReferenceProcess(reply: String, expectedUid: Int, workerPid: Int): SrReferenceProcess {
    val fields = reply.split(' ')
    check(fields.size == 3 && fields[0] == "OK") { "invalid reference process identity" }
    val pid = fields[1].toIntOrNull()
    val uid = fields[2].toIntOrNull()
    check(pid != null && pid > 1 && pid != workerPid && uid != null && uid == expectedUid) {
        "reference process does not match the installed game"
    }
    return SrReferenceProcess(pid, uid)
}

// An acknowledgement or a disconnected socket is not process-exit evidence.
// The caller's probe returns false ONLY for an absent process, never a denied
// or failed query. Waiting is cancellable; an incomplete exit remains a failure.
internal fun awaitReferenceProcessExit(
    process: SrReferenceProcess, exists: (Int) -> Boolean,
    now: () -> Long, sleep: (Long) -> Unit, timeoutMs: Long = 30_000L,
) {
    require(process.pid > 1 && timeoutMs > 0)
    val deadline = now() + timeoutMs
    while (exists(process.pid)) {
        val remaining = deadline - now()
        check(remaining > 0) { "reference process exit still pending" }
        sleep(minOf(50L, remaining))
    }
}
