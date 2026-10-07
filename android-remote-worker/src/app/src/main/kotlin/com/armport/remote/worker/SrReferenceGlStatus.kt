package com.armport.remote.worker

internal data class SrReferenceGlStatus(val enabled: Boolean, val bytes: Long, val complete: Boolean, val errors: Long)
internal fun parseReferenceGlStatus(line: String): SrReferenceGlStatus {
    val p = line.trim().split(' ')
    check(p.size == 5 && p[0] == "OK" && p[1] in setOf("0", "1") && p[3] in setOf("0", "1"))
    val bytes = p[2].toLong()
    val errors = p[4].toLong()
    val enabled = p[1] == "1"
    check(errors >= 0 && (if (enabled) bytes in 48..(64L * 1024 * 1024) else bytes == 0L && p[3] == "0" && errors == 0L))
    return SrReferenceGlStatus(enabled, bytes, p[3] == "1", errors)
}

// Durable retention and acceptance are separate. A rejected frozen prefix
// must survive game-process exit; the host still rejects nonzero errors or
// incomplete streams. READ_GL includes global capture errors as well as the
// GL writer's failure bit, unlike GL_STATUS's writer-only error count.
internal fun retainedReferenceGlStatus(status: SrReferenceGlStatus, retained: SrReferenceChunk): SrReferenceGlStatus {
    check(status.enabled && retained.total == status.bytes && retained.complete == status.complete &&
        retained.errors >= status.errors) { "GL retained metadata differs" }
    return status.copy(errors = retained.errors)
}
