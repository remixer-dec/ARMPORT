package com.armport.remote.worker

/** Operational settings only; never part of guest/result cache identities. */
internal object WorkerScheduling {
    val presets = listOf(1, 2, 4, 6, 8, 10)
    const val defaultCount = 4
    const val reserveBytes = 512L * 1024 * 1024
    const val bytesPerChild = 128L * 1024 * 1024
    fun connectionLimit(count: Int): Int = count * 2 + 8

    fun maximum(availableBytes: Long, lowMemory: Boolean): Int {
        if (lowMemory || availableBytes <= reserveBytes) return 0
        return minOf(10,
            ((availableBytes - reserveBytes) / bytesPerChild).coerceAtMost(10).toInt())
    }

    fun requireCount(count: Int, maximum: Int, busy: Boolean) {
        if (count !in presets) throw ProtocolFailure("WORKER_COUNT_INVALID", "unsupported worker preset")
        if (busy) throw ProtocolFailure("WORKER_BUSY", "change worker count only while idle")
        if (count > maximum) throw ProtocolFailure("RESOURCE_LIMIT", "worker preset exceeds memory headroom")
    }

    fun startupCount(configured: Int?, maximum: Int): Int {
        val wanted = configured?.takeIf { it in presets } ?: defaultCount
        // Starting a listener is safe even when no benchmark preset is admitted.
        return presets.lastOrNull { it <= wanted && it <= maximum } ?: 1
    }

    fun capabilities(value: JObject, count: Int): JObject {
        require(count in presets)
        return JObject(value.values + ("limits" to JObject(value.obj("limits").values +
            ("max_concurrency" to jNumber(count.toLong())))))
    }
}
