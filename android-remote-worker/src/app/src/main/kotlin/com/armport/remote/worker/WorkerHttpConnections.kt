package com.armport.remote.worker

import java.util.concurrent.atomic.AtomicInteger

/** Operational HTTP reuse; never changes guest or capability identities. */
internal class WorkerHttpConnections {
    private val persistent = AtomicInteger(0)
    fun acquire(workerCount: Int): Boolean {
        while (true) {
            val active = persistent.get()
            // Reserve control threads for new/cancel/recovery requests, not idle channels.
            if (active >= workerCount + 4) return false
            if (persistent.compareAndSet(active,active+1)) return true
        }
    }
    fun release() { check(persistent.decrementAndGet() >= 0) }
    companion object {
        const val maxRequests = 128
        const val idleTimeoutMs = 10_000L
        fun retain(connectionHeader: String?, requests: Int): Boolean =
            connectionHeader.equals("keep-alive",ignoreCase=true) && requests < maxRequests
    }
}
