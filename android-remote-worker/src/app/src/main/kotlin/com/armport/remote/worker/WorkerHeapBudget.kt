package com.armport.remote.worker

/** One synchronized reservation ledger for work not represented by retained arrays.
 * Scheduling only: this cannot change execution or artifact identities.
 */
internal class WorkerHeapBudget(private val maximum: Long) {
    private var reserved = 0L
    init { require(maximum > 0) }
    @Synchronized fun reservedBytes(): Long = reserved
    @Synchronized fun acquire(bytes: Long, retained: Long): Lease {
        require(bytes >= 0 && retained >= 0)
        if (bytes > maximum || retained > maximum - bytes || reserved > maximum - bytes - retained)
            throw ProtocolFailure("RESOURCE_LIMIT", "worker heap admission budget is full")
        reserved += bytes
        return Lease(bytes)
    }
    internal inner class Lease(private val bytes: Long): AutoCloseable {
        private var closed = false
        override fun close() = synchronized(this@WorkerHeapBudget) {
            if (!closed) { reserved -= bytes; closed = true }
        }
    }
}
