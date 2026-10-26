package com.armport.remote.worker

/** One admission may visit at most the resources present when it starts.
 * Callers hold the worker lock. A successful step must remove a retained
 * record, even when another owner keeps its payload bytes alive. Stop if a
 * callback reports success without progress; admission then returns its usual
 * resource rejection instead of monopolizing the worker lock.
 */
internal class WorkerReclamation(
    private val resourceCount: () -> Int,
    private val reclaim: () -> Boolean,
) {
    private var remaining = resourceCount()

    fun step(): Boolean {
        if (remaining <= 0) return false
        remaining -= 1
        val before = resourceCount()
        return reclaim() && resourceCount() < before
    }
}

/** Remove by the stored map entry, never by a field copied into its value. */
internal fun <K, V> removeFirstReclaimable(
    retained: MutableMap<K, V>, eligible: (V) -> Boolean,
): V? {
    val iterator = retained.entries.iterator()
    while (iterator.hasNext()) {
        val entry = iterator.next()
        if (eligible(entry.value)) {
            val value = entry.value
            iterator.remove()
            return value
        }
    }
    return null
}
