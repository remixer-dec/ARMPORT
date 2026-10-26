package com.armport.remote.worker

/** Retry a failed startup probe after Android changes the app's CPU cpuset.
 * Successful capabilities stay immutable; every recovery must pass the same
 * native self-test. No job is admitted from an unavailable capability.
 */
internal class RecoveringNativeCapability(
    initial: JObject,
    private val probe: () -> JObject,
    private val clockMillis: () -> Long = { System.nanoTime() / 1_000_000L },
    private val retryMillis: Long = 15_000L,
) {
    private var value = initial
    private var nextProbe = clockMillis() + retryMillis

    init { require(retryMillis > 0L) }

    @Synchronized fun current(): JObject {
        if (value.bool("job_submission_available") != true) {
            val now = clockMillis()
            if (now >= nextProbe) {
                nextProbe = now + retryMillis
                value = probe()
            }
        }
        return value
    }
}
