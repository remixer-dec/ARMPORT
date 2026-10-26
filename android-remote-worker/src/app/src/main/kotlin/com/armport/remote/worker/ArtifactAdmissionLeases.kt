package com.armport.remote.worker

/** Short upload-to-submit lease; bounded by retained artifacts, never permanent. */
internal class ArtifactAdmissionLeases(private val lifetimeMs: Long = LIFETIME_MS) {
    companion object { const val LIFETIME_MS = 60_000L }
    private val deadlines = mutableMapOf<String,MutableMap<String,Long>>()
    fun acquire(key: String, token: String, now: Long) {
        val claims = deadlines.getOrPut(key) { mutableMapOf() }
        claims.entries.removeAll { it.value <= now }
        if (claims.size >= 64 && !claims.containsKey(token)) {
            throw ProtocolFailure("RESOURCE_LIMIT","too many pending artifact admissions")
        }
        claims[token] = now + lifetimeMs
    }
    fun protects(key: String, now: Long): Boolean {
        val claims = deadlines[key] ?: return false
        claims.entries.removeAll { it.value <= now }
        if (claims.isEmpty()) { deadlines.remove(key); return false }
        return true
    }
    fun release(key: String, token: String) {
        val claims = deadlines[key] ?: return
        claims.remove(token)
        if (claims.isEmpty()) deadlines.remove(key)
    }
    fun renew(key: String, now: Long) {
        deadlines[key]?.replaceAll { _,_ -> now + lifetimeMs }
    }
    fun forget(key: String) { deadlines.remove(key) }
}
