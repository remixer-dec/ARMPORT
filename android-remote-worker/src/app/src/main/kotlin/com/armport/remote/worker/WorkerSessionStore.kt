package com.armport.remote.worker

import android.os.SystemClock
import java.io.File
import java.io.RandomAccessFile

/** Holds the listener lock and persists the generation used by SR job IDs. */
internal class WorkerSessionStore(private val directory: File) : AutoCloseable {
    private val generationFile = File(directory, "worker-session-generation")
    private val ownership = RandomAccessFile(File(directory, "execution-ledger.lock"), "rw")
    private val ownershipLock = try {
        ownership.channel.tryLock() ?: error("worker session is already owned")
    } catch (failure: Exception) {
        ownership.close()
        throw failure
    }
    private val openedWall = System.currentTimeMillis()
    private val openedElapsed = SystemClock.elapsedRealtime()

    fun wallTime(): Long {
        val wall = System.currentTimeMillis()
        val elapsed = SystemClock.elapsedRealtime()
        check(elapsed >= openedElapsed &&
            kotlin.math.abs((wall - openedWall) - (elapsed - openedElapsed)) <= 2000L) {
            "retention clock is ambiguous"
        }
        return wall
    }

    fun startNextGeneration(): Long {
        val previous = if (generationFile.exists()) {
            val text = readBounded(generationFile, 19).toString(Charsets.US_ASCII)
            check(text.matches(Regex("[1-9][0-9]{0,18}"))) { "invalid worker session generation" }
            text.toLong()
        } else {
            legacyGeneration()
        }
        val next = Math.addExact(previous, 1L)
        durableReplace(generationFile, next.toString().toByteArray(Charsets.US_ASCII))
        return next
    }

    private fun legacyGeneration(): Long {
        val ledger = File(directory, "execution-ledger.json")
        check(!File(directory, "execution-ledger.json.pending").exists()) {
            "uncommitted legacy ledger preserved"
        }
        if (!ledger.exists()) {
            check(!File(directory, "execution-ledger-created").exists()) { "legacy ledger is missing" }
            return 0L
        }
        // Read the last generation once. Retired fixture records are left on disk.
        val limit = 32 * 1024 * 1024
        return parseCanonicalJson(readBounded(ledger, limit), "legacy ledger", limit)
            .number("restart_generation", 1L)
    }

    override fun close() {
        try { ownershipLock.release() } finally { ownership.close() }
    }
}
