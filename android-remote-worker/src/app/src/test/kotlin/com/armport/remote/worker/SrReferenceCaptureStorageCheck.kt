package com.armport.remote.worker

import java.io.File
import java.nio.file.Files

internal fun checkReferenceCaptureStorage() {
    val directory = Files.createTempDirectory("sr-reference-retention-").toFile()
    try {
        val source = ByteArray(29) { (it * 7).toByte() }
        for (size in listOf(1, 4, 16, 32)) for (payload in listOf(false, true)) {
            val file = File(directory, "stream-$size-$payload")
            val metadata = retainReferenceStream(file, if (payload) null else source.size.toLong(), 64, size) { offset, limit ->
                val end = minOf(source.size, offset.toInt() + limit)
                SrReferenceChunk(source.copyOfRange(offset.toInt(), end), source.size.toLong(), payload, if (payload) 0 else -1)
            }
            check(file.readBytes().contentEquals(source) && metadata.bytes.isEmpty())
            check(runCatching { retainReferenceStream(file, 29, 64, size) { _, _ -> error("must not reread") } }.isFailure)
            check(file.readBytes().contentEquals(source))
        }
        // Rejected/unfinalized capture bytes are retained too, not called success.
        val rejected = File(directory, "rejected")
        val metadata = retainReferenceStream(rejected, null, 64, 32) { _, _ -> SrReferenceChunk(source, 29, false, 2) }
        check(!metadata.complete && metadata.errors == 2L && rejected.readBytes().contentEquals(source))
        for (failure in listOf("empty", "total", "complete", "errors", "oversized", "negative_errors", "read")) {
            val file = File(directory, failure)
            check(runCatching {
                retainReferenceStream(file, null, 64, 4) { offset, _ ->
                    if (offset == 0L) SrReferenceChunk(source.copyOfRange(0, 4), 8, true, 0)
                    else when (failure) {
                        "empty" -> SrReferenceChunk(ByteArray(0), 8, true, 0)
                        "total" -> SrReferenceChunk(source.copyOfRange(4, 8), 9, true, 0)
                        "complete" -> SrReferenceChunk(source.copyOfRange(4, 8), 8, false, 0)
                        "errors" -> SrReferenceChunk(source.copyOfRange(4, 8), 8, true, 1)
                        "negative_errors" -> SrReferenceChunk(source.copyOfRange(4, 8), 8, true, -1)
                        "oversized" -> SrReferenceChunk(source.copyOfRange(4, 9), 8, true, 0)
                        else -> error("transport failed")
                    }
                }
            }.isFailure)
            check(file.readBytes().contentEquals(source.copyOfRange(0, 4)))
        }
        val oversized = File(directory, "bad-bound")
        check(runCatching { retainReferenceStream(oversized, 65, 64, 4) { _, _ -> error("must not read") } }.isFailure)
        check(!oversized.exists())
    } finally {
        directory.deleteRecursively()
    }
    println("SR reference retention: PASS streams=8 negatives=checked existing_and_rejected_bytes=preserved")
}
