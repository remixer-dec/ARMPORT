package com.armport.remote.worker

import java.io.File
import java.io.FileOutputStream

internal data class SrReferenceChunk(val bytes: ByteArray, val total: Long, val complete: Boolean, val errors: Long)

// One bounded streaming implementation for both frozen artifacts. No new
// digest scheme: existing E1/payload integrity is checked by the consumer.
// Failed prefixes and existing artifacts are never overwritten or deleted.
internal fun retainReferenceStream(
    file: File, expected: Long?, maximum: Long, chunkSize: Int,
    resume: Boolean = false,
    read: (Long, Int) -> SrReferenceChunk,
): SrReferenceChunk {
    require(maximum > 0 && chunkSize > 0 && (expected == null || expected in 1..maximum))
    check(file.createNewFile() || (resume && file.isFile)) { "fresh capture file required" }
    var offset = file.length()
    check(offset <= (expected ?: maximum)) { "retained capture exceeds frozen stream bound" }
    var metadata = expected?.let { SrReferenceChunk(ByteArray(0), it, false, 0) }
    FileOutputStream(file, true).use { output ->
        while (metadata == null || offset < metadata.total) {
            val chunk = read(offset, chunkSize)
            val total = expected ?: chunk.total
            check(total in 1..maximum && offset <= total &&
                chunk.bytes.size <= minOf(chunkSize.toLong(), total - offset) &&
                (chunk.bytes.isNotEmpty() || offset == total) &&
                (expected != null || (chunk.errors >= 0 && (metadata == null ||
                    (total == metadata.total && chunk.complete == metadata.complete && chunk.errors == metadata.errors))))) {
                "frozen capture transfer is invalid"
            }
            if (metadata == null) metadata = chunk.copy(bytes = ByteArray(0))
            output.write(chunk.bytes)
            offset += chunk.bytes.size
        }
        output.fd.sync()
    }
    return checkNotNull(metadata)
}
