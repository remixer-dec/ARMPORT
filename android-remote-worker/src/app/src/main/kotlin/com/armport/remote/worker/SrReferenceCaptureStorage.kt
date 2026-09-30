package com.armport.remote.worker

import java.io.File
import java.io.FileOutputStream

internal data class SrReferenceChunk(val bytes: ByteArray, val total: Long, val complete: Boolean, val errors: Long)

// One bounded streaming implementation for both frozen artifacts. No new
// digest scheme: existing E1/payload integrity is checked by the consumer.
// Failed prefixes and existing artifacts are never overwritten or deleted.
internal fun retainReferenceStream(
    file: File, expected: Long?, maximum: Long, chunkSize: Int,
    read: (Long, Int) -> SrReferenceChunk,
): SrReferenceChunk {
    require(maximum > 0 && chunkSize > 0 && (expected == null || expected in 1..maximum))
    check(file.createNewFile()) { "fresh capture file required" }
    var offset = 0L
    var first: SrReferenceChunk? = null
    FileOutputStream(file).use { output ->
        do {
            val chunk = read(offset, chunkSize)
            if (first == null) first = chunk
            val total = expected ?: first!!.total
            check(total in 1..maximum && chunk.bytes.size in 1..chunkSize && offset + chunk.bytes.size <= total &&
                (expected != null || (chunk.total == first!!.total && chunk.complete == first!!.complete &&
                                     chunk.errors == first!!.errors && chunk.errors >= 0))) {
                "frozen capture transfer is invalid"
            }
            output.write(chunk.bytes)
            offset += chunk.bytes.size
        } while (offset < (expected ?: first!!.total))
        output.fd.sync()
    }
    return first!!.copy(bytes = ByteArray(0))
}
