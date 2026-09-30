package com.armport.remote.worker

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Optional transport only: reconstructed batch and semantic identities stay exact. */
internal data class FunctionBinaryChunk(val identity: String, val offset: Int,
    val bytes: ByteArray, val contentOffset: Int, val contentSize: Int)

internal data class FunctionArtifactCopy(val identity: String, val baseIdentity: String,
    val baseOffset: Int, val size: Int, val bytes: ByteArray, val prefixOffset: Int,
    val prefixSize: Int)

private fun transportHeader(bytes: ByteArray, magic: String, minimum: Int): ByteBuffer {
    if (bytes.size < minimum || magic.indices.any { bytes[it] != magic[it].code.toByte() }) {
        throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "binary artifact framing is invalid")
    }
    return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).apply { position(8) }
}

private fun ByteBuffer.identity(): String = ByteArray(32).also { get(it) }.hex()

internal fun parseFunctionBinaryChunk(bytes: ByteArray): FunctionBinaryChunk {
    val header = transportHeader(bytes, "SRCHNK1\u0000", 48)
    val identity = header.identity()
    val offset = header.int
    val size = header.int
    if (offset < 0 || size <= 0 || size.toLong() > WorkerConfig.functionArtifactChunkBytes ||
        size != bytes.size - 48) {
        throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "binary artifact extent is invalid")
    }
    return FunctionBinaryChunk(identity,offset,bytes,48,size)
}

internal fun parseFunctionArtifactCopy(bytes: ByteArray): FunctionArtifactCopy {
    val header = transportHeader(bytes,"SRCOPY1\u0000",84)
    val identity = header.identity()
    val baseIdentity = header.identity()
    val baseOffset = header.int
    val prefixSize = header.int
    val size = header.int
    if (baseOffset < 0 || prefixSize <= 0 || prefixSize != bytes.size - 84 ||
        size < prefixSize || size.toLong() > WorkerConfig.functionMaxBatchBytes) {
        throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "artifact copy extent is invalid")
    }
    return FunctionArtifactCopy(identity,baseIdentity,baseOffset,size,bytes,84,prefixSize)
}

internal fun reconstructFunctionArtifact(copy: FunctionArtifactCopy, base: ByteArray, destination: ByteArray) {
    if (destination.size != copy.size || copy.baseOffset > base.size ||
        copy.size-copy.prefixSize != base.size-copy.baseOffset) {
        throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "function artifact copy binding differs")
    }
    copy.bytes.copyInto(destination,0,copy.prefixOffset,copy.prefixOffset+copy.prefixSize)
    base.copyInto(destination,copy.prefixSize,copy.baseOffset,base.size)
}

internal fun requireFunctionArtifactIdentity(identity: String, bytes: ByteArray) {
    if (sha256Hex(bytes) != identity) {
        throw ProtocolFailure("REQUEST_IDENTITY_MISMATCH", "function artifact bytes do not match identity")
    }
}
