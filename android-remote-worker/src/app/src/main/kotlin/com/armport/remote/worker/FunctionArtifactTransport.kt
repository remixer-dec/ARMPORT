package com.armport.remote.worker

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Optional transport only: reconstructed batch and semantic identities stay exact. */
internal data class FunctionBinaryChunk(val identity: String, val offset: Int,
    val bytes: ByteArray, val contentOffset: Int, val contentSize: Int)

internal data class FunctionArtifactCopy(val identity: String, val baseIdentity: String,
    val baseOffset: Int, val size: Int, val bytes: ByteArray, val prefixOffset: Int,
    val prefixSize: Int)

private fun transportHeader(bytes: ByteArray, magic: String, minimum: Int,
    offset: Int = 0, size: Int = bytes.size): ByteBuffer {
    if (offset < 0 || size < minimum || offset > bytes.size - size ||
        magic.indices.any { bytes[offset+it] != magic[it].code.toByte() }) {
        throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "binary artifact framing is invalid")
    }
    return ByteBuffer.wrap(bytes, offset, size).slice().order(ByteOrder.LITTLE_ENDIAN).apply { position(8) }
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

internal fun parseFunctionArtifactCopy(bytes: ByteArray, offset: Int = 0,
    sizeBytes: Int = bytes.size): FunctionArtifactCopy {
    val header = transportHeader(bytes,"SRCOPY1\u0000",84,offset,sizeBytes)
    val identity = header.identity()
    val baseIdentity = header.identity()
    val baseOffset = header.int
    val prefixSize = header.int
    val size = header.int
    if (baseOffset < 0 || prefixSize <= 0 || prefixSize != sizeBytes - 84 ||
        size < prefixSize || size.toLong() > WorkerConfig.functionMaxBatchBytes) {
        throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "artifact copy extent is invalid")
    }
    return FunctionArtifactCopy(identity,baseIdentity,baseOffset,size,bytes,offset+84,prefixSize)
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

internal data class FunctionArtifactPatch(val identity: String, val baseIdentity: String,
    val size: Int, val bytes: ByteArray, val operations: List<FunctionPatchOperation>)

internal data class FunctionPatchOperation(val source: Int, val size: Int, val literalOffset: Int)

internal fun parseFunctionArtifactPatch(bytes: ByteArray, offset: Int = 0,
    sizeBytes: Int = bytes.size): FunctionArtifactPatch {
    val header = transportHeader(bytes,"SRPATC1\u0000",80,offset,sizeBytes)
    val identity = header.identity()
    val baseIdentity = header.identity()
    val size = header.int
    val count = header.int
    if (size < 128 || size.toLong() > WorkerConfig.functionMaxBatchBytes || count !in 1..4096)
        throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "artifact patch extent is invalid")
    val operations = ArrayList<FunctionPatchOperation>(count)
    var written = 0L
    repeat(count) {
        if (header.remaining() < 8)
            throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "artifact patch operation is truncated")
        val source = header.int
        val length = header.int
        if (source < -1 || length <= 0 || written + length > size.toLong() ||
            (source == -1 && length > header.remaining()))
            throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "artifact patch operation is invalid")
        operations.add(FunctionPatchOperation(source,length,offset+header.position()))
        if (source == -1) header.position(header.position()+length)
        written += length
    }
    if (written != size.toLong() || header.hasRemaining())
        throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "artifact patch size differs")
    return FunctionArtifactPatch(identity,baseIdentity,size,bytes,operations)
}

internal fun reconstructFunctionArtifact(patch: FunctionArtifactPatch, base: ByteArray, destination: ByteArray) {
    if (destination.size != patch.size || patch.operations.any {
            it.source >= 0 && it.source.toLong()+it.size > base.size.toLong() })
        throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "artifact patch base extent differs")
    var offset = 0
    for (operation in patch.operations) {
        val source = if (operation.source == -1) patch.bytes else base
        val start = if (operation.source == -1) operation.literalOffset else operation.source
        source.copyInto(destination,offset,start,start+operation.size)
        offset += operation.size
    }
}

/** Native-resident reconstruction: same bindings as the array forms above. */
internal fun reconstructFunctionArtifact(copy: FunctionArtifactCopy, base: NativePayload, destination: NativePayload) {
    if (destination.size != copy.size || copy.baseOffset > base.size ||
        copy.size-copy.prefixSize != base.size-copy.baseOffset) {
        throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "function artifact copy binding differs")
    }
    destination.write(0,copy.bytes,copy.prefixOffset,copy.prefixSize)
    if (base.size > copy.baseOffset)
        destination.copyFrom(copy.prefixSize,base,copy.baseOffset,base.size-copy.baseOffset)
}

internal fun reconstructFunctionArtifact(patch: FunctionArtifactPatch, base: NativePayload, destination: NativePayload) {
    if (destination.size != patch.size || patch.operations.any {
            it.source >= 0 && it.source.toLong()+it.size > base.size.toLong() })
        throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "artifact patch base extent differs")
    var offset = 0
    for (operation in patch.operations) {
        if (operation.source == -1) destination.write(offset,patch.bytes,operation.literalOffset,operation.size)
        else destination.copyFrom(offset,base,operation.source,operation.size)
        offset += operation.size
    }
}

internal fun requireFunctionArtifactIdentity(identity: String, payload: NativePayload) {
    if (payload.sha256Hex() != identity) {
        throw ProtocolFailure("REQUEST_IDENTITY_MISMATCH", "function artifact bytes do not match identity")
    }
}

internal data class FunctionSubmissionEnvelope(val request: ByteArray, val artifact: ByteArray,
    val artifactOffset: Int, val artifactSize: Int)

internal fun parseFunctionSubmissionEnvelope(bytes: ByteArray): FunctionSubmissionEnvelope {
    val header = transportHeader(bytes,"SRSUBM1\u0000",16)
    val requestSize = header.int
    val artifactSize = header.int
    if (requestSize !in 1..16384 || artifactSize < 0 ||
        16L+requestSize+artifactSize != bytes.size.toLong() ||
        artifactSize.toLong() > WorkerConfig.functionArtifactChunkBytes+84L)
        throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "submission envelope extent is invalid")
    return FunctionSubmissionEnvelope(bytes.copyOfRange(16,16+requestSize),
        bytes,16+requestSize,artifactSize)
}
