package com.armport.remote.worker

import java.io.OutputStream

/** Admission labels shared with the host client; changing them is a protocol change. */
internal const val NATIVE_ADMISSION_FULL = "worker memory admission budget is full"
internal const val NATIVE_CAPACITY_EXCEEDED = "function exceeds worker memory capacity"

/** Byte storage outside the Java heap. Scheduling only: never changes artifact identity. */
internal interface PayloadMemory {
    /** Returns 0 when the allocation is unavailable. */
    fun allocate(size: Int): Long
    fun free(handle: Long)
    fun write(handle: Long, offset: Int, source: ByteArray, sourceOffset: Int, length: Int)
    fun read(handle: Long, offset: Int, destination: ByteArray, destinationOffset: Int, length: Int)
    fun copy(destination: Long, destinationOffset: Int, source: Long, sourceOffset: Int, length: Int)
    fun matches(handle: Long, offset: Int, source: ByteArray, sourceOffset: Int, length: Int): Boolean
    fun sha256(handle: Long): ByteArray
}

/** malloc-backed blocks in libarmport_worker_native; every access is bounds-checked natively. */
internal object NativePayloadMemory : PayloadMemory {
    init {
        System.loadLibrary("armport_worker_native")
    }

    private external fun nativeAllocate(size: Int): Long
    private external fun nativeFree(handle: Long)
    private external fun nativeExtent(handle: Long): Long

    fun adoptResult(handle: Long, limit: Int, lease: NativeMemoryBudget.Lease,
                    reclaim: () -> Boolean = { false }): NativePayload {
        try {
            val extent = nativeExtent(handle)
            val size = (extent and 0xffffffffL).toInt()
            val capacity = extent ushr 32
            check(size > 0 && size.toLong() <= capacity && capacity <= limit.toLong()) {
                "native result allocation exceeds its output limit"
            }
            // A running job is charged only the initial output buffer. Charge
            // the actual capacity now, reclaiming idle memory first.
            if (capacity > lease.charged) {
                while (!lease.budget.fits(capacity - lease.charged) && reclaim()) { /* idle memory only */ }
                lease.grow(capacity)
            }
            return NativePayload.adopt(this, handle, size, lease, capacity)
        } catch (failure: Throwable) {
            nativeFree(handle)
            throw failure
        }
    }
    private external fun nativeWrite(handle: Long, offset: Int, source: ByteArray, sourceOffset: Int, length: Int)
    private external fun nativeRead(handle: Long, offset: Int, destination: ByteArray, destinationOffset: Int, length: Int)
    private external fun nativeCopy(destination: Long, destinationOffset: Int, source: Long, sourceOffset: Int, length: Int)
    private external fun nativeMatches(handle: Long, offset: Int, source: ByteArray, sourceOffset: Int, length: Int): Boolean
    private external fun nativeBuffer(handle: Long): java.nio.ByteBuffer

    override fun allocate(size: Int): Long = nativeAllocate(size)
    override fun free(handle: Long) = nativeFree(handle)
    override fun write(handle: Long, offset: Int, source: ByteArray, sourceOffset: Int, length: Int) =
        nativeWrite(handle, offset, source, sourceOffset, length)
    override fun read(handle: Long, offset: Int, destination: ByteArray, destinationOffset: Int, length: Int) =
        nativeRead(handle, offset, destination, destinationOffset, length)
    override fun copy(destination: Long, destinationOffset: Int, source: Long, sourceOffset: Int, length: Int) =
        nativeCopy(destination, destinationOffset, source, sourceOffset, length)
    override fun matches(handle: Long, offset: Int, source: ByteArray, sourceOffset: Int, length: Int): Boolean =
        nativeMatches(handle, offset, source, sourceOffset, length)
    override fun sha256(handle: Long): ByteArray {
        // The caller owns the payload throughout this synchronous operation.
        // Use Android's optimized provider over native bytes: no full-size
        // Java copy and exactly the existing SHA-256 artifact identity.
        val digest = java.security.MessageDigest.getInstance("SHA-256")
        digest.update(nativeBuffer(handle))
        return digest.digest()
    }
}

/** Java-array stand-in with the same contract, for host-side contract checks. */
internal class HeapPayloadMemory : PayloadMemory {
    private val blocks = mutableMapOf<Long, ByteArray>()
    private var next = 1L
    @Synchronized fun liveBlocks(): Int = blocks.size
    @Synchronized override fun allocate(size: Int): Long {
        require(size > 0)
        blocks[next] = ByteArray(size)
        return next++
    }
    @Synchronized override fun free(handle: Long) { requireNotNull(blocks.remove(handle)) { "double free" } }
    @Synchronized private fun block(handle: Long) = requireNotNull(blocks[handle]) { "freed payload" }
    override fun write(handle: Long, offset: Int, source: ByteArray, sourceOffset: Int, length: Int) {
        source.copyInto(block(handle), offset, sourceOffset, sourceOffset + length)
    }
    override fun read(handle: Long, offset: Int, destination: ByteArray, destinationOffset: Int, length: Int) {
        block(handle).copyInto(destination, destinationOffset, offset, offset + length)
    }
    override fun copy(destination: Long, destinationOffset: Int, source: Long, sourceOffset: Int, length: Int) {
        block(source).copyInto(block(destination), destinationOffset, sourceOffset, sourceOffset + length)
    }
    override fun matches(handle: Long, offset: Int, source: ByteArray, sourceOffset: Int, length: Int): Boolean =
        (0 until length).all { block(handle)[offset + it] == source[sourceOffset + it] }
    override fun sha256(handle: Long): ByteArray =
        java.security.MessageDigest.getInstance("SHA-256").digest(block(handle))
}

/** One ledger for all native-resident function memory: artifacts, uploads,
 * running-job output reservations and retained results.  Admission fails
 * before allocation, so a rejected request has no worker effect.
 */
internal class NativeMemoryBudget(val maximum: Long) {
    private var reserved = 0L
    init { require(maximum > 0) }
    @Synchronized fun reservedBytes(): Long = reserved
    @Synchronized fun fits(bytes: Long): Boolean = bytes <= maximum - reserved
    @Synchronized fun acquire(bytes: Long): Lease {
        require(bytes >= 0)
        if (bytes > maximum) throw ProtocolFailure("RESOURCE_LIMIT", NATIVE_CAPACITY_EXCEEDED)
        if (reserved > maximum - bytes) throw ProtocolFailure("RESOURCE_LIMIT", NATIVE_ADMISSION_FULL)
        reserved += bytes
        return Lease(bytes)
    }
    internal inner class Lease(private var bytes: Long) : AutoCloseable {
        val budget: NativeMemoryBudget get() = this@NativeMemoryBudget
        private var closed = false
        val charged: Long get() = synchronized(this@NativeMemoryBudget) { bytes }
        /** Charge a running job's actual output after the fact. A full ledger
         * rejects with the retryable label and leaves the charge unchanged. */
        fun grow(to: Long) = synchronized(this@NativeMemoryBudget) {
            check(!closed && to >= bytes) { "native lease cannot shrink by growth" }
            if (reserved > maximum - (to - bytes)) throw ProtocolFailure("RESOURCE_LIMIT", NATIVE_ADMISSION_FULL)
            reserved += to - bytes
            bytes = to
        }
        /** A finished job keeps only its actual output. Never grows. */
        fun shrink(to: Long) = synchronized(this@NativeMemoryBudget) {
            check(!closed && to in 0..bytes) { "native lease cannot grow" }
            reserved -= bytes - to
            bytes = to
        }
        override fun close() = synchronized(this@NativeMemoryBudget) {
            if (!closed) { reserved -= bytes; closed = true }
        }
    }
}

/** Admit [size] bytes in both the ledger and the process allocator. A 32-bit
 * parent can fail malloc with ledger room left (address-space fragmentation),
 * so either rejection runs [reclaim] (idle, never active, memory) and retries;
 * it fails only once nothing is left to reclaim. Rejection allocates nothing.
 */
internal fun allocateReclaiming(
    memory: PayloadMemory, budget: NativeMemoryBudget, size: Int, reclaim: () -> Boolean,
): NativePayload {
    while (true) {
        while (!budget.fits(size.toLong()) && reclaim()) { /* idle memory only */ }
        val lease = budget.acquire(size.toLong())
        try {
            return NativePayload.allocate(memory, lease, size)
        } catch (failure: ProtocolFailure) {
            if (failure.shortLabel != NATIVE_ADMISSION_FULL || !reclaim()) throw failure
        }
    }
}

/** Reference-counted native bytes. Owners: the artifact map, an upload, a
 * queued/running job, or an in-flight response. The block and its ledger lease
 * are freed exactly once, when the last owner releases it.
 */
internal class NativePayload private constructor(
    private val memory: PayloadMemory,
    private var handle: Long,
    val size: Int,
    private var lease: NativeMemoryBudget.Lease?,
) {
    private var owners = 1

    companion object {
        /** Allocate under an already admitted lease of exactly [size] bytes. */
        fun allocate(memory: PayloadMemory, lease: NativeMemoryBudget.Lease, size: Int): NativePayload {
            if (size <= 0) { lease.close(); throw ProtocolFailure("PROTOCOL_STATE_INVALID", "native payload size is invalid") }
            val handle = try { memory.allocate(size) } catch (failure: Throwable) { lease.close(); throw failure }
            if (handle == 0L) {
                lease.close()
                throw ProtocolFailure("RESOURCE_LIMIT", NATIVE_ADMISSION_FULL)
            }
            return NativePayload(memory, handle, size, lease)
        }

        /** Take ownership of a block the native runner already allocated. */
        fun adopt(memory: PayloadMemory, handle: Long, size: Int, lease: NativeMemoryBudget.Lease,
                  allocatedBytes: Long = size.toLong()): NativePayload {
            require(handle != 0L && size > 0 && allocatedBytes >= size)
            // Retain the vector's allocated capacity, including unused tail.
            lease.shrink(allocatedBytes)
            return NativePayload(memory, handle, size, lease)
        }
    }

    @Synchronized fun retain(): NativePayload {
        check(owners > 0) { "native payload is released" }
        owners += 1
        return this
    }

    @Synchronized fun release() {
        if (owners == 0) return
        owners -= 1
        if (owners == 0) {
            memory.free(handle)
            handle = 0L
            lease?.close()
            lease = null
        }
    }

    @Synchronized fun live(): Long {
        check(owners > 0 && handle != 0L) { "native payload is released" }
        return handle
    }

    private fun extent(offset: Int, length: Int) {
        if (offset < 0 || length < 0 || offset.toLong() + length > size)
            throw ProtocolFailure("PROTOCOL_STATE_INVALID", "native payload extent is invalid")
    }

    fun write(offset: Int, source: ByteArray, sourceOffset: Int, length: Int) {
        extent(offset, length)
        memory.write(live(), offset, source, sourceOffset, length)
    }

    fun copyFrom(offset: Int, source: NativePayload, sourceOffset: Int, length: Int) {
        extent(offset, length)
        source.extent(sourceOffset, length)
        memory.copy(live(), offset, source.live(), sourceOffset, length)
    }

    fun matches(offset: Int, source: ByteArray, sourceOffset: Int, length: Int): Boolean {
        extent(offset, length)
        return memory.matches(live(), offset, source, sourceOffset, length)
    }

    fun sha256Hex(): String = memory.sha256(live()).hex()

    /** Bounded transient Java copy for the legacy JSON transport only. */
    fun toByteArray(): ByteArray = ByteArray(size).also { memory.read(live(), 0, it, 0, size) }

    /** Stream without materializing the payload on the Java heap. */
    fun writeTo(output: OutputStream, buffer: ByteArray) {
        require(buffer.isNotEmpty())
        var offset = 0
        while (offset < size) {
            val length = minOf(buffer.size, size - offset)
            memory.read(live(), offset, buffer, 0, length)
            output.write(buffer, 0, length)
            offset += length
        }
    }
}
