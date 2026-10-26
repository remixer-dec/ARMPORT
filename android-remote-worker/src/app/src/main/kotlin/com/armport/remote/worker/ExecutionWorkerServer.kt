package com.armport.remote.worker

import android.content.Context
import android.content.pm.ApplicationInfo
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.File
import java.net.InetAddress
import java.net.Inet4Address
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.util.Locale
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.concurrent.thread

private const val LISTEN_PORT = 49321
private const val MAX_HEADER_BYTES = 16 * 1024
private const val MAX_RETAINED_JOBS = 128
private val ORACLE_JOB_ID = Regex("oracle-[0-9]{1,19}-[0-9]{8,19}")
private val FUNCTION_JOB_ID = Regex("function-[0-9]{1,19}-[0-9]{8,19}")
private val SUPPORT_JOB_ID = Regex("support-[0-9]{1,19}-[0-9]{8,19}")
private val LOADER_JOB_ID = Regex("loader-[0-9]{1,19}-[0-9]{8,19}")

internal fun oracleJobId(generation: Long, ordinal: Long): String {
    require(generation > 0L && ordinal > 0L)
    return "oracle-%d-%08d".format(Locale.ROOT, generation, ordinal)
}

internal fun supportJobId(generation: Long, ordinal: Long): String {
    require(generation > 0L && ordinal > 0L)
    return "support-%d-%08d".format(Locale.ROOT, generation, ordinal)
}

internal fun loaderJobId(generation: Long, ordinal: Long): String {
    require(generation > 0L && ordinal > 0L)
    return "loader-%d-%08d".format(Locale.ROOT, generation, ordinal)
}

internal fun functionJobId(generation: Long, ordinal: Long): String {
    require(generation > 0L && ordinal > 0L)
    return "function-%d-%08d".format(Locale.ROOT, generation, ordinal)
}

private fun readinessLabel(code: String, probeReasonCode: String?): String {
    val label = when (code) {
        "READY" -> "all native readiness probes passed"
        "UNSUPPORTED_PROCESS_ARCHITECTURE" -> "the worker is not a 32-bit little-endian ARM process"
        "FIXTURE_PATH_INVALID" -> "the installed fixture path could not be inspected"
        "BASELINE_HELPER_FAILED" -> "the initial helper load or capture probe failed"
        "FAILURE_ISOLATION_PROBE_FAILED" -> "the controlled failure-isolation probe failed"
        "POST_FAILURE_CAPTURE_FAILED" -> "capture failed after the controlled failure probe"
        "CRASH_ISOLATION_PROBE_FAILED" -> "the controlled crash-isolation probe failed"
        "POST_CRASH_CAPTURE_FAILED" -> "capture failed after the controlled crash probe"
        "TIMEOUT_ISOLATION_PROBE_FAILED" -> "the controlled timeout-isolation probe failed"
        "POST_TIMEOUT_CAPTURE_FAILED" -> "capture failed after the controlled timeout probe"
        else -> if (code.startsWith("BASELINE_")) {
            "the initial helper probe failed at ${code.removePrefix("BASELINE_").lowercase(Locale.ROOT)}"
        } else {
            "native readiness returned an unknown status"
        }
    }
    return if (probeReasonCode == null) label
    else "$label: ${probeReasonCode.lowercase(Locale.ROOT).replace('_', ' ')}"
}

internal data class WorkerStatsSnapshot(
    val requests: Long,
    val acceptedJobs: Long,
    val completedJobs: Long,
    val failedJobs: Long,
    val cancelledJobs: Long,
    val queuedJobs: Int,
    val runningJobs: Int,
    val boundInterface: String,
    val boundAddress: String,
    val ipv6Listener: Boolean,
    val executionAvailable: Boolean,
    val readinessCode: String,
    val readinessProbeReasonCode: String?,
)

private class WorkerStats(
    val boundInterface: String,
    val boundAddress: String,
) {
    val requests = AtomicLong()
    val acceptedJobs = AtomicLong()
    val completedJobs = AtomicLong()
    val failedJobs = AtomicLong()
    val cancelledJobs = AtomicLong()
}

internal data class NetworkBinding(
    val interfaceName: String,
    val address: Inet4Address,
)

internal data class NetworkInterfaceChoice(
    val interfaceName: String?,
    val address: String,
    val label: String,
)

internal data class InitialState(
    val registers: LongArray,
    val nzcv: Long,
    val stackPointer: Long,
    val stackBytes: ByteArray,
    val instructionLimit: Long,
)

private data class ValidatedCase(
    val initialState: InitialState,
    val sourceImage: JObject,
    val sourceArtifactIdentity: String,
    val targetArtifactIdentity: String,
    val timeoutMs: Int,
    val maxResponseBytes: Int,
    val executionMode: NativeExecutionMode,
)

private data class Job(
    val requestIdentity: String,
    val jobId: String,
    val requestBytes: ByteArray,
    var state: String,
    var reasonCode: String? = null,
    var shortLabel: String? = null,
    var result: JObject? = null,
    val retainedUntilMs: Long,
    var restartGeneration: Long = 0,
    val cancellation: AtomicBoolean = AtomicBoolean(false),
    val retainedLedgerFields: Map<String, JValue> = emptyMap(),
)

private data class OracleJob(
    val requestIdentity: String,
    val jobId: String,
    val requestBytes: ByteArray,
    val artifactKey: String,
    var batchBytes: ByteArray,
    val timeoutMs: Int,
    val maximumOutputBytes: Int,
    val cancellation: AtomicBoolean = AtomicBoolean(false),
    var state: String = "queued",
    var reasonCode: String? = null,
    var shortLabel: String? = null,
    var result: JObject? = null,
    var binaryOutput: ByteArray? = null,
    val completion: CountDownLatch = CountDownLatch(1),
    val queuedAtNanos: Long = System.nanoTime(),
    val resultRecovery: FunctionResultRecovery = FunctionResultRecovery(null),
    val heapLease: WorkerHeapBudget.Lease? = null,
    // Function family only: native input owned while queued/running, the
    // worst-case output reservation while running, then the actual result.
    var functionInput: NativePayload? = null,
    var outputLease: NativeMemoryBudget.Lease? = null,
    var functionOutput: NativePayload? = null,
)

private data class FunctionArtifactUpload(
    val size: Int,
    val payload: NativePayload,
    var nextOffset: Int,
    var deadlineMs: Long,
)

private data class LoadedLedger(
    val generation: Long,
    val nextJobNumber: Long,
    val jobs: List<Job>,
    val expiredRequestIdentities: Set<String>,
)

private class LedgerStore(private val context: Context) : AutoCloseable {
    private val file = File(context.filesDir, "execution-ledger.json")
    private val marker = File(context.filesDir, "execution-ledger-created")
    private val ownership = java.io.RandomAccessFile(File(context.filesDir, "execution-ledger.lock"), "rw")
    private val ownershipLock = try {
        ownership.channel.tryLock() ?: error("execution ledger is already owned")
    } catch (failure: Exception) {
        ownership.close()
        throw failure
    }
    private val bootCount = runCatching {
        android.provider.Settings.Global.getInt(context.contentResolver, "boot_count", -1)
    }.getOrDefault(-1)
    private val openedWall = System.currentTimeMillis()
    private val openedElapsed = android.os.SystemClock.elapsedRealtime()

    fun wallTime(): Long {
        val wall = System.currentTimeMillis()
        val elapsed = android.os.SystemClock.elapsedRealtime()
        check(bootCount >= 0 && elapsed >= openedElapsed &&
            kotlin.math.abs((wall - openedWall) - (elapsed - openedElapsed)) <= 2000L) {
            "retention clock is ambiguous; ledger preserved"
        }
        return wall
    }

    fun load(): LoadedLedger {
        val now = wallTime()
        check(!File(file.parentFile, file.name + ".pending").exists()) {
            "uncommitted ledger exists; recovery requires inspection"
        }
        if (!file.exists()) {
            check(!marker.exists()) { "previously initialized ledger is missing" }
            return LoadedLedger(1L, 1L, emptyList(), emptySet())
        }
        val root = parseCanonicalJson(readBounded(file, WorkerConfig.maxLedgerBytes), "ledger", WorkerConfig.maxLedgerBytes)
        // Preserve old bytes when clock provenance is absent; do not upgrade
        // identities or retention deadlines merely to make recovery easier.
        check(root.values.keys.containsAll(setOf("boot_count", "saved_wall_time_ms", "saved_elapsed_time_ms"))) {
            "legacy ledger has no retention clock proof; ledger preserved"
        }
        val legacyKeys = setOf(
            "restart_generation", "next_job_number", "jobs",
            "boot_count", "saved_wall_time_ms", "saved_elapsed_time_ms",
        )
        check(root.values.keys == legacyKeys ||
            root.values.keys == legacyKeys + "expired_request_identities") {
            "ledger fields are invalid"
        }
        val elapsed = android.os.SystemClock.elapsedRealtime()
        val savedBootCount = root.number("boot_count")
        val savedWall = root.number("saved_wall_time_ms")
        val savedElapsed = root.number("saved_elapsed_time_ms")
        val expireRetained = LedgerRecoveryRules.clockDisposition(
            bootCount.toLong(), now, elapsed, savedBootCount, savedWall, savedElapsed,
        ) == LedgerClockDisposition.EXPIRE
        val generation = Math.addExact(root.number("restart_generation"), 1L)
        val next = root.number("next_job_number", 1L)
        val records = root.array("jobs").values
        check(records.size <= MAX_RETAINED_JOBS) { "ledger job limit exceeded" }
        val expiredRequestIdentities = LedgerRetentionRules.mergeExpired(
            emptySet(),
            if ("expired_request_identities" in root.values) {
                root.array("expired_request_identities").values.map { it.asString() }
            } else {
                emptyList()
            },
            WorkerConfig.maxExpiredRequestIdentities,
        )
        val identities = mutableSetOf<String>()
        val jobIds = mutableSetOf<String>()
        val jobs = mutableListOf<Job>()
        var requestBytesTotal = 0L
        for (item in records) {
            val record = item.asObject()
            val requiredJobFields = setOf(
                "request_identity", "job_id", "request_hex", "state", "reason_code",
                "short_label", "result", "retained_until_ms", "restart_generation",
            )
            check(record.values.keys.containsAll(requiredJobFields)) {
                "ledger job required fields are missing"
            }
            val retainedLedgerFields = record.values.filterKeys { it !in requiredJobFields }
            check(retainedLedgerFields.size <= 16 &&
                retainedLedgerFields.keys.all { it.length in 1..64 }) {
                "ledger job extension fields are invalid"
            }
            val identity = record.string("request_identity", 64)
            val jobId = record.string("job_id", 32)
            check(jobId.matches(Regex("job-[0-9]{8,19}"))) { "ledger job ID is invalid" }
            val number = jobId.removePrefix("job-").toLongOrNull()
            check(number != null && number in 1 until next) { "ledger job counter is invalid" }
            check(identity !in expiredRequestIdentities &&
                identities.add(identity) && jobIds.add(jobId)) {
                "ledger has duplicate bindings"
            }
            val requestBytes = record.bytes("request_hex", WorkerConfig.maxRequestBytes.toInt())
            requestBytesTotal += requestBytes.size
            check(requestBytesTotal <= WorkerConfig.maxRetainedRequestBytes) { "ledger request storage limit exceeded" }
            val request = parseCanonicalJson(requestBytes, "retained request", WorkerConfig.maxRequestBytes.toInt())
            check(request.string("request_identity", 64) == identity &&
                sha256Hex(JObject(request.values - "request_identity").canonical().toByteArray(Charsets.US_ASCII)) == identity) {
                "ledger request binding is invalid"
            }
            val state = record.string("state")
            check(state in setOf("queued", "running", "cancel_requested", "completed", "failed", "cancelled")) {
                "ledger state is invalid"
            }
            val result = if (record["result"] == JNull) null else record["result"].asObject()
            check((state == "completed") == (result != null)) { "ledger result/state mismatch" }
            if (result != null) {
                check(result.string("request_identity", 64) == identity &&
                    result.string("job_id", 32) == jobId &&
                    result["provider_identity"] == request["provider_identity"] &&
                    result["capability_identity"] == request["capability_identity"]) {
                    "ledger result binding is invalid"
                }
            }
            val retainedUntil = record.number("retained_until_ms")
            check(retainedUntil <= Math.addExact(savedWall, WorkerConfig.retainedJobLifetimeSeconds * 1000L)) {
                "ledger retention exceeds its limit"
            }
            val recordGeneration = record.number("restart_generation")
            check(recordGeneration < generation) { "ledger generation is invalid" }
            if (expireRetained || retainedUntil <= now) {
                val merged = LedgerRetentionRules.mergeExpired(
                    expiredRequestIdentities, listOf(identity),
                    WorkerConfig.maxExpiredRequestIdentities,
                )
                expiredRequestIdentities.clear()
                expiredRequestIdentities.addAll(merged)
                continue
            }
            val nonterminal = state in setOf("queued", "running", "cancel_requested")
            val recoveredState = WorkerLifecycleRules.recover(state)
            jobs += Job(
                identity, jobId, requestBytes,
                recoveredState,
                if (nonterminal) "CONTROL_PROCESS_RESTARTED" else record.nullableString("reason_code"),
                if (nonterminal) "nonterminal job failed during control restart" else record.nullableString("short_label"),
                result, retainedUntil, if (nonterminal) generation else recordGeneration,
                retainedLedgerFields = retainedLedgerFields,
            )
        }
        return LoadedLedger(generation, next, jobs, expiredRequestIdentities)
    }

    fun save(
        generation: Long,
        nextJobNumber: Long,
        jobs: Collection<Job>,
        expiredRequestIdentities: Collection<String>,
    ) {
        val wall = wallTime()
        val expired = LedgerRetentionRules.mergeExpired(
            emptySet(), expiredRequestIdentities, WorkerConfig.maxExpiredRequestIdentities,
        )
        check(jobs.size <= MAX_RETAINED_JOBS &&
            jobs.sumOf { it.requestBytes.size.toLong() } <= WorkerConfig.maxRetainedRequestBytes &&
            jobs.none { it.requestIdentity in expired }) {
            "ledger storage limit exceeded"
        }
        val estimatedSize = jobs.sumOf {
            it.requestBytes.size.toLong() * 2L + (it.result?.canonical()?.length ?: 0) + 4096L
        } + expired.size.toLong() * 72L
        check(estimatedSize <= WorkerConfig.maxLedgerBytes) { "ledger storage limit exceeded" }
        val root = jObject(
            "restart_generation" to jNumber(generation),
            "next_job_number" to jNumber(nextJobNumber),
            "boot_count" to jNumber(bootCount.toLong()),
            "saved_wall_time_ms" to jNumber(wall),
            "saved_elapsed_time_ms" to jNumber(android.os.SystemClock.elapsedRealtime()),
            "expired_request_identities" to jArray(expired.sorted().map(::jString)),
            "jobs" to jArray(jobs.map { job ->
                JObject(job.retainedLedgerFields + mapOf(
                    "request_identity" to jString(job.requestIdentity),
                    "job_id" to jString(job.jobId),
                    "request_hex" to jString(job.requestBytes.hex()),
                    "state" to jString(job.state),
                    "reason_code" to (job.reasonCode?.let(::jString) ?: JNull),
                    "short_label" to (job.shortLabel?.let(::jString) ?: JNull),
                    "result" to (job.result ?: JNull),
                    "retained_until_ms" to jNumber(job.retainedUntilMs),
                    "restart_generation" to jNumber(job.restartGeneration),
                ))
            }),
        )
        val bytes = root.canonical().toByteArray(Charsets.US_ASCII)
        check(bytes.size <= WorkerConfig.maxLedgerBytes) { "ledger storage limit exceeded" }
        if (!marker.exists()) durableReplace(marker, byteArrayOf(1))
        durableReplace(file, bytes)
    }

    override fun close() {
        try { ownershipLock.release() } finally { ownership.close() }
    }
}

class ExecutionWorkerServer(
    context: Context,
    private val authToken: String,
    private val nativeLibraryDirectory: String,
) : AutoCloseable {
    private val workerContext = context.applicationContext
    private val countFile = File(context.filesDir, "native-worker-count")
    @Volatile private var nativeWorkerCount = run {
        val manager = workerContext.getSystemService(Context.ACTIVITY_SERVICE) as android.app.ActivityManager
        val memory = android.app.ActivityManager.MemoryInfo().also { manager.getMemoryInfo(it) }
        WorkerScheduling.startupCount(countFile.takeIf { it.isFile }?.readText()?.trim()?.toIntOrNull(),
            WorkerScheduling.maximum(memory.availMem,memory.lowMemory))
    }
    private val referenceController = SrReferenceController(context)
    private val dataBackupController = SrDataBackupController(context)
    private val ledger = LedgerStore(context)
    private val lock = Any()
    private val running = AtomicBoolean(false)
    // Four blocking /wait calls must not consume every control thread: leave
    // an equal reserve for cancellation, readiness, and recovery requests.
    private val workers: ExecutorService = ThreadPoolExecutor(
        nativeWorkerCount * 2 + 4,
        nativeWorkerCount * 2 + 4,
        0L, TimeUnit.MILLISECONDS, ArrayBlockingQueue<Runnable>(32),
    )
    private val scheduler: ExecutorService = Executors.newSingleThreadExecutor()
    // Oracle and function jobs share one device-wide ceiling. Separate pools
    // would permit both advertised limits at once and saturate the entire
    // heterogeneous device with up to eight native children.
    private val nativeScheduler: ExecutorService = Executors.newFixedThreadPool(
        nativeWorkerCount,
    )
    private val deadlines = ScheduledThreadPoolExecutor(1).apply { removeOnCancelPolicy = true }
    private val connections = ConcurrentHashMap<Socket, ScheduledFuture<*>>()
    private val connectionLock = Any()
    private val httpChannels = WorkerHttpConnections()
    private val closed = AtomicBoolean(false)
    private val ledgerReleased = AtomicBoolean(false)
    private var acceptThread: Thread? = null
    private var storageFailed = false
    private val jobs = linkedMapOf<String, Job>()
    private val jobsById = linkedMapOf<String, Job>()
    private val oracleJobs = linkedMapOf<String, OracleJob>()
    private val oracleJobsById = linkedMapOf<String, OracleJob>()
    private val functionJobs = linkedMapOf<String, OracleJob>()
    private val functionJobsById = linkedMapOf<String, OracleJob>()
    private val supportJobs = linkedMapOf<String, OracleJob>()
    private val supportJobsById = linkedMapOf<String, OracleJob>()
    private val loaderJobs = linkedMapOf<String, OracleJob>()
    private val loaderJobsById = linkedMapOf<String, OracleJob>()
    private val expiredRequestIdentities = linkedSetOf<String>()
    private val artifacts = linkedMapOf<String, ByteArray>()
    private val artifactDeadlines = linkedMapOf<String, Long>()
    private val functionUploads = linkedMapOf<String, FunctionArtifactUpload>()
    // Function batches live in native memory, least recently used first.
    private val functionArtifacts = linkedMapOf<String, NativePayload>()
    private val artifactAdmissionLeases = ArtifactAdmissionLeases()
    // Leave at least half of the Java heap for parsed metadata, ART and GC.
    // Request bodies and the remaining Java-held payloads (non-function
    // families) share this ledger. Function payloads never enter the Java heap.
    private val heapBudget = WorkerHeapBudget(Runtime.getRuntime().maxMemory() / 2)
    private val payloadMemory: PayloadMemory = NativePayloadMemory
    // Fixed at startup so admission is reproducible within a session.
    private val nativeBudget = run {
        val manager = workerContext.getSystemService(Context.ACTIVITY_SERVICE) as android.app.ActivityManager
        val memory = android.app.ActivityManager.MemoryInfo().also { manager.getMemoryInfo(it) }
        NativeMemoryBudget(WorkerConfig.nativePayloadBudgetBytes(
            memory.availMem, android.os.Process.is64Bit()))
    }
    private var artifactBytes = 0L
    private val serverSocket: ServerSocket
    private val generation: Long
    private var nextJobNumber: Long
    private var nextOracleJobNumber: Long = 1L
    private var nextFunctionJobNumber: Long = 1L
    private var nextSupportJobNumber: Long = 1L
    private var nextLoaderJobNumber: Long = 1L
    private val capabilities: JObject
    private val oracleCapabilities: JObject
    private val functionCapabilityRecovery: RecoveringNativeCapability
    private val functionCapabilities: JObject get() = functionCapabilityRecovery.current()
    private val supportCapabilities: JObject
    private val loaderCapabilities: JObject
    private val fixturePath: String
    private val executionAvailable: Boolean
    private val readinessCode: String
    private val readinessProbeReasonCode: String?
    private val binding: NetworkBinding
    private val stats: WorkerStats
    private val qualificationExecutionEnabled =
        context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0

    init {
        try {
        require(authToken.isNotEmpty()) { "worker authentication is required" }
        val (loadedGeneration, loadedNextJobNumber, loadedJobs, loadedExpiredRequests) = ledger.load()
        generation = loadedGeneration
        loadedJobs.forEach { jobs[it.requestIdentity] = it; jobsById[it.jobId] = it }
        expiredRequestIdentities.addAll(loadedExpiredRequests)
        nextJobNumber = loadedNextJobNumber
        val pageSize = Arm32Adapter.pageSize()
        val processArchitecture = Arm32Adapter.processArchitecture()
        if (!processArchitecture.startsWith("armeabi-v7a/32-bit")) {
            throw IllegalStateException("32-bit ARM process is unavailable")
        }
        fixturePath = "$nativeLibraryDirectory/${WorkerConfig.fixtureLibraryName}"
        val nativeReadiness = Arm32Adapter.readinessStatus(fixturePath)
        readinessCode = nativeReadiness.code
        readinessProbeReasonCode = nativeReadiness.probeReasonCode
        executionAvailable = readinessCode == Arm32Adapter.readyReadinessCode
        val engineBuild = "${WorkerConfig.engineBuildPrefix}:${Arm32Adapter.fixtureBuildIdentity()}"
        capabilities = WorkerConfig.capabilities(pageSize, processArchitecture, executionAvailable, engineBuild)
        val oracleNativeReadiness = Arm32Adapter.oracleReadinessStatus(fixturePath)
        oracleCapabilities = WorkerConfig.oracleCapabilities(
            pageSize, processArchitecture, oracleNativeReadiness, generation,
        )
        val functionNativeReadiness = Arm32Adapter.functionReadinessStatus(fixturePath)
        functionCapabilityRecovery = RecoveringNativeCapability(
            WorkerConfig.functionCapabilities(
                pageSize, processArchitecture, functionNativeReadiness, generation,
            ),
            probe = {
                WorkerConfig.functionCapabilities(
                    pageSize, processArchitecture,
                    Arm32Adapter.functionReadinessStatus(fixturePath), generation,
                )
            },
        )
        val supportNativeReadiness = Arm32Adapter.supportReadinessStatus(fixturePath)
        supportCapabilities = WorkerConfig.supportCapabilities(
            pageSize, processArchitecture, supportNativeReadiness, generation,
        )
        val loaderNativeReadiness = Arm32Adapter.loaderReadinessStatus(fixturePath)
        loaderCapabilities = WorkerConfig.loaderCapabilities(
            pageSize, processArchitecture, loaderNativeReadiness, generation,
        )
        synchronized(lock) { persistLocked() }
        binding = selectNetworkBinding(context.filesDir)
        stats = WorkerStats(binding.interfaceName, binding.address.hostAddress ?: "127.0.0.1")
        // Construct an IPv4 socket explicitly. An IPv6 address on the selected
        // Android interface never becomes a listener.
        serverSocket = ServerSocket(LISTEN_PORT, 32, binding.address)
        } catch (failure: Throwable) {
            referenceController.close()
            workers.shutdownNow()
            scheduler.shutdownNow()
            nativeScheduler.shutdownNow()
            deadlines.shutdownNow()
            ledger.close()
            throw failure
        }
    }

    val port: Int get() = serverSocket.localPort

    internal fun stats(): WorkerStatsSnapshot = synchronized(lock) {
        WorkerStatsSnapshot(
            requests = stats.requests.get(),
            acceptedJobs = stats.acceptedJobs.get(),
            completedJobs = stats.completedJobs.get(),
            failedJobs = stats.failedJobs.get(),
            cancelledJobs = stats.cancelledJobs.get(),
            queuedJobs = jobs.values.count { it.state == "queued" } +
                nativeJobStatesLocked().count { it == "queued" },
            runningJobs = jobs.values.count { it.state == "running" || it.state == "cancel_requested" } +
                nativeJobStatesLocked().count { it == "running" || it == "cancel_requested" },
            boundInterface = stats.boundInterface,
            boundAddress = stats.boundAddress,
            ipv6Listener = false,
            executionAvailable = executionAvailable,
            readinessCode = readinessCode,
            readinessProbeReasonCode = readinessProbeReasonCode,
        )
    }

    private fun nativeJobStatesLocked(): Sequence<String> =
        sequenceOf(oracleJobs, functionJobs, supportJobs, loaderJobs)
            .flatMap { it.values.asSequence() }.map { it.state }

    private fun recordNativeCompletion(job: OracleJob) = synchronized(lock) {
        when (job.state) {
            "completed" -> stats.completedJobs.incrementAndGet()
            "failed" -> stats.failedJobs.incrementAndGet()
            "cancelled" -> stats.cancelledJobs.incrementAndGet()
        }
    }

    fun isOperational(): Boolean = synchronized(lock) {
        !closed.get() && !storageFailed && runCatching { ledger.wallTime() }.isSuccess
    }

    fun start() {
        check(!closed.get()) { "worker is closed" }
        if (!running.compareAndSet(false, true)) return
        acceptThread = thread(name = "armport-worker-accept", isDaemon = true) {
            while (running.get()) {
                try {
                    val socket = serverSocket.accept()
                    synchronized(connectionLock) {
                        if (!running.get() || connections.size >= WorkerScheduling.connectionLimit(nativeWorkerCount)) {
                            socket.close()
                        } else {
                            try {
                                connections[socket] = deadlines.schedule(
                                    { runCatching { socket.close() } }, WorkerConfig.requestDeadlineMs, TimeUnit.MILLISECONDS,
                                )
                                workers.submit {
                                    try { handle(socket) } finally {
                                        connections.remove(socket)?.cancel(false)
                                        runCatching { socket.close() }
                                    }
                                }
                            } catch (_: java.util.concurrent.RejectedExecutionException) {
                                connections.remove(socket)?.cancel(false)
                                socket.close()
                            }
                        }
                    }
                } catch (_: Exception) {
                    if (running.get()) continue
                }
            }
        }
    }

    @Synchronized
    override fun close() {
        if (ledgerReleased.get()) return
        closed.set(true)
        running.set(false)
        runCatching { serverSocket.close() }
        synchronized(connectionLock) {
            connections.keys.forEach { runCatching { it.close() } }
        }
        synchronized(lock) { jobs.values.forEach { it.cancellation.set(true) } }
        synchronized(lock) { oracleJobs.values.forEach { it.cancellation.set(true) } }
        synchronized(lock) { functionJobs.values.forEach { it.cancellation.set(true) } }
        synchronized(lock) { supportJobs.values.forEach { it.cancellation.set(true) } }
        referenceController.close()
        workers.shutdownNow()
        scheduler.shutdownNow()
        nativeScheduler.shutdownNow()
        deadlines.shutdownNow()
        acceptThread?.join(1000L)
        val workersStopped = workers.awaitTermination(5000L, TimeUnit.MILLISECONDS)
        val schedulerStopped = scheduler.awaitTermination(WorkerConfig.maxWallTimeMs + 2000L, TimeUnit.MILLISECONDS)
        val nativeSchedulerStopped = nativeScheduler.awaitTermination(
            5L * 60L * 1000L + 2000L, TimeUnit.MILLISECONDS,
        )
        check(workersStopped && schedulerStopped && nativeSchedulerStopped &&
            acceptThread?.isAlive != true) {
            "worker shutdown is incomplete; ledger ownership retained"
        }
        // Every executor has stopped: no child or response borrows native
        // payloads. Free them so a service restart in this process cannot leak.
        synchronized(lock) {
            functionJobs.values.forEach { releaseFunctionJobMemoryLocked(it) }
            functionUploads.values.forEach { it.payload.release() }
            functionUploads.clear()
            functionArtifacts.values.forEach { it.release() }
            functionArtifacts.clear()
        }
        ledger.close()
        ledgerReleased.set(true)
    }

    private fun handle(socket: Socket) {
        socket.use { connection ->
            connection.tcpNoDelay = true
            var persistent = false
            var requests = 0
            val input = BufferedInputStream(connection.getInputStream())
            try {
              while (running.get()) {
                connection.soTimeout = WorkerHttpConnections.idleTimeoutMs.toInt()
                var requestLease: WorkerHeapBudget.Lease? = null
                try {
                val request = readHttpRequest(input, authToken) { bytes ->
                    synchronized(lock) {
                        reclaimForHeapLocked(bytes)
                        requestLease = heapBudget.acquire(bytes, retainedNativePayloadBytesLocked())
                    }
                }
                stats.requests.incrementAndGet()
                requests += 1
                if ((request.path.startsWith("/v1/sr-oracle/jobs/") ||
                    request.path.startsWith("/v1/sr-function/jobs/") ||
                    request.path.startsWith("/v1/sr-support/jobs/") ||
                    request.path.startsWith("/v1/sr-loader/jobs/")) &&
                    request.path.endsWith("/wait")) {
                    synchronized(connectionLock) {
                        connections[connection]?.cancel(false)
                        connections[connection] = deadlines.schedule(
                            { runCatching { connection.close() } },
                            6L, TimeUnit.MINUTES,
                        )
                    }
                }
                synchronized(lock) { ensureOperationalLocked() }
                val binaryWait = request.method == "POST" &&
                    request.path.matches(Regex("/v1/sr-function/jobs/${FUNCTION_JOB_ID.pattern}/wait")) &&
                    request.headers["accept"] == "application/octet-stream"
                val response = if (binaryWait) 200 to waitFunction(
                    request.path.removePrefix("/v1/sr-function/jobs/").removeSuffix("/wait"),
                    request.body, binary = true,
                ) else route(request)
                var retain = WorkerHttpConnections.retain(request.headers["connection"],requests)
                if (retain && !persistent) {
                    persistent = httpChannels.acquire(nativeWorkerCount)
                    retain = persistent
                }
                if (binaryWait && response.second.values["status"] == jString("completed")) {
                    // Hold a reference while streaming: a concurrent reclaim
                    // cannot free the native result under this response.
                    val output = synchronized(lock) {
                        findFunctionJobLocked(response.second.string("job_id")).functionOutput?.retain()
                            ?: throw ProtocolFailure("RESULT_RECOVERY_BINDING", "binary result is absent")
                    }
                    try { writeFunctionBinaryResponse(connection, response.second, output, retain) }
                    finally { output.release() }
                } else writeResponse(connection, response.first, response.second, retain)
                if (!retain) break
                synchronized(connectionLock) {
                    connections[connection]?.cancel(false)
                    connections[connection] = deadlines.schedule(
                        { runCatching { connection.close() } },
                        WorkerHttpConnections.idleTimeoutMs, TimeUnit.MILLISECONDS,
                    )
                }
                } finally { requestLease?.close() }
              }
            } catch (failure: ProtocolFailure) {
                runCatching { writeResponse(connection, httpStatus(failure.reasonCode), jObject(
                    "reason_code" to jString(failure.reasonCode),
                    "short_label" to jString(failure.shortLabel),
                )) }
            } catch (failure: OutOfMemoryError) {
                // The listener can remain ready after a request thread runs out
                // of heap. Return an explicit resource failure where possible,
                // rather than silently dropping an authenticated upload.
                android.util.Log.e("ARMportWorker", "HTTP request allocation failed", failure)
                runCatching { writeResponse(connection, 503, jObject(
                    "reason_code" to jString("RESOURCE_LIMIT"),
                    "short_label" to jString("worker request heap allocation failed"),
                )) }
            } catch (_: Exception) {
                runCatching { writeResponse(connection, 400, jObject(
                    "reason_code" to jString("PROTOCOL_REQUEST_INVALID"),
                    "short_label" to jString("request could not be handled"),
                )) }
            } finally {
                if (persistent) httpChannels.release()
            }
        }
    }

    private fun route(request: HttpRequest): Pair<Int, JObject> {
        return when {
            request.method == "GET" && request.path == "/v1/capabilities" -> 200 to capabilities
            request.method == "GET" && request.path == "/v1/readiness" -> 200 to readiness()
            request.method == "GET" && request.path == "/v1/sr-environment" -> 200 to srEnvironment()
            request.method == "GET" && request.path == "/v1/sr-eh-reference" -> 200 to srEhReference()
            request.method == "GET" && request.path == "/v1/sr-reference/capabilities" ->
                200 to referenceController.capabilities()
            request.method == "GET" && request.path == "/v1/sr-reference/status" ->
                200 to referenceController.status()
            request.method == "POST" && request.path == "/v1/sr-reference/sessions" -> {
                if (dataBackupController.active()) throw ProtocolFailure("BACKUP_ACTIVE", "finish the game data backup first")
                200 to referenceController.start(request.body)
            }
            request.method == "POST" && request.path == "/v1/sr-data-backup/begin" -> {
                if (referenceController.active()) throw ProtocolFailure("SR_REFERENCE_SESSION_ACTIVE", "stop the reference capture first")
                200 to dataBackupController.begin(request.body)
            }
            request.method == "GET" && request.path == "/v1/sr-data-backup/status" ->
                200 to dataBackupController.status()
            request.method == "POST" && request.path == "/v1/sr-data-backup/read" ->
                200 to dataBackupController.read(request.body)
            request.method == "POST" && request.path == "/v1/sr-data-backup/close" ->
                200 to dataBackupController.close(request.body)
            request.method == "POST" && request.path == "/v1/sr-reference/replay" ->
                200 to referenceController.replay(request.body)
            request.method == "POST" && request.path == "/v1/sr-reference/stop" ->
                200 to referenceController.stop(request.body)
            request.method == "POST" && request.path == "/v1/sr-reference/trace" ->
                200 to referenceController.traceChunk(request.body)
            request.method == "GET" && request.path == "/v1/sr-oracle/capabilities" -> 200 to operationalCapabilities(
                JObject(oracleCapabilities.values + ("census_bindings" to jArray(WorkerConfig.censusBindings()))))
            request.method == "POST" && request.path == "/v1/sr-oracle/census-bindings" -> 200 to registerCensusBinding(request.body)
            request.method == "GET" && request.path == "/v1/sr-oracle/readiness" -> 200 to oracleReadiness()
            request.method == "POST" && request.path == "/v1/sr-oracle/jobs" -> 200 to submitOracle(request.body)
            request.method == "GET" && request.path.matches(Regex("/v1/sr-oracle/jobs/${ORACLE_JOB_ID.pattern}/result")) ->
                200 to oracleResult(request.path.removePrefix("/v1/sr-oracle/jobs/").removeSuffix("/result"))
            request.method == "POST" && request.path.matches(Regex("/v1/sr-oracle/jobs/${ORACLE_JOB_ID.pattern}/wait")) ->
                200 to waitOracle(request.path.removePrefix("/v1/sr-oracle/jobs/").removeSuffix("/wait"), request.body)
            request.method == "GET" && request.path.matches(Regex("/v1/sr-oracle/jobs/${ORACLE_JOB_ID.pattern}")) ->
                200 to oracleStatus(request.path.removePrefix("/v1/sr-oracle/jobs/"))
            request.method == "POST" && request.path.matches(Regex("/v1/sr-oracle/jobs/${ORACLE_JOB_ID.pattern}/cancel")) ->
                200 to cancelOracle(request.path.removePrefix("/v1/sr-oracle/jobs/").removeSuffix("/cancel"), request.body)
            request.method == "GET" && request.path == "/v1/sr-function/capabilities" ->
                200 to operationalCapabilities(functionCapabilities)
            request.method == "GET" && request.path == "/v1/sr-worker/scheduling" ->
                200 to schedulingStatus()
            request.method == "POST" && request.path == "/v1/sr-worker/scheduling" ->
                200 to configureScheduling(request.body)
            request.method == "GET" && request.path == "/v1/sr-function/readiness" ->
                200 to functionReadiness()
            request.method == "POST" && request.path == "/v1/sr-function/artifacts/begin" ->
                200 to beginFunctionArtifact(request.body)
            request.method == "POST" && request.path == "/v1/sr-function/artifacts/chunk" ->
                200 to appendFunctionArtifact(request.body)
            request.method == "POST" && request.path == "/v1/sr-function/artifacts/chunk-binary" ->
                200 to appendFunctionBinaryArtifact(request.body)
            request.method == "POST" && request.path == "/v1/sr-function/artifacts/copy" ->
                200 to copyFunctionArtifact(request.body)
            request.method == "POST" && request.path == "/v1/sr-function/artifacts/patch" ->
                200 to patchFunctionArtifact(request.body)
            request.method == "POST" && request.path == "/v1/sr-function/submissions" ->
                200 to submitFunctionEnvelope(request.body)
            request.method == "POST" && request.path == "/v1/sr-function/artifacts/release" ->
                200 to releaseUnusedFunctionArtifact(request.body)
            request.method == "POST" && request.path == "/v1/sr-function/jobs" ->
                200 to submitFunction(request.body)
            request.method == "GET" && request.path.matches(Regex("/v1/sr-function/jobs/${FUNCTION_JOB_ID.pattern}/result")) ->
                200 to functionResult(request.path.removePrefix("/v1/sr-function/jobs/").removeSuffix("/result"))
            request.method == "POST" && request.path.matches(Regex("/v1/sr-function/jobs/${FUNCTION_JOB_ID.pattern}/wait")) ->
                200 to waitFunction(request.path.removePrefix("/v1/sr-function/jobs/").removeSuffix("/wait"), request.body)
            request.method == "POST" && request.path.matches(Regex("/v1/sr-function/jobs/${FUNCTION_JOB_ID.pattern}/ack")) ->
                200 to acknowledgeFunction(request.path.removePrefix("/v1/sr-function/jobs/").removeSuffix("/ack"), request.body)
            request.method == "GET" && request.path.matches(Regex("/v1/sr-function/jobs/${FUNCTION_JOB_ID.pattern}")) ->
                200 to functionStatus(request.path.removePrefix("/v1/sr-function/jobs/"))
            request.method == "POST" && request.path.matches(Regex("/v1/sr-function/jobs/${FUNCTION_JOB_ID.pattern}/cancel")) ->
                200 to cancelFunction(request.path.removePrefix("/v1/sr-function/jobs/").removeSuffix("/cancel"), request.body)
            request.method == "GET" && request.path == "/v1/sr-support/capabilities" ->
                200 to operationalCapabilities(supportCapabilities)
            request.method == "GET" && request.path == "/v1/sr-support/readiness" ->
                200 to supportReadiness()
            request.method == "POST" && request.path == "/v1/sr-support/jobs" ->
                200 to submitSupport(request.body)
            request.method == "GET" && request.path.matches(Regex("/v1/sr-support/jobs/${SUPPORT_JOB_ID.pattern}/result")) ->
                200 to supportResult(request.path.removePrefix("/v1/sr-support/jobs/").removeSuffix("/result"))
            request.method == "POST" && request.path.matches(Regex("/v1/sr-support/jobs/${SUPPORT_JOB_ID.pattern}/wait")) ->
                200 to waitSupport(request.path.removePrefix("/v1/sr-support/jobs/").removeSuffix("/wait"), request.body)
            request.method == "GET" && request.path.matches(Regex("/v1/sr-support/jobs/${SUPPORT_JOB_ID.pattern}")) ->
                200 to supportStatus(request.path.removePrefix("/v1/sr-support/jobs/"))
            request.method == "POST" && request.path.matches(Regex("/v1/sr-support/jobs/${SUPPORT_JOB_ID.pattern}/cancel")) ->
                200 to cancelSupport(request.path.removePrefix("/v1/sr-support/jobs/").removeSuffix("/cancel"), request.body)
            request.method == "GET" && request.path == "/v1/sr-loader/capabilities" ->
                200 to operationalCapabilities(loaderCapabilities)
            request.method == "GET" && request.path == "/v1/sr-loader/readiness" ->
                200 to loaderReadiness()
            request.method == "POST" && request.path == "/v1/sr-loader/jobs" ->
                200 to submitLoader(request.body)
            request.method == "GET" && request.path.matches(Regex("/v1/sr-loader/jobs/${LOADER_JOB_ID.pattern}/result")) ->
                200 to loaderResult(request.path.removePrefix("/v1/sr-loader/jobs/").removeSuffix("/result"))
            request.method == "POST" && request.path.matches(Regex("/v1/sr-loader/jobs/${LOADER_JOB_ID.pattern}/wait")) ->
                200 to waitLoader(request.path.removePrefix("/v1/sr-loader/jobs/").removeSuffix("/wait"), request.body)
            request.method == "GET" && request.path.matches(Regex("/v1/sr-loader/jobs/${LOADER_JOB_ID.pattern}")) ->
                200 to loaderStatus(request.path.removePrefix("/v1/sr-loader/jobs/"))
            request.method == "POST" && request.path.matches(Regex("/v1/sr-loader/jobs/${LOADER_JOB_ID.pattern}/cancel")) ->
                200 to cancelLoader(request.path.removePrefix("/v1/sr-loader/jobs/").removeSuffix("/cancel"), request.body)
            request.method == "POST" && request.path == "/v1/artifacts" -> 200 to ensureArtifact(request.body)
            request.method == "POST" && request.path == "/v1/jobs" -> 200 to submit(request.body)
            request.method == "GET" && request.path.matches(Regex("/v1/jobs/job-[0-9]{8,19}/result")) ->
                200 to result(request.path.removePrefix("/v1/jobs/").removeSuffix("/result"))
            request.method == "GET" && request.path.matches(Regex("/v1/jobs/job-[0-9]{8,19}")) ->
                200 to status(request.path.removePrefix("/v1/jobs/"))
            request.method == "POST" && request.path.matches(Regex("/v1/jobs/job-[0-9]{8,19}/cancel")) ->
                200 to cancel(request.path.removePrefix("/v1/jobs/").removeSuffix("/cancel"), request.body)
            else -> throw ProtocolFailure("REQUEST_NOT_FOUND", "endpoint path is not supported")
        }
    }

    private fun readiness(): JObject {
        val child = Arm32Adapter.childLifecycleSnapshot()
        return jObject(
            "execution_available" to jBool(executionAvailable),
            "readiness_code" to jString(readinessCode),
            "probe_reason_code" to (readinessProbeReasonCode?.let(::jString) ?: JNull),
            "short_label" to jString(readinessLabel(readinessCode, readinessProbeReasonCode)),
            "child_lifecycle" to jObject(
                "started" to jNumber(child.started),
                "active" to jNumber(child.active),
                "reaped" to jNumber(child.reaped),
                "cancelled_reaped" to jNumber(child.cancelledReaped),
                "timed_out_reaped" to jNumber(child.timedOutReaped),
                "crashed_reaped" to jNumber(child.crashedReaped),
                "controlled_failed_reaped" to jNumber(child.controlledFailedReaped),
                "isolation_audited" to jNumber(child.isolationAudited),
                "isolation_rejected" to jNumber(child.isolationRejected),
            ),
        )
    }

    private fun srEnvironment(): JObject {
        val record = parseCanonicalJson(
            Arm32Adapter.srEnvironmentProbe(fixturePath),
            "SR environment probe",
            16 * 1024,
        )
        return record.exactKeys(setOf(
            "cpu_features", "cpu_part", "device_reproducible_range", "fresh_process",
            "initial_fpscr", "obb_present", "reason_codes", "schema", "status",
        ))
    }

    // SR-C4: one fresh native run of the packaged EH fixture (diagnostic,
    // outside every capability snapshot and job ledger).
    private fun srEhReference(): JObject {
        val record = parseCanonicalJson(
            Arm32Adapter.srEhReference(fixturePath),
            "SR EH reference",
            64 * 1024,
        )
        return record.exactKeys(setOf(
            "fixture_sha256", "fmodex_sha256", "log_hex", "return_value", "schema", "status",
        ))
    }

    private fun oracleReadiness(): JObject = jObject(
        "native_child_available" to oracleCapabilities["native_child_available"],
        "job_submission_available" to oracleCapabilities["job_submission_available"],
        "readiness_code" to oracleCapabilities["readiness_code"],
    )

    private fun registerCensusBinding(body: ByteArray): JObject {
        val record = parseCanonicalJson(body, "census binding registration", 64 * 1024)
            .exactKeys(setOf("schema_version", "census_binding"))
        if (record.number("schema_version") != 1L) {
            throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "census binding registration schema is unsupported")
        }
        val added = try {
            WorkerConfig.registerCensusBinding(record.obj("census_binding"))
        } catch (error: IllegalArgumentException) {
            throw ProtocolFailure("ORACLE_CENSUS_ADMISSION", error.message ?: "census binding is invalid")
        }
        return jObject("admitted" to jBool(true), "added" to jBool(added),
            "census_bindings" to jArray(WorkerConfig.censusBindings()))
    }

    private fun submitOracle(body: ByteArray): JObject {
        val record = parseCanonicalJson(body, "SR oracle job request", WorkerConfig.maxRequestBytes.toInt())
            .exactKeys(setOf(
                "schema_version", "provider_profile", "provider_identity", "capability_identity",
                "worker_session_generation", "batch_artifact", "census_binding", "limits",
                "run_label", "request_identity",
            ))
        val requestIdentity = record.string("request_identity", 128)
        val runLabel = record.string("run_label", 64)
        if (!runLabel.matches(Regex("[A-Za-z0-9._-]+"))) {
            throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "oracle run label is invalid")
        }
        synchronized(lock) {
            ensureOperationalLocked()
            val existing = oracleJobs[requestIdentity]
            if (existing != null) {
                if (!existing.requestBytes.contentEquals(body)) {
                    throw ProtocolFailure("REQUEST_IDENTITY_CONFLICT", "request identity has different content")
                }
                return oracleSubmission(existing)
            }
        }
        val identityBody = JObject(record.values - "request_identity")
        if (sha256Hex(identityBody.canonical().toByteArray(Charsets.US_ASCII)) != requestIdentity) {
            throw ProtocolFailure("REQUEST_IDENTITY_MISMATCH", "request identity does not match canonical content")
        }
        if (record.number("schema_version") != WorkerConfig.oracleAbiVersion ||
            record.string("provider_profile") != WorkerConfig.oracleProviderProfile ||
            record.string("provider_identity") != capabilities.string("provider_identity") ||
            record.string("capability_identity") != oracleCapabilities.string("capability_identity") ||
            record.number("worker_session_generation") != generation ||
            oracleCapabilities.bool("native_child_available") != true ||
            oracleCapabilities.bool("job_submission_available") != true) {
            throw ProtocolFailure("CAPABILITY_CHANGED", "oracle request is not bound to this worker")
        }
        val binding = record.obj("census_binding").exactKeys(setOf(
            "census_identity", "library", "qualification_class", "accepted_pc_count", "fallback_pc_count",
        ))
        if (!WorkerConfig.oracleCensusBindingAdmitted(binding)) {
            throw ProtocolFailure("ORACLE_CENSUS_ADMISSION", "only a canonical accepted census class is admitted")
        }
        val artifact = record.obj("batch_artifact").exactKeys(setOf("kind", "identity", "size_bytes"))
        if (artifact.string("kind") != "runtime_artifact") {
            throw ProtocolFailure("ARTIFACT_REFERENCE_INVALID", "oracle batch must be a runtime artifact")
        }
        val artifactKey = "runtime_artifact:${artifact.string("identity")}"
        val batch: ByteArray = synchronized(lock) {
            artifacts[artifactKey]?.copyOf()
                ?: throw ProtocolFailure("ARTIFACT_BYTES_REQUIRED", "oracle batch artifact is not present")
        }
        if (batch.size.toLong() != artifact.number("size_bytes") ||
            batch.size.toLong() > oracleCapabilities.obj("limits").number("max_batch_bytes")) {
            throw ProtocolFailure("TRANSPORT_ARTIFACT_OVERSIZE", "oracle batch exceeds its frozen limit")
        }
        val limits = record.obj("limits").exactKeys(setOf("max_batch_bytes", "max_output_bytes", "max_wall_time_ms"))
        val oracleLimits = oracleCapabilities.obj("limits")
        if (limits.number("max_batch_bytes") < batch.size ||
            limits.number("max_batch_bytes") > oracleLimits.number("max_batch_bytes") ||
            limits.number("max_output_bytes") < 64L ||
            limits.number("max_output_bytes") > oracleLimits.number("max_output_bytes") ||
            limits.number("max_wall_time_ms") < 1L ||
            limits.number("max_wall_time_ms") > oracleLimits.number("max_wall_time_ms")) {
            throw ProtocolFailure("INSUFFICIENT_LIMIT", "oracle request limit is invalid")
        }
        synchronized(lock) {
            ensureOperationalLocked()
            val existing = oracleJobs[requestIdentity]
            if (existing != null) {
                if (!existing.requestBytes.contentEquals(body)) {
                    throw ProtocolFailure("REQUEST_IDENTITY_CONFLICT", "request identity has different content")
                }
                return oracleSubmission(existing)
            }
            if (oracleJobs.size >= MAX_RETAINED_JOBS &&
                !reclaimOldestTerminalOracleJobLocked(oracleJobs, oracleJobsById)) {
                throw ProtocolFailure("RESOURCE_LIMIT", "oracle job retention capacity is full")
            }
            val jobId = oracleJobId(generation, nextOracleJobNumber++)
            val job = OracleJob(
                requestIdentity, jobId, body.copyOf(), artifactKey, batch,
                limits.number("max_wall_time_ms").toInt(), limits.number("max_output_bytes").toInt(),
            )
            oracleJobs[requestIdentity] = job
            oracleJobsById[jobId] = job
            stats.acceptedJobs.incrementAndGet()
            nativeScheduler.submit { runOracleJob(job) }
            return oracleSubmission(job)
        }
    }

    private fun oracleSubmission(job: OracleJob): JObject = jObject(
        "request_identity" to jString(job.requestIdentity),
        "job_id" to jString(job.jobId),
        "state" to jString(job.state),
        "reason_code" to (job.reasonCode?.let(::jString) ?: JNull),
        "short_label" to (job.shortLabel?.let(::jString) ?: JNull),
    )

    private fun runOracleJob(job: OracleJob) {
        synchronized(lock) {
            if (job.state != "queued" || closed.get()) return
            job.state = "running"
        }
        try {
            val started = System.nanoTime()
            val raw = Arm32Adapter.executeOracle(
                job.batchBytes, fixturePath, job.timeoutMs, job.maximumOutputBytes, job.cancellation,
            )
            val elapsed = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(0L)
            val result = jObject(
                "request_identity" to jString(job.requestIdentity),
                "job_id" to jString(job.jobId),
                "status" to jString("completed"),
                "output_hex" to jString(raw.hex()),
                "output_bytes" to jNumber(raw.size.toLong()),
                "wall_time_ms" to jNumber(elapsed),
            )
            synchronized(lock) {
                if (job.cancellation.get()) {
                    job.state = "cancelled"
                    job.reasonCode = "CANCELLED"
                    job.shortLabel = "oracle job cancelled after child termination"
                } else {
                    job.state = "completed"
                    job.result = result
                }
            }
        } catch (failure: ProtocolFailure) {
            synchronized(lock) {
                job.state = if (failure.reasonCode == "CANCELLED") "cancelled" else "failed"
                job.reasonCode = failure.reasonCode
                job.shortLabel = failure.shortLabel
            }
        } catch (_: Throwable) {
            synchronized(lock) {
                job.state = "failed"
                job.reasonCode = "WORKER_EXECUTION_FAILURE"
                job.shortLabel = "oracle child failed"
            }
        }
        recordNativeCompletion(job)
        job.completion.countDown()
    }

    private fun findOracleJobLocked(jobId: String): OracleJob =
        oracleJobsById[jobId] ?: throw ProtocolFailure("JOB_NOT_FOUND", "oracle job is not retained")

    /**
     * Keep a bounded replay window without turning a sustained campaign into a
     * permanent retention-capacity failure.  Insertion order makes this the
     * oldest terminal request; queued and running work is never reclaimed.
     * The copied batch remains owned by the job until it is terminal, and its
     * transport artifact is removed only when no retained native job refers to
     * it.  Recent terminal jobs therefore remain available for idempotent
     * submission/result recovery across a lost response.
     */
    private fun reclaimOldestTerminalOracleJobLocked(
        retained: MutableMap<String, OracleJob>,
        retainedById: MutableMap<String, OracleJob>,
    ): Boolean {
        val now = ledger.wallTime()
        val monotonicNow = System.nanoTime()
        val job = removeFirstReclaimable(retained) {
            WorkerLifecycleRules.isTerminal(it.state) &&
                !it.resultRecovery.protects(monotonicNow) &&
                !artifactAdmissionLeases.protects(it.artifactKey,now)
        } ?: return false
        retainedById.remove(job.jobId)
        releaseFunctionJobMemoryLocked(job)
        if (oracleJobs.values.none { it.artifactKey == job.artifactKey } &&
            functionJobs.values.none { it.artifactKey == job.artifactKey } &&
            supportJobs.values.none { it.artifactKey == job.artifactKey } &&
            loaderJobs.values.none { it.artifactKey == job.artifactKey }) {
            artifactBytes -= artifacts.remove(job.artifactKey)?.size ?: 0
            functionArtifacts.remove(job.artifactKey)?.release()
            artifactDeadlines.remove(job.artifactKey)
            artifactAdmissionLeases.forget(job.artifactKey)
        }
        return true
    }

    /** Drop every native reference a function job holds; idempotent. */
    private fun releaseFunctionJobMemoryLocked(job: OracleJob) {
        job.functionInput?.release()
        job.functionInput = null
        job.outputLease?.close()
        job.outputLease = null
        job.functionOutput?.release()
        job.functionOutput = null
    }

    /** Evict the least recently used function batch no queued/running job
     * needs and no client holds an admission lease on. A later reference gets
     * ARTIFACT_BASE_REQUIRED/ARTIFACT_BYTES_REQUIRED and re-uploads exactly.
     */
    private fun evictIdleFunctionArtifactLocked(): Boolean {
        val now = ledger.wallTime()
        val key = functionArtifacts.keys.firstOrNull { key ->
            !artifactAdmissionLeases.protects(key, now) && functionJobs.values.none {
                it.artifactKey == key && !WorkerLifecycleRules.isTerminal(it.state)
            }
        } ?: return false
        functionArtifacts.remove(key)?.release()
        artifactDeadlines.remove(key)
        artifactAdmissionLeases.forget(key)
        return true
    }

    /** Drop an upload no client has advanced for a lease lifetime. Its sender
     * re-begins from offset 0; an active sender refreshes the deadline per chunk.
     */
    private fun evictStaleFunctionUploadLocked(): Boolean {
        val now = ledger.wallTime()
        val identity = functionUploads.entries.firstOrNull { (identity, upload) ->
            now - (upload.deadlineMs - WorkerConfig.retainedJobLifetimeSeconds * 1000L) >=
                ArtifactAdmissionLeases.LIFETIME_MS &&
                !artifactAdmissionLeases.protects("function_batch:$identity", now)
        }?.key ?: return false
        functionUploads.remove(identity)?.payload?.release()
        return true
    }

    /** One step of idle-memory reclamation: recovered results, then idle
     * batches, then abandoned uploads. Active jobs and leased artifacts stay. */
    private fun reclaimNativeLocked(): Boolean =
        reclaimTerminalNativeJobLocked() || evictIdleFunctionArtifactLocked() ||
            evictStaleFunctionUploadLocked()

    private fun reclaimableResourceCountLocked(): Int =
        oracleJobs.size + functionJobs.size + supportJobs.size + loaderJobs.size +
            functionArtifacts.size + functionUploads.size

    private fun nativeReclamationLocked() =
        WorkerReclamation(::reclaimableResourceCountLocked, ::reclaimNativeLocked)

    /** Reserve native memory, reclaiming idle memory first. Fails before any
     * allocation with NATIVE_ADMISSION_FULL: the host lowers its concurrency
     * and retries, since active jobs will release memory.
     */
    private fun reserveNativeLocked(bytes: Long): NativeMemoryBudget.Lease {
        val reclamation = nativeReclamationLocked()
        while (!nativeBudget.fits(bytes) && reclamation.step()) {
            /* preserve active jobs, unrecovered results and leased artifacts */
        }
        return nativeBudget.acquire(bytes)
    }

    private fun allocateNativePayloadLocked(size: Int): NativePayload {
        val reclamation = nativeReclamationLocked()
        return allocateReclaiming(payloadMemory, nativeBudget, size, reclamation::step)
    }

    private fun touchFunctionArtifactLocked(key: String): NativePayload? =
        functionArtifacts.remove(key)?.also { functionArtifacts[key] = it }

    /** Count actual retained Java arrays once, including results and expired
     * artifacts still owned by a job. Function payloads are native-resident and
     * are accounted by nativeBudget instead.
     */
    private fun retainedNativePayloadBytesLocked(): Long {
        val arrays = java.util.IdentityHashMap<ByteArray, Boolean>()
        var bytes = 0L
        fun include(array: ByteArray?) {
            if (array != null && arrays.put(array, true) == null) bytes += array.size.toLong()
        }
        artifacts.values.forEach { include(it) }
        sequenceOf(oracleJobs, functionJobs, supportJobs, loaderJobs).forEach { retained ->
            retained.values.forEach { job ->
                include(job.batchBytes)
                include(job.binaryOutput)
                include(job.requestBytes)
                // Legacy oracle families retain a hex string instead of raw
                // output. Budget UTF-16 storage conservatively without encoding
                // or copying it just to measure its size.
                val hex = job.result?.values?.get("output_hex") as? JString
                if (hex != null) bytes += hex.value.length.toLong() * 2
            }
        }
        return bytes
    }

    private fun nativePayloadBudgetBytes(): Long =
        minOf(WorkerConfig.maxRetainedArtifactBytes, Runtime.getRuntime().maxMemory() / 3)

    private fun reclaimForHeapLocked(additional: Long) {
        val reclamation = WorkerReclamation(
            ::reclaimableResourceCountLocked, ::reclaimTerminalNativeJobLocked)
        while ((retainedNativePayloadBytesLocked() + heapBudget.reservedBytes() + additional >
                    Runtime.getRuntime().maxMemory() / 2 ||
                retainedNativePayloadBytesLocked() + additional > nativePayloadBudgetBytes()) &&
                reclamation.step()) { /* preserve active and unrecovered jobs */ }
    }

    private fun reclaimTerminalNativeJobLocked(): Boolean =
        reclaimOldestTerminalOracleJobLocked(functionJobs, functionJobsById) ||
        reclaimOldestTerminalOracleJobLocked(oracleJobs, oracleJobsById) ||
        reclaimOldestTerminalOracleJobLocked(supportJobs, supportJobsById) ||
        reclaimOldestTerminalOracleJobLocked(loaderJobs, loaderJobsById)

    private fun oracleStatus(jobId: String): JObject = synchronized(lock) {
        val job = findOracleJobLocked(jobId)
        oracleSubmission(job)
    }

    private fun oracleResult(jobId: String): JObject = synchronized(lock) {
        val job = findOracleJobLocked(jobId)
        if (job.state == "completed" && job.result != null) job.result!!
        else jObject("status" to jString("not_ready"), "job_id" to jString(job.jobId))
    }

    private fun waitOracle(jobId: String, body: ByteArray): JObject {
        val request = parseCanonicalJson(
            body, "oracle wait request", WorkerConfig.maxRequestBytes.toInt(),
        ).exactKeys(setOf("timeout_ms"))
        val timeoutMs = request.number("timeout_ms", 1L)
        if (timeoutMs > 5L * 60L * 1000L + 5000L) {
            throw ProtocolFailure("INSUFFICIENT_LIMIT", "oracle wait deadline is invalid")
        }
        val job = synchronized(lock) { findOracleJobLocked(jobId) }
        job.completion.await(timeoutMs, TimeUnit.MILLISECONDS)
        return synchronized(lock) {
            if (job.state == "completed" && job.result != null) job.result!!
            else oracleSubmission(job)
        }
    }

    private fun cancelOracle(jobId: String, body: ByteArray): JObject = synchronized(lock) {
        val request = parseCanonicalJson(body, "oracle cancel request", WorkerConfig.maxRequestBytes.toInt())
        request.exactKeys(emptySet())
        val job = findOracleJobLocked(jobId)
        when (job.state) {
            "queued" -> {
                job.state = "cancelled"
                job.reasonCode = "CANCELLED"
                job.shortLabel = "oracle job cancelled before start"
                job.completion.countDown()
            }
            "running" -> job.cancellation.set(true)
        }
        oracleSubmission(job)
    }

    private fun functionReadiness(): JObject = jObject(
        "native_child_available" to functionCapabilities["native_child_available"],
        "job_submission_available" to functionCapabilities["job_submission_available"],
        "readiness_code" to functionCapabilities["readiness_code"],
    )

    private fun operationalCapabilities(value: JObject): JObject = synchronized(lock) {
        WorkerScheduling.capabilities(value,nativeWorkerCount)
    }

    private fun schedulingMemory(): android.app.ActivityManager.MemoryInfo {
        val manager = workerContext.getSystemService(Context.ACTIVITY_SERVICE) as android.app.ActivityManager
        return android.app.ActivityManager.MemoryInfo().also { manager.getMemoryInfo(it) }
    }

    internal fun schedulingStatus(): JObject = synchronized(lock) {
        val memory = schedulingMemory()
        val cpus = Runtime.getRuntime().availableProcessors()
        jObject(
            "schema_version" to jNumber(1),
            "worker_count" to jNumber(nativeWorkerCount.toLong()),
            "presets" to jArray(WorkerScheduling.presets.map { jNumber(it.toLong()) }),
            "cpu_count" to jNumber(cpus.toLong()),
            "available_memory_bytes" to jNumber(memory.availMem),
            "java_heap_max_bytes" to jNumber(Runtime.getRuntime().maxMemory()),
            "java_heap_used_bytes" to jNumber(Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory()),
            "retained_native_payload_bytes" to jNumber(retainedNativePayloadBytesLocked()),
            "native_payload_budget_bytes" to jNumber(nativePayloadBudgetBytes()),
            "heap_reserved_bytes" to jNumber(heapBudget.reservedBytes()),
            "native_memory_budget_bytes" to jNumber(nativeBudget.maximum),
            "native_memory_reserved_bytes" to jNumber(nativeBudget.reservedBytes()),
            "function_artifact_count" to jNumber(functionArtifacts.size.toLong()),
            "function_artifact_bytes" to jNumber(functionArtifacts.values.sumOf { it.size.toLong() }),
            "incomplete_function_uploads" to jNumber(functionUploads.size.toLong()),
            "low_memory" to jBool(memory.lowMemory),
            "max_admissible_workers" to jNumber(WorkerScheduling.maximum(memory.availMem, memory.lowMemory).toLong()),
            "cpu_count_is_advisory" to jBool(true),
            "change_requires_idle" to jBool(true),
        )
    }

    private fun configureScheduling(body: ByteArray): JObject {
        val record = parseCanonicalJson(body, "worker scheduling", 1024).exactKeys(setOf("worker_count"))
        val count = record.number("worker_count", 1L)
        if (count > 10L) throw ProtocolFailure("WORKER_COUNT_INVALID", "unsupported worker preset")
        return configureWorkerCount(count.toInt())
    }

    internal fun configureWorkerCount(count: Int): JObject = synchronized(lock) {
        val memory = schedulingMemory()
        val busy = jobs.values.any { it.state in setOf("queued", "running", "cancel_requested") } || nativeJobStatesLocked().any {
            it == "queued" || it == "running" || it == "cancel_requested"
        }
        WorkerScheduling.requireCount(count, WorkerScheduling.maximum(
            memory.availMem, memory.lowMemory), busy)
        if (count != nativeWorkerCount) {
            // Persist first; resizing idle pools cannot invalidate retained results.
            durableReplace(countFile, count.toString().toByteArray(Charsets.US_ASCII))
            resizePool(nativeScheduler as ThreadPoolExecutor, count)
            resizePool(workers as ThreadPoolExecutor, count * 2 + 4)
            nativeWorkerCount = count
        }
        schedulingStatus()
    }

    private fun resizePool(pool: ThreadPoolExecutor, count: Int) {
        if (count > pool.maximumPoolSize) {
            pool.maximumPoolSize = count
            pool.corePoolSize = count
        } else {
            pool.corePoolSize = count
            pool.maximumPoolSize = count
        }
    }

    private fun beginFunctionArtifact(body: ByteArray): JObject {
        val record = parseCanonicalJson(
            body, "function artifact begin", WorkerConfig.maxRequestBytes.toInt(),
        )
        val admissionToken = if (record.values.containsKey("admission_nonce")) {
            record.exactKeys(setOf("identity","size_bytes","admission_nonce"))
            record.string("admission_nonce",64)
        } else {
            record.exactKeys(setOf("identity","size_bytes"))
            "legacy"
        }
        val identity = record.string("identity", 64)
        val size = record.number("size_bytes", 128L).also {
            if (it > WorkerConfig.functionMaxBatchBytes) {
                throw ProtocolFailure("TRANSPORT_ARTIFACT_OVERSIZE", "function artifact exceeds its limit")
            }
        }.toInt()
        if (!identity.matches(Regex("[0-9a-f]{64}"))) {
            throw ProtocolFailure("ARTIFACT_REFERENCE_INVALID", "function artifact identity is invalid")
        }
        synchronized(lock) {
            ensureOperationalLocked()
            expireArtifactsLocked()
            val key = "function_batch:$identity"
            val present = touchFunctionArtifactLocked(key)
            if (present != null) {
                if (present.size != size) {
                    throw ProtocolFailure("ARTIFACT_IDENTITY_CONFLICT", "function artifact size differs")
                }
                artifactAdmissionLeases.acquire(key,admissionToken,ledger.wallTime())
                return jObject(
                    "state" to jString("complete"),
                    "next_offset" to jNumber(size.toLong()),
                    "size_bytes" to jNumber(size.toLong()),
                )
            }
            val existing = functionUploads[identity]
            if (existing != null) {
                if (existing.size != size) {
                    throw ProtocolFailure("ARTIFACT_IDENTITY_CONFLICT", "function upload size differs")
                }
                existing.deadlineMs = ledger.wallTime() + WorkerConfig.retainedJobLifetimeSeconds * 1000L
                artifactAdmissionLeases.acquire(key,admissionToken,ledger.wallTime())
                return jObject(
                    "state" to jString("uploading"),
                    "next_offset" to jNumber(existing.nextOffset.toLong()),
                    "size_bytes" to jNumber(size.toLong()),
                )
            }
            if (functionUploads.size >= MAX_RETAINED_JOBS * 2) {
                throw ProtocolFailure("RESOURCE_LIMIT","too many incomplete function artifacts")
            }
            // Admission precedes job submission: reclaim recovered results and
            // idle batches, never queued/running inputs. Rejection allocates nothing.
            val payload = allocateNativePayloadLocked(size)
            functionUploads[identity] = FunctionArtifactUpload(
                size, payload, 0,
                ledger.wallTime() + WorkerConfig.retainedJobLifetimeSeconds * 1000L,
            )
            artifactAdmissionLeases.acquire(key,admissionToken,ledger.wallTime())
            return jObject(
                "state" to jString("uploading"),
                "next_offset" to jNumber(0),
                "size_bytes" to jNumber(size.toLong()),
            )
        }
    }

    private fun appendFunctionArtifact(body: ByteArray): JObject {
        val record = parseCanonicalJson(
            body, "function artifact chunk", WorkerConfig.maxRequestBytes.toInt(),
        ).exactKeys(setOf("identity", "offset", "content_hex"))
        val identity = record.string("identity", 64)
        if (!identity.matches(Regex("[0-9a-f]{64}"))) {
            throw ProtocolFailure("ARTIFACT_REFERENCE_INVALID", "function artifact identity is invalid")
        }
        val offsetLong = record.number("offset", 0L)
        if (offsetLong > Int.MAX_VALUE) {
            throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "function artifact offset overflows")
        }
        val offset = offsetLong.toInt()
        val content = record.bytes("content_hex", WorkerConfig.functionArtifactChunkBytes.toInt())
        if (content.isEmpty()) {
            throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "function artifact chunk is empty")
        }
        return appendFunctionChunk(FunctionBinaryChunk(identity,offset,content,0,content.size))
    }

    private fun appendFunctionBinaryArtifact(body: ByteArray): JObject =
        appendFunctionChunk(parseFunctionBinaryChunk(body))

    private fun appendFunctionChunk(chunk: FunctionBinaryChunk): JObject {
        val identity = chunk.identity
        val offset = chunk.offset
        val content = chunk.bytes
        val contentSize = chunk.contentSize
        synchronized(lock) {
            ensureOperationalLocked()
            expireArtifactsLocked()
            val upload = functionUploads[identity]
                ?: throw ProtocolFailure("ARTIFACT_BYTES_REQUIRED", "function artifact upload was not begun")
            if (offset < 0 || offset > upload.nextOffset || contentSize > upload.size - offset) {
                throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "function artifact chunk offset is invalid")
            }
            val end = offset + contentSize
            if (offset < upload.nextOffset) {
                if (end > upload.nextOffset ||
                    !upload.payload.matches(offset, content, chunk.contentOffset, contentSize)) {
                    throw ProtocolFailure("ARTIFACT_IDENTITY_CONFLICT", "repeated function chunk differs")
                }
            } else {
                upload.payload.write(offset, content, chunk.contentOffset, contentSize)
                upload.nextOffset = end
            }
            upload.deadlineMs = ledger.wallTime() + WorkerConfig.retainedJobLifetimeSeconds * 1000L
            if (upload.nextOffset != upload.size) {
                return jObject(
                    "state" to jString("uploading"),
                    "next_offset" to jNumber(upload.nextOffset.toLong()),
                    "size_bytes" to jNumber(upload.size.toLong()),
                )
            }
            return commitFunctionUploadLocked(identity,upload)
        }
    }

    private fun copyFunctionArtifact(body: ByteArray, offset: Int = 0,
        size: Int = body.size): JObject {
        val copy = parseFunctionArtifactCopy(body,offset,size)
        synchronized(lock) {
            ensureOperationalLocked()
            expireArtifactsLocked()
            val upload = functionUploads[copy.identity]
                ?: throw ProtocolFailure("ARTIFACT_BYTES_REQUIRED", "function artifact upload was not begun")
            val base = touchFunctionArtifactLocked("function_batch:${copy.baseIdentity}")
                ?: throw ProtocolFailure("ARTIFACT_BASE_REQUIRED", "function artifact base is no longer retained")
            if (upload.nextOffset != 0 || upload.size != copy.size ||
                copy.baseOffset > base.size || copy.size - copy.prefixSize != base.size - copy.baseOffset) {
                throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "function artifact copy binding differs")
            }
            reconstructFunctionArtifact(copy,base,upload.payload)
            upload.nextOffset = upload.size
            upload.deadlineMs = ledger.wallTime() + WorkerConfig.retainedJobLifetimeSeconds * 1000L
            return commitFunctionUploadLocked(copy.identity,upload)
        }
    }

    private fun patchFunctionArtifact(body: ByteArray, offset: Int = 0,
        size: Int = body.size): JObject {
        val patch = parseFunctionArtifactPatch(body,offset,size)
        synchronized(lock) {
            ensureOperationalLocked()
            expireArtifactsLocked()
            val upload = functionUploads[patch.identity]
                ?: throw ProtocolFailure("ARTIFACT_BYTES_REQUIRED", "function artifact upload was not begun")
            val base = touchFunctionArtifactLocked("function_batch:${patch.baseIdentity}")
                ?: throw ProtocolFailure("ARTIFACT_BASE_REQUIRED", "function artifact base is no longer retained")
            if (upload.nextOffset != 0 || upload.size != patch.size)
                throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "function artifact patch binding differs")
            reconstructFunctionArtifact(patch,base,upload.payload)
            upload.nextOffset = upload.size
            upload.deadlineMs = ledger.wallTime() + WorkerConfig.retainedJobLifetimeSeconds * 1000L
            return commitFunctionUploadLocked(patch.identity,upload)
        }
    }

    private fun submitFunctionEnvelope(body: ByteArray): JObject {
        val envelope = parseFunctionSubmissionEnvelope(body)
        val record = parseCanonicalJson(envelope.request,"function submission",16384)
        val requestIdentity = record.string("request_identity",64)
        // Retry after a lost response must recover the same job even if its
        // artifact base has since expired. submitFunction checks exact bytes.
        val retained = synchronized(lock) { functionJobs.containsKey(requestIdentity) }
        if (retained) return submitFunction(envelope.request)
        if (sha256Hex(JObject(record.values - "request_identity").canonical()
                .toByteArray(Charsets.US_ASCII)) != requestIdentity)
            throw ProtocolFailure("REQUEST_IDENTITY_MISMATCH", "request identity does not match content")
        val artifact = record.obj("batch_artifact")
        val identity = artifact.string("identity",64)
        val begin = beginFunctionArtifact(jObject(
            "identity" to jString(identity), "size_bytes" to jNumber(artifact.number("size_bytes")),
            "admission_nonce" to jString(record.string("artifact_admission_nonce",64)),
        ).canonical().toByteArray(Charsets.US_ASCII))
        if (begin.string("state") != "complete") {
            if (begin.number("next_offset") != 0L || envelope.artifactSize < 8)
                throw ProtocolFailure("ARTIFACT_BYTES_REQUIRED", "function batch bytes are required")
            val magic = String(envelope.artifact,envelope.artifactOffset,8,Charsets.US_ASCII)
            val transferred = when (magic) {
                "SRPATC1\u0000" -> {
                    if (parseFunctionArtifactPatch(envelope.artifact,envelope.artifactOffset,envelope.artifactSize).identity != identity)
                        throw ProtocolFailure("ARTIFACT_IDENTITY_CONFLICT", "submission artifact differs")
                    patchFunctionArtifact(envelope.artifact,envelope.artifactOffset,envelope.artifactSize)
                }
                "SRCOPY1\u0000" -> {
                    if (parseFunctionArtifactCopy(envelope.artifact,envelope.artifactOffset,envelope.artifactSize).identity != identity)
                        throw ProtocolFailure("ARTIFACT_IDENTITY_CONFLICT", "submission artifact differs")
                    copyFunctionArtifact(envelope.artifact,envelope.artifactOffset,envelope.artifactSize)
                }
                else -> throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "submission artifact encoding is invalid")
            }
            if (transferred.string("state") != "complete")
                throw ProtocolFailure("ARTIFACT_BYTES_REQUIRED", "function batch upload is incomplete")
        }
        return submitFunction(envelope.request)
    }

    private fun releaseUnusedFunctionArtifact(body: ByteArray): JObject {
        val record = parseCanonicalJson(body,"unused function artifact release",256)
            .exactKeys(setOf("identity"))
        val identity = record.string("identity",64)
        if (!identity.matches(Regex("[0-9a-f]{64}"))) {
            throw ProtocolFailure("ARTIFACT_REFERENCE_INVALID","artifact release identity is invalid")
        }
        val key = "function_batch:$identity"
        synchronized(lock) {
            ensureOperationalLocked()
            if (functionJobs.values.any { it.artifactKey == key } || functionUploads.containsKey(identity)) {
                throw ProtocolFailure("ARTIFACT_IN_USE","cannot release a retained job or incomplete upload")
            }
            val removed = functionArtifacts.remove(key)
            removed?.release()
            artifactDeadlines.remove(key)
            artifactAdmissionLeases.forget(key)
            return jObject("state" to jString(if (removed == null) "absent" else "released"))
        }
    }

    private fun commitFunctionUploadLocked(identity: String, upload: FunctionArtifactUpload): JObject {
            try {
                requireFunctionArtifactIdentity(identity,upload.payload)
            } catch (failure: ProtocolFailure) {
                functionUploads.remove(identity)
                upload.payload.release()
                throw failure
            }
            val key = "function_batch:$identity"
            // Ownership moves from the upload to the artifact map.
            functionArtifacts.remove(key)?.release()
            functionArtifacts[key] = upload.payload
            artifactDeadlines[key] = upload.deadlineMs
            artifactAdmissionLeases.renew(key,ledger.wallTime())
            functionUploads.remove(identity)
            return jObject(
                "state" to jString("complete"),
                "next_offset" to jNumber(upload.size.toLong()),
                "size_bytes" to jNumber(upload.size.toLong()),
            )
    }

    private fun submitFunction(body: ByteArray): JObject {
        val record = parseCanonicalJson(
            body, "SR function job request", WorkerConfig.maxRequestBytes.toInt(),
        )
        val admissionToken = if (record.values.containsKey("artifact_admission_nonce")) {
            record.string("artifact_admission_nonce",64)
        } else "legacy"
        val recoveryNonce = if (record.values.containsKey("result_recovery_nonce"))
            record.string("result_recovery_nonce",64).also {
                if (it.isEmpty()) throw ProtocolFailure("RESULT_RECOVERY_BINDING","empty recovery nonce")
            } else null
        record.exactKeys(setOf(
            "schema_version", "provider_profile", "provider_identity", "capability_identity",
            "worker_session_generation", "batch_artifact", "limits", "run_label",
            "request_identity",
        ) + (if (!record.values.containsKey("artifact_admission_nonce"))
            emptySet() else setOf("artifact_admission_nonce")) +
            (if (recoveryNonce == null) emptySet() else setOf("result_recovery_nonce")))
        val requestIdentity = record.string("request_identity", 128)
        val runLabel = record.string("run_label", 64)
        if (!runLabel.matches(Regex("[A-Za-z0-9._-]+"))) {
            throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "function run label is invalid")
        }
        synchronized(lock) {
            ensureOperationalLocked()
            val existing = functionJobs[requestIdentity]
            if (existing != null) {
                if (!existing.requestBytes.contentEquals(body)) {
                    throw ProtocolFailure("REQUEST_IDENTITY_CONFLICT", "request identity has different content")
                }
                artifactAdmissionLeases.release(existing.artifactKey,admissionToken)
                return functionSubmission(existing)
            }
        }
        val identityBody = JObject(record.values - "request_identity")
        if (sha256Hex(identityBody.canonical().toByteArray(Charsets.US_ASCII)) != requestIdentity) {
            throw ProtocolFailure("REQUEST_IDENTITY_MISMATCH", "request identity does not match content")
        }
        if (record.number("schema_version") != WorkerConfig.functionAbiVersion ||
            record.string("provider_profile") != WorkerConfig.functionProviderProfile ||
            record.string("provider_identity") != capabilities.string("provider_identity") ||
            record.string("capability_identity") != functionCapabilities.string("capability_identity") ||
            record.number("worker_session_generation") != generation ||
            functionCapabilities.bool("native_child_available") != true ||
            functionCapabilities.bool("job_submission_available") != true) {
            throw ProtocolFailure("CAPABILITY_CHANGED", "function request is not bound to this worker")
        }
        val artifact = record.obj("batch_artifact").exactKeys(setOf("kind", "identity", "size_bytes"))
        if (artifact.string("kind") != "function_batch") {
            throw ProtocolFailure("ARTIFACT_REFERENCE_INVALID", "function batch artifact kind is invalid")
        }
        val artifactIdentity = artifact.string("identity", 64)
        val key = "function_batch:$artifactIdentity"
        val batch = synchronized(lock) {
            expireArtifactsLocked()
            touchFunctionArtifactLocked(key)
                ?: throw ProtocolFailure("ARTIFACT_BYTES_REQUIRED", "function batch is not present")
        }
        val functionLimits = functionCapabilities.obj("limits")
        if (batch.size.toLong() != artifact.number("size_bytes") ||
            batch.size.toLong() > functionLimits.number("max_batch_bytes")) {
            throw ProtocolFailure("TRANSPORT_ARTIFACT_OVERSIZE", "function batch exceeds its limit")
        }
        val limits = record.obj("limits").exactKeys(setOf(
            "max_batch_bytes", "max_output_bytes", "max_wall_time_ms",
        ))
        if (limits.number("max_batch_bytes") < batch.size ||
            limits.number("max_batch_bytes") > functionLimits.number("max_batch_bytes") ||
            limits.number("max_output_bytes") < 96L ||
            limits.number("max_output_bytes") > functionLimits.number("max_output_bytes") ||
            limits.number("max_wall_time_ms") < 1L ||
            limits.number("max_wall_time_ms") > functionLimits.number("max_wall_time_ms")) {
            throw ProtocolFailure("INSUFFICIENT_LIMIT", "function request limit is invalid")
        }
        synchronized(lock) {
            ensureOperationalLocked()
            val existing = functionJobs[requestIdentity]
            if (existing != null) return functionSubmission(existing)
            if (functionJobs.size >= MAX_RETAINED_JOBS &&
                !reclaimOldestTerminalOracleJobLocked(functionJobs, functionJobsById)) {
                throw ProtocolFailure("RESOURCE_LIMIT", "function job retention capacity is full")
            }
            // The input may have been evicted since validation; bind it again.
            val input = functionArtifacts[key]
                ?: throw ProtocolFailure("ARTIFACT_BYTES_REQUIRED", "function batch is not present")
            if (input !== batch && input.size != batch.size)
                throw ProtocolFailure("ARTIFACT_IDENTITY_CONFLICT", "function artifact size differs")
            // Own the input first: reservation below may evict idle batches.
            val ownedInput = input.retain()
            // The child's output and its result are native-resident. Reserve
            // the declared worst case while running; completion shrinks it to
            // the actual size. Nothing here is charged to the Java heap.
            val outputLease = try { reserveNativeLocked(limits.number("max_output_bytes")) }
                catch (failure: Throwable) { ownedInput.release(); throw failure }
            val jobId = functionJobId(generation, nextFunctionJobNumber++)
            val job = OracleJob(
                requestIdentity, jobId, body.copyOf(), key, ByteArray(0),
                limits.number("max_wall_time_ms").toInt(),
                limits.number("max_output_bytes").toInt(),
                resultRecovery = FunctionResultRecovery(recoveryNonce),
                functionInput = ownedInput,
                outputLease = outputLease,
            )
            functionJobs[requestIdentity] = job
            functionJobsById[jobId] = job
            artifactAdmissionLeases.release(key,admissionToken)
            stats.acceptedJobs.incrementAndGet()
            try { nativeScheduler.submit { runFunctionJob(job) } }
            catch (failure: java.util.concurrent.RejectedExecutionException) {
                functionJobs.remove(requestIdentity)
                functionJobsById.remove(jobId)
                releaseFunctionJobMemoryLocked(job)
                throw ProtocolFailure("RESOURCE_LIMIT", "function scheduler is unavailable")
            }
            return functionSubmission(job)
        }
    }

    private fun functionSubmission(job: OracleJob): JObject = jObject(
        "request_identity" to jString(job.requestIdentity),
        "job_id" to jString(job.jobId),
        "state" to jString(job.state),
        "reason_code" to (job.reasonCode?.let(::jString) ?: JNull),
        "short_label" to (job.shortLabel?.let(::jString) ?: JNull),
    )

    private fun runFunctionJob(job: OracleJob) {
        var block: NativePayload? = null
        val input = synchronized(lock) {
            if (job.state != "queued" || closed.get()) {
                releaseFunctionJobMemoryLocked(job)
                return
            }
            job.state = "running"
            job.functionInput
        }
        try {
            if (input == null) throw ProtocolFailure("PROTOCOL_STATE_INVALID", "function input is not retained")
            // Keep the worst-case ledger reservation while the pipe buffer
            // grows. Native execution transfers that buffer without allocating
            // maximumOutputBytes or copying another retained result.
            val lease = synchronized(lock) {
                job.outputLease ?: throw ProtocolFailure("PROTOCOL_STATE_INVALID", "function output is not reserved")
            }
            val started = System.nanoTime()
            val queueWaitMs = ((started - job.queuedAtNanos) / 1_000_000L).coerceAtLeast(0L)
            val output = Arm32Adapter.executeFunctionPayload(
                input.live(), job.maximumOutputBytes, lease, fixturePath, job.timeoutMs, job.cancellation,
            )
            block = output
            val elapsed = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(0L)
            synchronized(lock) {
                job.outputLease = null // Ownership moved to output, including its capacity charge.
                if (job.cancellation.get()) {
                    output.release()
                    job.state = "cancelled"
                    job.reasonCode = "CANCELLED"
                    job.shortLabel = "function job cancelled after child termination"
                } else {
                    job.state = "completed"
                    job.result = jObject(
                        "request_identity" to jString(job.requestIdentity),
                        "job_id" to jString(job.jobId),
                        "status" to jString("completed"),
                        "output_bytes" to jNumber(output.size.toLong()),
                        "wall_time_ms" to jNumber(elapsed),
                        "queue_wait_ms" to jNumber(queueWaitMs),
                    )
                    job.functionOutput = output
                }
                block = null
            }
        } catch (failure: ProtocolFailure) {
            synchronized(lock) {
                job.state = if (failure.reasonCode == "CANCELLED") "cancelled" else "failed"
                job.reasonCode = failure.reasonCode
                job.shortLabel = failure.shortLabel
            }
        } catch (_: Throwable) {
            synchronized(lock) {
                job.state = "failed"
                job.reasonCode = "WORKER_EXECUTION_FAILURE"
                job.shortLabel = "function child failed"
            }
        }
        synchronized(lock) {
            // Idempotent request replay needs the small request and result;
            // only the artifact map owns input after child execution ends.
            block?.release()
            job.functionInput?.release()
            job.functionInput = null
            job.outputLease?.close()
            job.outputLease = null
            job.resultRecovery.completed(System.nanoTime())
        }
        recordNativeCompletion(job)
        job.completion.countDown()
    }

    private fun acknowledgeFunction(jobId: String, body: ByteArray): JObject = synchronized(lock) {
        val record = parseCanonicalJson(body,"function result acknowledgment",1024)
            .exactKeys(setOf("request_identity","result_recovery_nonce"))
        val job = functionJobsById[jobId]
        // Already validated on the host: absence after a lost ack response is safe.
        if (job == null) return@synchronized jObject("state" to jString("absent"))
        if (record.string("request_identity",128) != job.requestIdentity)
            throw ProtocolFailure("RESULT_RECOVERY_BINDING","result request identity differs")
        job.resultRecovery.acknowledge(record.string("result_recovery_nonce",64),
            WorkerLifecycleRules.isTerminal(job.state))
        jObject("state" to jString("acknowledged"))
    }

    private fun findFunctionJobLocked(jobId: String): OracleJob =
        functionJobsById[jobId]
            ?: throw ProtocolFailure("JOB_NOT_FOUND", "function job is not retained")

    private fun functionStatus(jobId: String): JObject = synchronized(lock) {
        functionSubmission(findFunctionJobLocked(jobId))
    }

    private fun functionResult(jobId: String, binary: Boolean = false): JObject {
        val snapshot = synchronized(lock) {
            val job = findFunctionJobLocked(jobId)
            if (job.state == "completed" && job.result != null) {
                val output = job.functionOutput
                    ?: throw ProtocolFailure("RESULT_RECOVERY_BINDING", "function result is absent")
                if (!binary && output.size > WorkerConfig.functionMaxOutputBytes)
                    throw ProtocolFailure("TRANSPORT_RESPONSE_OVERSIZE", "legacy function result exceeds JSON transport bound")
                Pair(job.result!!, if (binary) null else output.retain())
            }
            else Pair(jObject("status" to jString("not_ready"), "job_id" to jString(job.jobId)), null)
        }
        if (binary || snapshot.second == null) return snapshot.first
        // Legacy JSON clients only: one bounded transient copy, streamed as hex.
        val raw = try { snapshot.second!!.toByteArray() } finally { snapshot.second!!.release() }
        return JObject(snapshot.first.values + ("output_hex" to JHexBytes(raw)))
    }

    private fun waitFunction(jobId: String, body: ByteArray, binary: Boolean = false): JObject {
        val request = parseCanonicalJson(
            body, "function wait request", WorkerConfig.maxRequestBytes.toInt(),
        ).exactKeys(setOf("timeout_ms"))
        val timeoutMs = request.number("timeout_ms", 1L)
        if (timeoutMs > 5L * 60L * 1000L + 5000L) {
            throw ProtocolFailure("INSUFFICIENT_LIMIT", "function wait deadline is invalid")
        }
        val job = synchronized(lock) { findFunctionJobLocked(jobId) }
        job.completion.await(timeoutMs, TimeUnit.MILLISECONDS)
        val completed = synchronized(lock) { job.state == "completed" && job.result != null }
        return if (completed) functionResult(jobId, binary) else synchronized(lock) { functionSubmission(job) }
    }

    private fun cancelFunction(jobId: String, body: ByteArray): JObject = synchronized(lock) {
        val request = parseCanonicalJson(
            body, "function cancel request", WorkerConfig.maxRequestBytes.toInt(),
        )
        request.exactKeys(emptySet())
        val job = findFunctionJobLocked(jobId)
        when (job.state) {
            "queued" -> {
                job.state = "cancelled"
                job.reasonCode = "CANCELLED"
                job.shortLabel = "function job cancelled before start"
                // The scheduler may not drain this entry until running children
                // finish. A queued job has no child borrowing its input.
                releaseFunctionJobMemoryLocked(job)
                job.resultRecovery.completed(System.nanoTime())
                job.completion.countDown()
            }
            "running" -> job.cancellation.set(true)
        }
        functionSubmission(job)
    }

    private fun supportReadiness(): JObject = jObject(
        "native_child_available" to supportCapabilities["native_child_available"],
        "job_submission_available" to supportCapabilities["job_submission_available"],
        "readiness_code" to supportCapabilities["readiness_code"],
    )

    private fun submitSupport(body: ByteArray): JObject {
        val record = parseCanonicalJson(
            body, "SR support job request", WorkerConfig.maxRequestBytes.toInt(),
        ).exactKeys(setOf(
            "schema_version", "provider_profile", "provider_identity", "capability_identity",
            "worker_session_generation", "batch_artifact", "limits", "run_label",
            "request_identity",
        ))
        val requestIdentity = record.string("request_identity", 128)
        val runLabel = record.string("run_label", 64)
        if (!runLabel.matches(Regex("[A-Za-z0-9._-]+"))) {
            throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "support run label is invalid")
        }
        synchronized(lock) {
            ensureOperationalLocked()
            val existing = supportJobs[requestIdentity]
            if (existing != null) {
                if (!existing.requestBytes.contentEquals(body)) {
                    throw ProtocolFailure("REQUEST_IDENTITY_CONFLICT", "request identity has different content")
                }
                return supportSubmission(existing)
            }
        }
        val identityBody = JObject(record.values - "request_identity")
        if (sha256Hex(identityBody.canonical().toByteArray(Charsets.US_ASCII)) != requestIdentity) {
            throw ProtocolFailure("REQUEST_IDENTITY_MISMATCH", "request identity does not match content")
        }
        if (record.number("schema_version") != WorkerConfig.supportAbiVersion ||
            record.string("provider_profile") != WorkerConfig.supportProviderProfile ||
            record.string("provider_identity") != capabilities.string("provider_identity") ||
            record.string("capability_identity") != supportCapabilities.string("capability_identity") ||
            record.number("worker_session_generation") != generation ||
            supportCapabilities.bool("native_child_available") != true ||
            supportCapabilities.bool("job_submission_available") != true) {
            throw ProtocolFailure("CAPABILITY_CHANGED", "support request is not bound to this worker")
        }
        val artifact = record.obj("batch_artifact").exactKeys(setOf("kind", "identity", "size_bytes"))
        if (artifact.string("kind") != "runtime_artifact") {
            throw ProtocolFailure("ARTIFACT_REFERENCE_INVALID", "support batch must be a runtime artifact")
        }
        val artifactKey = "runtime_artifact:${artifact.string("identity")}"
        val batch: ByteArray = synchronized(lock) {
            artifacts[artifactKey]?.copyOf()
                ?: throw ProtocolFailure("ARTIFACT_BYTES_REQUIRED", "support batch artifact is not present")
        }
        val supportLimits = supportCapabilities.obj("limits")
        if (batch.size.toLong() != artifact.number("size_bytes") ||
            batch.size.toLong() > supportLimits.number("max_batch_bytes")) {
            throw ProtocolFailure("TRANSPORT_ARTIFACT_OVERSIZE", "support batch exceeds its limit")
        }
        val limits = record.obj("limits").exactKeys(setOf(
            "max_batch_bytes", "max_output_bytes", "max_wall_time_ms",
        ))
        if (limits.number("max_batch_bytes") < batch.size ||
            limits.number("max_batch_bytes") > supportLimits.number("max_batch_bytes") ||
            limits.number("max_output_bytes") < 104L ||
            limits.number("max_output_bytes") > supportLimits.number("max_output_bytes") ||
            limits.number("max_wall_time_ms") < 1L ||
            limits.number("max_wall_time_ms") > supportLimits.number("max_wall_time_ms")) {
            throw ProtocolFailure("INSUFFICIENT_LIMIT", "support request limit is invalid")
        }
        synchronized(lock) {
            ensureOperationalLocked()
            val existing = supportJobs[requestIdentity]
            if (existing != null) {
                if (!existing.requestBytes.contentEquals(body)) {
                    throw ProtocolFailure("REQUEST_IDENTITY_CONFLICT", "request identity has different content")
                }
                return supportSubmission(existing)
            }
            if (supportJobs.size >= MAX_RETAINED_JOBS &&
                !reclaimOldestTerminalOracleJobLocked(supportJobs, supportJobsById)) {
                throw ProtocolFailure("RESOURCE_LIMIT", "support job retention capacity is full")
            }
            val jobId = supportJobId(generation, nextSupportJobNumber++)
            val job = OracleJob(
                requestIdentity, jobId, body.copyOf(), artifactKey, batch,
                limits.number("max_wall_time_ms").toInt(), limits.number("max_output_bytes").toInt(),
            )
            supportJobs[requestIdentity] = job
            supportJobsById[jobId] = job
            stats.acceptedJobs.incrementAndGet()
            nativeScheduler.submit { runSupportJob(job) }
            return supportSubmission(job)
        }
    }

    private fun supportSubmission(job: OracleJob): JObject = jObject(
        "request_identity" to jString(job.requestIdentity),
        "job_id" to jString(job.jobId),
        "state" to jString(job.state),
        "reason_code" to (job.reasonCode?.let(::jString) ?: JNull),
        "short_label" to (job.shortLabel?.let(::jString) ?: JNull),
    )

    private fun runSupportJob(job: OracleJob) {
        synchronized(lock) {
            if (job.state != "queued" || closed.get()) return
            job.state = "running"
        }
        try {
            val started = System.nanoTime()
            val raw = Arm32Adapter.executeSupport(
                job.batchBytes, fixturePath, job.timeoutMs, job.maximumOutputBytes, job.cancellation,
            )
            val elapsed = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(0L)
            val result = jObject(
                "request_identity" to jString(job.requestIdentity),
                "job_id" to jString(job.jobId),
                "status" to jString("completed"),
                "output_hex" to jString(raw.hex()),
                "output_bytes" to jNumber(raw.size.toLong()),
                "wall_time_ms" to jNumber(elapsed),
            )
            synchronized(lock) {
                if (job.cancellation.get()) {
                    job.state = "cancelled"
                    job.reasonCode = "CANCELLED"
                    job.shortLabel = "support job cancelled after child termination"
                } else {
                    job.state = "completed"
                    job.result = result
                }
            }
        } catch (failure: ProtocolFailure) {
            synchronized(lock) {
                job.state = if (failure.reasonCode == "CANCELLED") "cancelled" else "failed"
                job.reasonCode = failure.reasonCode
                job.shortLabel = failure.shortLabel
            }
        } catch (_: Throwable) {
            synchronized(lock) {
                job.state = "failed"
                job.reasonCode = "WORKER_EXECUTION_FAILURE"
                job.shortLabel = "support child failed"
            }
        }
        recordNativeCompletion(job)
        job.completion.countDown()
    }

    private fun findSupportJobLocked(jobId: String): OracleJob =
        supportJobsById[jobId]
            ?: throw ProtocolFailure("JOB_NOT_FOUND", "support job is not retained")

    private fun supportStatus(jobId: String): JObject = synchronized(lock) {
        supportSubmission(findSupportJobLocked(jobId))
    }

    private fun supportResult(jobId: String): JObject = synchronized(lock) {
        val job = findSupportJobLocked(jobId)
        if (job.state == "completed" && job.result != null) job.result!!
        else jObject("status" to jString("not_ready"), "job_id" to jString(job.jobId))
    }

    private fun waitSupport(jobId: String, body: ByteArray): JObject {
        val request = parseCanonicalJson(
            body, "support wait request", WorkerConfig.maxRequestBytes.toInt(),
        ).exactKeys(setOf("timeout_ms"))
        val timeoutMs = request.number("timeout_ms", 1L)
        if (timeoutMs > 5L * 60L * 1000L + 5000L) {
            throw ProtocolFailure("INSUFFICIENT_LIMIT", "support wait deadline is invalid")
        }
        val job = synchronized(lock) { findSupportJobLocked(jobId) }
        job.completion.await(timeoutMs, TimeUnit.MILLISECONDS)
        return synchronized(lock) {
            if (job.state == "completed" && job.result != null) job.result!!
            else supportSubmission(job)
        }
    }

    private fun cancelSupport(jobId: String, body: ByteArray): JObject = synchronized(lock) {
        val request = parseCanonicalJson(
            body, "support cancel request", WorkerConfig.maxRequestBytes.toInt(),
        )
        request.exactKeys(emptySet())
        val job = findSupportJobLocked(jobId)
        when (job.state) {
            "queued" -> {
                job.state = "cancelled"
                job.reasonCode = "CANCELLED"
                job.shortLabel = "support job cancelled before start"
                job.completion.countDown()
            }
            "running" -> job.cancellation.set(true)
        }
        supportSubmission(job)
    }

    private fun loaderReadiness(): JObject = jObject(
        "native_child_available" to loaderCapabilities["native_child_available"],
        "job_submission_available" to loaderCapabilities["job_submission_available"],
        "readiness_code" to loaderCapabilities["readiness_code"],
    )

    private fun submitLoader(body: ByteArray): JObject {
        val record = parseCanonicalJson(
            body, "SR loader job request", WorkerConfig.maxRequestBytes.toInt(),
        ).exactKeys(setOf(
            "schema_version", "provider_profile", "provider_identity", "capability_identity",
            "worker_session_generation", "batch_artifact", "limits", "run_label",
            "request_identity",
        ))
        val requestIdentity = record.string("request_identity", 128)
        val runLabel = record.string("run_label", 64)
        if (!runLabel.matches(Regex("[A-Za-z0-9._-]+"))) {
            throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "loader run label is invalid")
        }
        synchronized(lock) {
            ensureOperationalLocked()
            val existing = loaderJobs[requestIdentity]
            if (existing != null) {
                if (!existing.requestBytes.contentEquals(body)) {
                    throw ProtocolFailure(
                        "REQUEST_IDENTITY_CONFLICT", "request identity has different content",
                    )
                }
                return loaderSubmission(existing)
            }
        }
        val identityBody = JObject(record.values - "request_identity")
        if (sha256Hex(identityBody.canonical().toByteArray(Charsets.US_ASCII)) != requestIdentity) {
            throw ProtocolFailure(
                "REQUEST_IDENTITY_MISMATCH", "request identity does not match content",
            )
        }
        if (record.number("schema_version") != WorkerConfig.loaderAbiVersion ||
            record.string("provider_profile") != WorkerConfig.loaderProviderProfile ||
            record.string("provider_identity") != capabilities.string("provider_identity") ||
            record.string("capability_identity") != loaderCapabilities.string("capability_identity") ||
            record.number("worker_session_generation") != generation ||
            loaderCapabilities.bool("native_child_available") != true ||
            loaderCapabilities.bool("job_submission_available") != true) {
            throw ProtocolFailure("CAPABILITY_CHANGED", "loader request is not bound to this worker")
        }
        val artifact = record.obj("batch_artifact").exactKeys(
            setOf("kind", "identity", "size_bytes"),
        )
        if (artifact.string("kind") != "runtime_artifact") {
            throw ProtocolFailure(
                "ARTIFACT_REFERENCE_INVALID", "loader batch must be a runtime artifact",
            )
        }
        val artifactKey = "runtime_artifact:${artifact.string("identity")}"
        val batch: ByteArray = synchronized(lock) {
            artifacts[artifactKey]?.copyOf()
                ?: throw ProtocolFailure(
                    "ARTIFACT_BYTES_REQUIRED", "loader batch artifact is not present",
                )
        }
        val loaderLimits = loaderCapabilities.obj("limits")
        if (batch.size.toLong() != artifact.number("size_bytes") ||
            batch.size.toLong() > loaderLimits.number("max_batch_bytes")) {
            throw ProtocolFailure(
                "TRANSPORT_ARTIFACT_OVERSIZE", "loader batch exceeds its limit",
            )
        }
        val limits = record.obj("limits").exactKeys(setOf(
            "max_batch_bytes", "max_output_bytes", "max_wall_time_ms",
        ))
        if (limits.number("max_batch_bytes") < batch.size ||
            limits.number("max_batch_bytes") > loaderLimits.number("max_batch_bytes") ||
            limits.number("max_output_bytes") < 72L ||
            limits.number("max_output_bytes") > loaderLimits.number("max_output_bytes") ||
            limits.number("max_wall_time_ms") < 1L ||
            limits.number("max_wall_time_ms") > loaderLimits.number("max_wall_time_ms")) {
            throw ProtocolFailure("INSUFFICIENT_LIMIT", "loader request limit is invalid")
        }
        synchronized(lock) {
            ensureOperationalLocked()
            val existing = loaderJobs[requestIdentity]
            if (existing != null) {
                if (!existing.requestBytes.contentEquals(body)) {
                    throw ProtocolFailure(
                        "REQUEST_IDENTITY_CONFLICT", "request identity has different content",
                    )
                }
                return loaderSubmission(existing)
            }
            if (loaderJobs.size >= MAX_RETAINED_JOBS &&
                !reclaimOldestTerminalOracleJobLocked(loaderJobs, loaderJobsById)) {
                throw ProtocolFailure("RESOURCE_LIMIT", "loader job retention capacity is full")
            }
            val jobId = loaderJobId(generation, nextLoaderJobNumber++)
            val job = OracleJob(
                requestIdentity, jobId, body.copyOf(), artifactKey, batch,
                limits.number("max_wall_time_ms").toInt(),
                limits.number("max_output_bytes").toInt(),
            )
            loaderJobs[requestIdentity] = job
            loaderJobsById[jobId] = job
            stats.acceptedJobs.incrementAndGet()
            nativeScheduler.submit { runLoaderJob(job) }
            return loaderSubmission(job)
        }
    }

    private fun loaderSubmission(job: OracleJob): JObject = jObject(
        "request_identity" to jString(job.requestIdentity),
        "job_id" to jString(job.jobId),
        "state" to jString(job.state),
        "reason_code" to (job.reasonCode?.let(::jString) ?: JNull),
        "short_label" to (job.shortLabel?.let(::jString) ?: JNull),
    )

    private fun runLoaderJob(job: OracleJob) {
        synchronized(lock) {
            if (job.state != "queued" || closed.get()) return
            job.state = "running"
        }
        try {
            val started = System.nanoTime()
            val raw = Arm32Adapter.executeLoader(
                job.batchBytes, fixturePath, job.timeoutMs, job.maximumOutputBytes,
                job.cancellation,
            )
            val elapsed = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(0L)
            val result = jObject(
                "request_identity" to jString(job.requestIdentity),
                "job_id" to jString(job.jobId),
                "status" to jString("completed"),
                "output_hex" to jString(raw.hex()),
                "output_bytes" to jNumber(raw.size.toLong()),
                "wall_time_ms" to jNumber(elapsed),
            )
            synchronized(lock) {
                if (job.cancellation.get()) {
                    job.state = "cancelled"
                    job.reasonCode = "CANCELLED"
                    job.shortLabel = "loader job cancelled after child termination"
                } else {
                    job.state = "completed"
                    job.result = result
                }
            }
        } catch (failure: ProtocolFailure) {
            synchronized(lock) {
                job.state = if (failure.reasonCode == "CANCELLED") "cancelled" else "failed"
                job.reasonCode = failure.reasonCode
                job.shortLabel = failure.shortLabel
            }
        } catch (_: Throwable) {
            synchronized(lock) {
                job.state = "failed"
                job.reasonCode = "WORKER_EXECUTION_FAILURE"
                job.shortLabel = "loader child failed"
            }
        }
        recordNativeCompletion(job)
        job.completion.countDown()
    }

    private fun findLoaderJobLocked(jobId: String): OracleJob =
        loaderJobsById[jobId]
            ?: throw ProtocolFailure("JOB_NOT_FOUND", "loader job is not retained")

    private fun loaderStatus(jobId: String): JObject = synchronized(lock) {
        loaderSubmission(findLoaderJobLocked(jobId))
    }

    private fun loaderResult(jobId: String): JObject = synchronized(lock) {
        val job = findLoaderJobLocked(jobId)
        if (job.state == "completed" && job.result != null) job.result!!
        else jObject("status" to jString("not_ready"), "job_id" to jString(job.jobId))
    }

    private fun waitLoader(jobId: String, body: ByteArray): JObject {
        val request = parseCanonicalJson(
            body, "loader wait request", WorkerConfig.maxRequestBytes.toInt(),
        ).exactKeys(setOf("timeout_ms"))
        val timeoutMs = request.number("timeout_ms", 1L)
        if (timeoutMs > 5L * 60L * 1000L + 5000L) {
            throw ProtocolFailure("INSUFFICIENT_LIMIT", "loader wait deadline is invalid")
        }
        val job = synchronized(lock) { findLoaderJobLocked(jobId) }
        job.completion.await(timeoutMs, TimeUnit.MILLISECONDS)
        return synchronized(lock) {
            if (job.state == "completed" && job.result != null) job.result!!
            else loaderSubmission(job)
        }
    }

    private fun cancelLoader(jobId: String, body: ByteArray): JObject = synchronized(lock) {
        val request = parseCanonicalJson(
            body, "loader cancel request", WorkerConfig.maxRequestBytes.toInt(),
        )
        request.exactKeys(emptySet())
        val job = findLoaderJobLocked(jobId)
        when (job.state) {
            "queued" -> {
                job.state = "cancelled"
                job.reasonCode = "CANCELLED"
                job.shortLabel = "loader job cancelled before start"
                job.completion.countDown()
            }
            "running" -> job.cancellation.set(true)
        }
        loaderSubmission(job)
    }

    private fun ensureArtifact(body: ByteArray): JObject {
        val record = parseCanonicalJson(body, "artifact request", WorkerConfig.maxRequestBytes.toInt())
            .exactKeys(setOf("reference", "content_hex"))
        val reference = record.obj("reference").exactKeys(setOf("kind", "identity", "size_bytes", "content_hex"))
        val kind = reference.string("kind")
        if (kind !in setOf("source_image", "frozen_target", "runtime_artifact")) {
            throw ProtocolFailure("ARTIFACT_REFERENCE_INVALID", "artifact kind is unsupported")
        }
        val identity = reference.string("identity")
        if (identity.contains('/') || identity.contains('\\') || identity.contains("://")) {
            throw ProtocolFailure("ARTIFACT_REFERENCE_INVALID", "artifact identity is invalid")
        }
        val size = reference.number("size_bytes")
        if (size > WorkerConfig.maxArtifactBytes) {
            throw ProtocolFailure("TRANSPORT_ARTIFACT_OVERSIZE", "artifact exceeds the provider limit")
        }
        if (reference["content_hex"] != JNull) {
            throw ProtocolFailure("ARTIFACT_REFERENCE_INVALID", "artifact content must be in the request body")
        }
        val supplied = if (record["content_hex"] == JNull) null else record.bytes("content_hex", WorkerConfig.maxArtifactBytes.toInt())
        if (supplied != null && supplied.size.toLong() != size) {
            throw ProtocolFailure("ARTIFACT_OVERSIZE", "artifact bytes do not match the frozen size")
        }
        val key = "$kind:$identity"
        synchronized(lock) {
            ensureOperationalLocked()
            expireArtifactsLocked()
            val present = artifacts[key]
            if (present == null && supplied == null) {
                throw ProtocolFailure("ARTIFACT_BYTES_REQUIRED", "immutable artifact is not present")
            }
            if (present != null && supplied != null && !present.contentEquals(supplied)) {
                throw ProtocolFailure("ARTIFACT_IDENTITY_CONFLICT", "artifact identity has different bytes")
            }
            if (present == null && supplied != null) {
                if (artifacts.size >= MAX_RETAINED_JOBS * 2 ||
                    artifactBytes + supplied.size > WorkerConfig.maxRetainedArtifactBytes) {
                    throw ProtocolFailure("ARTIFACT_RETENTION_LIMIT", "artifact retention capacity is full")
                }
                artifacts[key] = supplied
                artifactBytes += supplied.size
            }
            artifactDeadlines.putIfAbsent(key, ledger.wallTime() + WorkerConfig.retainedJobLifetimeSeconds * 1000L)
        }
        return jObject(
            "status" to jString("present"),
            "kind" to jString(kind),
            "identity" to jString(identity),
        )
    }

    private fun submit(body: ByteArray): JObject {
        val record = parseCanonicalJson(body, "job request", WorkerConfig.maxRequestBytes.toInt())
            .exactKeys(setOf(
                "schema_version", "provider_profile", "provider_identity", "capability_identity",
                "side", "case_envelope", "limits", "network_access", "side_effect_classes",
                "request_identity",
            ))
        val requestIdentity = record.string("request_identity", 128)
        synchronized(lock) {
            ensureOperationalLocked()
            val existing = jobs[requestIdentity]
            if (existing != null && existing.retainedUntilMs > ledger.wallTime()) {
                if (!existing.requestBytes.contentEquals(body)) {
                    throw ProtocolFailure("REQUEST_IDENTITY_CONFLICT", "request identity has different content")
                }
                return submission(existing)
            }
            if (requestIdentity in expiredRequestIdentities) {
                throw ProtocolFailure("REQUEST_RETENTION_EXPIRED", "request retention expired")
            }
        }
        // A retained identity is a durable request-to-job lookup key. Compare
        // candidate bytes with that binding before validating a would-be new
        // identity, so altered bytes under a retained identity are reported as
        // a conflict and can never pass through admission as another job.
        val bodyRecord = JObject(record.values - "request_identity")
        if (sha256Hex(bodyRecord.canonical().toByteArray(Charsets.US_ASCII)) != requestIdentity) {
            throw ProtocolFailure("REQUEST_IDENTITY_MISMATCH", "request identity does not match canonical content")
        }
        if (record.number("schema_version") != WorkerConfig.jobSchemaVersion
            || record.string("provider_profile") != capabilities.string("provider_profile")
            || record.string("provider_identity") != capabilities.string("provider_identity")
            || record.string("capability_identity") != capabilities.string("capability_identity")
            || record.string("side") != "source"
        ) {
            throw ProtocolFailure("CAPABILITY_CHANGED", "request is not bound to this source worker")
        }
        if (record.bool("network_access") || record.array("side_effect_classes").values.isNotEmpty()) {
            throw ProtocolFailure("UNSUPPORTED_SIDE_EFFECT", "worker rejects network or side effects")
        }
        validateLimits(record.obj("limits"))
        val requestedLimits = record.obj("limits")
        if (body.size.toLong() > requestedLimits.number("max_request_bytes", 1)) {
            throw ProtocolFailure("TRANSPORT_REQUEST_OVERSIZE", "request exceeds its frozen limit")
        }
        val envelope = record.obj("case_envelope").exactKeys(setOf(
            "schema_version", "codec_label", "codec_version", "source_artifact",
            "source_region_record", "frozen_target_identity", "target_artifact",
            "target_validation_identity", "entry_id", "initial_state_record",
            "initial_projection_record", "runtime_bindings_record", "required_observations",
            "producer_side_input", "case_payload",
        ))
        if (envelope.number("schema_version") != WorkerConfig.caseSchemaVersion
            || envelope.string("codec_label") != WorkerConfig.caseCodec
            || envelope.string("codec_version") != WorkerConfig.caseCodecVersion
            || envelope.string("entry_id") != "entry"
        ) {
            throw ProtocolFailure("PROTOCOL_CASE_INVALID", "case codec or entry is unsupported")
        }
        val sourceReference = artifactReference(envelope.obj("source_artifact"))
        val targetReference = artifactReference(envelope.obj("target_artifact"))
        val requestedArtifactBytes = requestedLimits.number("max_artifact_bytes", 1)
        if (sourceReference.size > requestedArtifactBytes || targetReference.size > requestedArtifactBytes) {
            throw ProtocolFailure("TRANSPORT_ARTIFACT_OVERSIZE", "artifact exceeds the frozen request limit")
        }
        val payload = envelope.bytes("case_payload", WorkerConfig.maxRequestBytes.toInt())
        val validated = validateCase(payload, sourceReference, targetReference, envelope, requestedLimits)
        if (!executionAvailable) {
            throw ProtocolFailure("UNSUPPORTED_CASE", "installed ARM32 fixture is unavailable or invalid")
        }
        synchronized(lock) {
            ensureOperationalLocked()
            expireLocked()
            if (requestIdentity in expiredRequestIdentities) {
                throw ProtocolFailure("REQUEST_RETENTION_EXPIRED", "request retention expired")
            }
            val existing = jobs[requestIdentity]
            if (existing != null) {
                if (!existing.requestBytes.contentEquals(body)) {
                    throw ProtocolFailure("REQUEST_IDENTITY_CONFLICT", "request identity has different content")
                }
                return submission(existing)
            }
            if (jobs.size >= MAX_RETAINED_JOBS) {
                throw ProtocolFailure("RESOURCE_LIMIT", "job retention capacity is full")
            }
            if (jobs.values.sumOf { it.requestBytes.size.toLong() } + body.size > WorkerConfig.maxRetainedRequestBytes) {
                throw ProtocolFailure("RESOURCE_LIMIT", "retained request storage is full")
            }
            val jobId = "job-%08d".format(Locale.ROOT, nextJobNumber)
            nextJobNumber = Math.addExact(nextJobNumber, 1L)
            val job = Job(
                requestIdentity, jobId, body.copyOf(), "queued",
                retainedUntilMs = ledger.wallTime() +
                    requestedLimits.number("retained_job_lifetime_s", 1) * 1000L,
                restartGeneration = generation,
            )
            jobs[requestIdentity] = job
            jobsById[jobId] = job
            persistLocked()
            stats.acceptedJobs.incrementAndGet()
            scheduler.submit { runJob(job, record, validated) }
            return submission(job)
        }
    }

    private fun validateLimits(limits: JObject) {
        val names = setOf(
            "max_artifact_bytes", "max_request_bytes", "max_response_bytes", "max_memory_bytes",
            "max_instructions", "max_wall_time_ms", "max_concurrency", "retained_job_lifetime_s",
        )
        limits.exactKeys(names)
        val capabilityLimits = capabilities.obj("limits")
        for (name in names) {
            if (limits.number(name, 1) > capabilityLimits.number(name, 1)) {
                throw ProtocolFailure("INSUFFICIENT_LIMIT", "request limit exceeds capability")
            }
        }
    }

    private fun artifactReference(reference: JObject): ArtifactReference {
        reference.exactKeys(setOf("kind", "identity", "size_bytes", "content_hex"))
        val kind = reference.string("kind")
        val identity = reference.string("identity")
        if (identity.contains('/') || identity.contains('\\') || identity.contains("://")) {
            throw ProtocolFailure("ARTIFACT_REFERENCE_INVALID", "artifact identity is invalid")
        }
        val size = reference.number("size_bytes")
        if (size > WorkerConfig.maxArtifactBytes) {
            throw ProtocolFailure("TRANSPORT_ARTIFACT_OVERSIZE", "artifact exceeds the provider limit")
        }
        val inline = if (reference["content_hex"] == JNull) null else reference.bytes("content_hex", WorkerConfig.maxArtifactBytes.toInt())
        if (inline != null && inline.size.toLong() != size) {
            throw ProtocolFailure("ARTIFACT_OVERSIZE", "artifact bytes do not match the frozen size")
        }
        return ArtifactReference(kind, identity, size, inline)
    }

    private data class ArtifactReference(val kind: String, val identity: String, val size: Long, val inline: ByteArray?)

    private fun validateCase(
        payload: ByteArray, source: ArtifactReference, target: ArtifactReference,
        envelope: JObject, requestedLimits: JObject,
    ): ValidatedCase {
        val case = parseCanonicalJson(payload, "direct case", WorkerConfig.maxRequestBytes.toInt())
            .exactKeys(setOf(
                "schema_version", "kind", "source_image", "source_region", "target", "entry_id",
                "initial_state", "initial_projection", "runtime_bindings", "source_executor_identity",
            ))
        if (case.number("schema_version") != WorkerConfig.caseSchemaVersion
            || case.string("kind") != "direct_rule_execution_case"
            || case.string("source_executor_identity") != WorkerConfig.executorIdentity
            || case.string("entry_id") != "entry"
        ) {
            throw ProtocolFailure("STALE_EXECUTOR_BINDING", "case is not bound to the ARM32 source adapter")
        }
        val reproduced = mapOf(
            "source_region_record" to case["source_region"],
            "initial_state_record" to case["initial_state"],
            "initial_projection_record" to case["initial_projection"],
            "runtime_bindings_record" to case["runtime_bindings"],
        )
        for ((field, value) in reproduced) {
            if (!envelope.bytes(field, WorkerConfig.maxRequestBytes.toInt())
                    .contentEquals(value.canonical().toByteArray(Charsets.US_ASCII))) {
                throw ProtocolFailure("STALE_ARTIFACT_BINDING", "case envelope does not reproduce the frozen case")
            }
        }
        if (envelope.string("entry_id") != case.string("entry_id") ||
            envelope["producer_side_input"] != JNull ||
            case.array("runtime_bindings").values.isNotEmpty()) {
            throw ProtocolFailure("UNSUPPORTED_CASE", "entry or runtime binding is unsupported")
        }
        val required = envelope.obj("required_observations").exactKeys(setOf(
            "capability", "memory_requirements", "runtime_requirements", "fault_detail",
        ))
        val observation = required.obj("capability").exactKeys(setOf(
            "projected_components", "registers", "integer_flags", "fp_flags", "fp_state",
            "vector_state", "memory_before_after", "ordered_completed_effects", "typed_exits",
            "fault_kind_address_pc", "partial_fault_state", "restart_metadata", "runtime_effects",
        ))
        val projectedRequirements = observation.array("projected_components").values.map {
            val item = it.asObject().exactKeys(setOf("name", "classification"))
            item.string("name") to item.string("classification")
        }
        val requiredProjection = FixtureAdmissionRules.projectionNames
        if (projectedRequirements.size != requiredProjection.size ||
            projectedRequirements.map { it.first } != requiredProjection ||
            projectedRequirements.any { it.second != "architectural" } ||
            !observation.bool("registers") || !observation.bool("integer_flags") ||
            observation.bool("memory_before_after") || !observation.bool("ordered_completed_effects") ||
            !observation.bool("typed_exits") || observation.bool("restart_metadata") ||
            required.array("memory_requirements").values.isNotEmpty() ||
            required.bool("fault_detail") || required.array("runtime_requirements").values.isNotEmpty() ||
            observation.bool("fp_flags") || observation.bool("fp_state") ||
            observation.bool("vector_state") || observation.bool("fault_kind_address_pc") ||
            observation.bool("partial_fault_state") || observation.bool("runtime_effects")) {
            throw ProtocolFailure("UNSUPPORTED_CASE", "observation obligation is unsupported")
        }
        val sourceImage = case.obj("source_image").exactKeys(setOf("artifact_identity", "architecture", "regions"))
        if (sourceImage.string("architecture") != WorkerConfig.fixtureSourceArchitecture
            || sourceImage.string("artifact_identity") != source.identity
        ) {
            throw ProtocolFailure("STALE_ARTIFACT_BINDING", "source image binding is stale")
        }
        if (source.kind != "source_image") {
            throw ProtocolFailure("ARTIFACT_REFERENCE_INVALID", "source artifact kind is invalid")
        }
        if (target.kind != "frozen_target") {
            throw ProtocolFailure("ARTIFACT_REFERENCE_INVALID", "target artifact kind is invalid")
        }
        val targetRecord = case.obj("target").exactKeys(setOf(
            "source_artifact_identity", "source_region_id", "source_instruction_ids", "backend_label",
            "compatibility_labels", "target_bytes_hex", "executable_ranges", "region_mappings",
            "entries", "exits", "abi", "state_projection", "memory_requirements",
            "relocation_requirements", "runtime_requirements", "executor_identity", "artifact_identity",
            "validation_identity", "target_identity",
        ))
        val targetBytes = targetRecord.bytes("target_bytes_hex", WorkerConfig.maxArtifactBytes.toInt())
        if (targetRecord.string("source_artifact_identity") != source.identity ||
            targetRecord.string("artifact_identity") != target.identity ||
            targetRecord.string("target_identity") != envelope.string("frozen_target_identity") ||
            targetRecord.string("validation_identity") != envelope.string("target_validation_identity") ||
            targetBytes.size.toLong() != target.size ||
            targetRecord.array("runtime_requirements").values.isNotEmpty() ||
            targetRecord.array("memory_requirements").values.isNotEmpty()) {
            throw ProtocolFailure("STALE_ARTIFACT_BINDING", "target binding or obligations are unsupported")
        }
        synchronized(lock) {
            val stored = artifacts["frozen_target:${target.identity}"]
            val available = target.inline ?: stored
            if (available == null) {
                throw ProtocolFailure("ARTIFACT_BYTES_REQUIRED", "target artifact is not present")
            }
            if (!available.contentEquals(targetBytes) ||
                (stored != null && target.inline != null && !stored.contentEquals(target.inline))) {
                throw ProtocolFailure("STALE_ARTIFACT_BINDING", "target bytes do not reproduce the frozen case")
            }
        }
        val sourceBytes = source.inline ?: synchronized(lock) { artifacts["source_image:${source.identity}"] }
        if (sourceBytes == null || sourceBytes.size.toLong() != source.size ||
            sourceBytes.contentEquals(sourceImage.canonical().toByteArray(Charsets.US_ASCII)).not()) {
            throw ProtocolFailure("STALE_ARTIFACT_BINDING", "source image artifact bytes do not reproduce the case")
        }
        val regions = sourceImage.array("regions").values.map { it.asObject().exactKeys(setOf(
            "name", "start", "data_hex", "permissions", "memory_size",
        )) }
        val text = regions.singleOrNull { it.string("name") == WorkerConfig.fixtureSourceRegionName }
            ?: throw ProtocolFailure("UNSUPPORTED_CASE", "source fixture needs one text region")
        if (regions.size != 1
            || text.number("start") != 0L
            || text.string("data_hex") != WorkerConfig.fixtureSourceBytesHex
            || text.number("memory_size", 1) != 8L
            || text.array("permissions").values.map { it.asString() }.toSet() != setOf("read", "execute")
        ) {
            throw ProtocolFailure("UNSUPPORTED_CASE", "source bytes or mapping do not match the frozen fixture")
        }
        val region = case.obj("source_region").exactKeys(setOf("translation_region", "instructions"))
        val translation = region.obj("translation_region").exactKeys(setOf(
            "region_id", "kind", "instruction_ids", "start_offset", "end_offset",
            "entry_state", "exit_state", "safe_boundary_evidence",
        ))
        val instructions = region.array("instructions").values.map {
            it.asObject().exactKeys(setOf("instruction_id", "start", "end", "alignment", "isa_mode"))
        }
        val instructionIds = instructions.map { it.string("instruction_id") }
        if (instructions.size != 2 || instructionIds.toSet().size != 2 ||
            instructions.withIndex().any { (index, instruction) ->
                instruction.number("start") != index * 4L || instruction.number("end") != (index + 1L) * 4L ||
                    instruction.number("alignment") != 4L || instruction.string("isa_mode") != "arm"
            } || translation.string("kind") != "full_function" ||
            translation.array("instruction_ids").values.map { it.asString() } != instructionIds ||
            translation.number("start_offset") != 0L || translation.number("end_offset", 1) != 8L ||
            translation.array("safe_boundary_evidence").values.map { it.asString() }.let {
                it.isEmpty() || it.size != it.toSet().size
            }
        ) {
            throw ProtocolFailure("UNSUPPORTED_MODE", "only little-endian ARM mode is admitted")
        }
        if (targetRecord.string("source_region_id") != translation.string("region_id") ||
            targetRecord.array("source_instruction_ids").values.map { it.asString() } != instructionIds) {
            throw ProtocolFailure("STALE_ARTIFACT_BINDING", "source region and target instruction binding disagree")
        }
        val targetAbi = targetRecord.obj("abi").exactKeys(setOf(
            "name", "stack_alignment", "entry_state", "exit_state",
        ))
        FixtureAdmissionRules.validateTargetAbi(
            targetAbi.string("name"), targetAbi.number("stack_alignment", 1),
            targetAbi.string("entry_state"), targetAbi.string("exit_state"),
        )
        val projectionItems = targetRecord.array("state_projection").values.map {
            it.asObject().exactKeys(setOf("name", "classification"))
        }
        val projection = projectionItems.map { it.string("name") }
        if (projection != requiredProjection ||
            projectionItems.any { it.string("classification") != "architectural" }) {
            throw ProtocolFailure("MISSING_OBSERVATION", "case does not declare the complete raw observation")
        }
        val state = case.obj("initial_state").exactKeys(setOf(
            "registers", "nzcv", "stack_pointer", "stack_bytes", "memory_regions", "instruction_limit", "recipe_label",
        ))
        val executionMode = WorkerQualificationRules.executionMode(
            state.string("recipe_label"), qualificationExecutionEnabled,
        )
        val registers = state.array("registers").values.map { it.asNumber() }.toLongArray()
        if (registers.size != 13 || registers.any { it !in 0..0xffffffffL }) {
            throw ProtocolFailure("PROTOCOL_STATE_INVALID", "ARM32 register state is invalid")
        }
        val stack = state.bytes("stack_bytes", WorkerConfig.maxMemoryBytes.toInt())
        if (stack.size.toLong() != WorkerConfig.maxMemoryBytes) {
            throw ProtocolFailure("UNSUPPORTED_CASE", "fixture stack must cover one logical 4-KB page")
        }
        if (stack.size.toLong() > requestedLimits.number("max_memory_bytes", 1)) {
            throw ProtocolFailure("RESOURCE_LIMIT", "stack state exceeds requested memory limit")
        }
        if (state.array("memory_regions").values.isNotEmpty()) {
            throw ProtocolFailure("UNSUPPORTED_CASE", "named data regions need a separately frozen adapter map")
        }
        val instructionLimit = state.number("instruction_limit", 1)
        val stackPointer = state.number("stack_pointer", 1)
        if (instructionLimit < 2L || instructionLimit > requestedLimits.number("max_instructions", 1) ||
            instructionLimit > WorkerConfig.maxInstructions || stackPointer > 0xffffffffL) {
            throw ProtocolFailure("RESOURCE_LIMIT", "initial state exceeds requested ARM32 limits")
        }
        if (stackPointer < WorkerConfig.maxMemoryBytes || (stackPointer and 0xfffL) != 0L) {
            throw ProtocolFailure("PROTOCOL_STATE_INVALID", "logical stack range is not 4-KB aligned")
        }
        val stackStart = stackPointer - WorkerConfig.maxMemoryBytes
        val reserved = listOf(
            WorkerConfig.sourceCodeBase to WorkerConfig.sourceCodeBase + 4096L,
            0x200000L to 0x201000L,
            WorkerConfig.sourceSentinel to WorkerConfig.sourceSentinel + 4096L,
            0x310000L to 0x311000L,
        )
        if (reserved.any { stackStart < it.second && it.first < stackPointer }) {
            throw ProtocolFailure("UNSUPPORTED_CASE", "logical stack overlaps a fixed execution mapping")
        }
        val initialProjection = case.obj("initial_projection").exactKeys(setOf("components"))
        val initialComponents = initialProjection.array("components").values.map {
            it.asObject().exactKeys(setOf("name", "classification", "value"))
        }
        val emptyTuple = jObject("kind" to jString("tuple"), "items" to jArray(emptyList()))
        val entryTuple = jObject(
            "kind" to jString("tuple"),
            "items" to jArray(listOf(jString("entry"), jString(case.string("entry_id")))),
        )
        val expectedInitialValues: List<JValue> = registers.map { jNumber(it) } + listOf(
            jNumber(state.number("nzcv", 0)), jNumber(0), jBool(true), emptyTuple, emptyTuple, entryTuple,
        )
        val initialProjectionMatches = initialComponents.size == requiredProjection.size &&
            initialComponents.map { it.string("name") } == requiredProjection &&
            initialComponents.all { it.string("classification") == "architectural" } &&
            initialComponents.map { it["value"] } == expectedInitialValues
        if (!initialProjectionMatches) {
            throw ProtocolFailure("PROTOCOL_STATE_INVALID", "initial projection disagrees with admitted state")
        }
        FixtureAdmissionRules.validate(
            FixtureSourceShape(
                case.string("source_executor_identity"), case.string("entry_id"),
                sourceImage.string("artifact_identity"), sourceImage.string("architecture"),
                text.string("name"), text.number("start"),
                text.string("data_hex"), text.number("memory_size", 1),
                text.array("permissions").values.map { it.asString() }.toSet(),
                translation.string("region_id"), translation.string("kind"),
                translation.number("start_offset"),
                translation.number("end_offset", 1),
                translation.string("entry_state"), translation.string("exit_state"), instructionIds,
                translation.array("instruction_ids").values.map { it.asString() },
                instructions.map {
                    FixtureInstructionShape(
                        it.number("start"), it.number("end"), it.number("alignment"), it.string("isa_mode"),
                    )
                },
                translation.array("safe_boundary_evidence").values.map { it.asString() },
                targetRecord.string("source_region_id") == translation.string("region_id") &&
                    targetRecord.array("source_instruction_ids").values.map { it.asString() } == instructionIds,
            ),
            FixtureObservationShape(
                projectedRequirements,
                projectionItems.map { it.string("name") to it.string("classification") },
                observation.bool("registers"), observation.bool("integer_flags"),
                observation.bool("fp_flags"), observation.bool("fp_state"),
                observation.bool("vector_state"), observation.bool("memory_before_after"),
                observation.bool("ordered_completed_effects"), observation.bool("typed_exits"),
                observation.bool("fault_kind_address_pc"), observation.bool("partial_fault_state"),
                observation.bool("restart_metadata"), observation.bool("runtime_effects"),
                required.array("memory_requirements").values.size,
                required.array("runtime_requirements").values.size, required.bool("fault_detail"),
            ),
            FixtureStateShape(
                registers.size, registers.all { it in 0..0xffffffffL }, state.number("nzcv", 0),
                stackPointer, stack.size.toLong(), state.array("memory_regions").values.size,
                instructionLimit, requestedLimits.number("max_memory_bytes", 1),
                requestedLimits.number("max_instructions", 1), initialProjectionMatches,
            ),
        )
        val timeoutMs = requestedLimits.number("max_wall_time_ms", 1)
            .coerceAtMost(WorkerConfig.maxWallTimeMs).toInt()
        val maxResponseBytes = requestedLimits.number("max_response_bytes", 1)
            .coerceAtMost(WorkerConfig.maxResponseBytes).toInt()
        return ValidatedCase(
            InitialState(
                registers,
                state.number("nzcv", 0).also { if (it > 15) throw ProtocolFailure("PROTOCOL_STATE_INVALID", "NZCV is invalid") },
                stackPointer,
                stack,
                instructionLimit,
            ),
            sourceImage,
            source.identity,
            target.identity,
            timeoutMs,
            maxResponseBytes,
            executionMode,
        )
    }

    private fun runJob(job: Job, request: JObject, validated: ValidatedCase) {
        synchronized(lock) {
            ensureOperationalLocked()
            if (job.state != "queued") return
            job.state = WorkerLifecycleRules.start(job.state)
            persistLocked()
        }
        val started = System.nanoTime()
        try {
            val input = Arm32Adapter.encodeInput(validated.initialState)
            val raw = Arm32Adapter.execute(
                input,
                fixturePath,
                validated.timeoutMs,
                job.cancellation,
                validated.executionMode,
            )
            val rawRecord = parseCanonicalJson(raw, "raw observation", WorkerConfig.maxResponseBytes.toInt())
            val elapsed = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(0L)
            if (elapsed > validated.timeoutMs.toLong()) {
                throw ProtocolFailure("EXECUTION_TIMEOUT", "job exceeded its frozen wall-time limit")
            }
            val result = buildResult(job, request, validated, rawRecord, elapsed)
            synchronized(lock) {
                ensureOperationalLocked()
                val terminalState = WorkerLifecycleRules.complete(job.state)
                if (terminalState == "cancelled") {
                    job.state = terminalState
                    stats.cancelledJobs.incrementAndGet()
                    job.reasonCode = "CANCELLED"
                    job.shortLabel = "job cancelled after child termination"
                    job.result = null
                } else {
                    job.state = terminalState
                    stats.completedJobs.incrementAndGet()
                    job.reasonCode = null
                    job.shortLabel = null
                    job.result = result
                }
                persistLocked()
            }
        } catch (failure: ProtocolFailure) {
            failJob(job, failure.reasonCode, failure.shortLabel)
        } catch (_: Throwable) {
            failJob(job, "WORKER_EXECUTION_FAILURE", "native child failed")
        }
    }

    private fun buildResult(job: Job, request: JObject, validated: ValidatedCase, raw: JObject, elapsedMs: Long): JObject {
        val envelope = request.obj("case_envelope")
        val rawBytes = raw.canonical().toByteArray(Charsets.US_ASCII)
        val manifest = WorkerConfig.engineManifest(capabilities)
        fun record(responseBytes: Long) = jObject(
                "schema_version" to jNumber(WorkerConfig.resultSchemaVersion),
                "request_identity" to jString(job.requestIdentity),
                "job_id" to jString(job.jobId),
                "provider_identity" to capabilities["provider_identity"],
                "capability_identity" to capabilities["capability_identity"],
                "side" to jString("source"),
                "case_codec" to envelope["codec_label"],
                "case_codec_version" to envelope["codec_version"],
                "source_artifact_identity" to jString(validated.sourceArtifactIdentity),
                "frozen_target_identity" to envelope["frozen_target_identity"],
                "target_artifact_identity" to jString(validated.targetArtifactIdentity),
                "target_validation_identity" to envelope["target_validation_identity"],
                "terminal_outcome" to jString("returned"),
                "actual_engine_manifest_hex" to jString(manifest.hex()),
                "raw_observation_hex" to jString(rawBytes.hex()),
                "instruction_count" to (raw["instruction_count"] ?: jNumber(0)),
                "wall_time_ms" to jNumber(elapsedMs),
                "peak_memory_bytes" to jNumber(validated.initialState.stackBytes.size.toLong()),
                "response_bytes" to jNumber(responseBytes),
                "reason_code" to JNull,
                "short_label" to JNull,
            )
        var result = record(0)
        repeat(3) {
            val encodedSize = result.canonical().toByteArray(Charsets.US_ASCII).size.toLong()
            result = record(encodedSize)
        }
        val resultSize = result.canonical().toByteArray(Charsets.US_ASCII).size
        if (resultSize > validated.maxResponseBytes || result.number("response_bytes") != resultSize.toLong()) {
            throw ProtocolFailure("TRANSPORT_RESPONSE_OVERSIZE", "worker result exceeds the frozen limit")
        }
        return result
    }

    private fun failJob(job: Job, reason: String, label: String) {
        synchronized(lock) {
            if (storageFailed || closed.get()) return
            val nextState = WorkerLifecycleRules.fail(job.state, reason)
            if (nextState == job.state) return
            val cancelled = nextState == "cancelled"
            job.state = nextState
            job.reasonCode = if (cancelled) "CANCELLED" else reason
            job.shortLabel = if (cancelled) "job cancelled after child termination" else label
            job.result = null
            persistLocked()
            if (cancelled) stats.cancelledJobs.incrementAndGet() else stats.failedJobs.incrementAndGet()
        }
    }

    private fun status(jobId: String): JObject = synchronized(lock) {
        val job = findJobLocked(jobId)
        lifecycle(job)
    }

    private fun result(jobId: String): JObject = synchronized(lock) {
        val job = findJobLocked(jobId)
        if (!WorkerLifecycleRules.canPublishResult(job.state, job.result != null)) {
            jObject("status" to jString("not_ready"))
        } else {
            job.result!!
        }
    }

    private fun cancel(jobId: String, body: ByteArray): JObject = synchronized(lock) {
        val request = parseCanonicalJson(body, "cancel request", WorkerConfig.maxRequestBytes.toInt())
        request.exactKeys(emptySet())
        val job = findJobLocked(jobId)
        val previousState = job.state
        val nextState = WorkerLifecycleRules.cancel(previousState)
        val runningCancellation = previousState == "running" && nextState == "cancel_requested"
        if (nextState != previousState) {
            job.state = nextState
            if (nextState == "cancelled") {
                job.reasonCode = "CANCELLED"
                job.shortLabel = "job cancelled before execution"
            }
            persistLocked()
        }
        if (runningCancellation) job.cancellation.set(true)
        if (previousState != "cancelled" && job.state == "cancelled") stats.cancelledJobs.incrementAndGet()
        lifecycle(job)
    }

    private fun submission(job: Job): JObject = jObject(
        "job_id" to jString(job.jobId),
        "lifecycle" to lifecycle(job),
    )

    private fun lifecycle(job: Job): JObject = jObject(
        "schema_version" to jNumber(WorkerConfig.lifecycleSchemaVersion),
        "request_identity" to jString(job.requestIdentity),
        "job_id" to jString(job.jobId),
        "state" to jString(job.state),
        "reason_code" to (job.reasonCode?.let(::jString) ?: JNull),
        "short_label" to (job.shortLabel?.let(::jString) ?: JNull),
        "restart_generation" to jNumber(job.restartGeneration),
    )

    private fun findJobLocked(jobId: String): Job {
        val job = jobsById[jobId] ?: throw ProtocolFailure("REQUEST_NOT_FOUND", "job is not retained")
        if (job.retainedUntilMs <= ledger.wallTime()) {
            throw ProtocolFailure("REQUEST_RETENTION_EXPIRED", "job retention expired")
        }
        return job
    }

    private fun expireLocked() {
        val now = ledger.wallTime()
        val expired = jobs.values.filter { it.retainedUntilMs <= now }
        if (expired.isEmpty()) return
        val merged = try {
            LedgerRetentionRules.mergeExpired(
                expiredRequestIdentities,
                expired.map { it.requestIdentity },
                WorkerConfig.maxExpiredRequestIdentities,
            )
        } catch (_: IllegalStateException) {
            throw ProtocolFailure(
                "WORKER_STORE_UNAVAILABLE", "expired request retention capacity is exhausted",
            )
        }
        expiredRequestIdentities.clear()
        expiredRequestIdentities.addAll(merged)
        expired.forEach { jobs.remove(it.requestIdentity); jobsById.remove(it.jobId) }
    }

    private fun expireArtifactsLocked() {
        val now = ledger.wallTime()
        val expired = artifactDeadlines.filter { (key,deadline) ->
            deadline <= now && !artifactAdmissionLeases.protects(key,now)
        }.keys.toList()
        expired.forEach { key ->
            artifactBytes -= artifacts.remove(key)?.size ?: 0
            // A queued/running job keeps its own reference to the bytes.
            functionArtifacts.remove(key)?.release()
            artifactDeadlines.remove(key)
            artifactAdmissionLeases.forget(key)
        }
        functionUploads.filterValues { it.deadlineMs <= now }.keys.toList().forEach {
            functionUploads.remove(it)?.payload?.release()
        }
    }

    private fun ensureOperationalLocked() {
        if (storageFailed || closed.get()) {
            throw ProtocolFailure("WORKER_STORE_UNAVAILABLE", "worker ledger is unavailable")
        }
        try {
            ledger.wallTime()
        } catch (_: Exception) {
            storageFailed = true
            jobs.values.forEach { it.cancellation.set(true) }
            oracleJobs.values.forEach { it.cancellation.set(true) }
            functionJobs.values.forEach { it.cancellation.set(true) }
            throw ProtocolFailure("WORKER_STORE_UNAVAILABLE", "worker retention clock is unavailable")
        }
    }

    private fun persistLocked() {
        ensureOperationalLocked()
        try {
            ledger.save(generation, nextJobNumber, jobs.values, expiredRequestIdentities)
        } catch (_: Exception) {
            storageFailed = true
            jobs.values.forEach { it.cancellation.set(true) }
            throw ProtocolFailure("WORKER_STORE_UNAVAILABLE", "worker ledger commit failed")
        }
    }
}

private fun selectNetworkBinding(filesDir: File): NetworkBinding {
    val interfaceFile = File(filesDir, "network-interface")
    if (!interfaceFile.isFile) {
        return NetworkBinding(
            "loopback",
            InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)) as Inet4Address,
        )
    }
    val name = interfaceFile.readText(Charsets.US_ASCII).trim()
    if (name.isEmpty() || name.length > 64 || !name.matches(Regex("[A-Za-z0-9_.-]+"))) {
        throw IllegalStateException("configured network interface name is invalid")
    }
    val networkInterface = NetworkInterface.getByName(name)
        ?: throw IllegalStateException("configured network interface is unavailable")
    if (!networkInterface.isUp || networkInterface.isLoopback || networkInterface.isVirtual) {
        throw IllegalStateException("configured network interface is not a tethered interface")
    }
    val privateAddresses = privateIpv4Addresses(networkInterface)
    if (privateAddresses.size != 1) {
        throw IllegalStateException("tethered interface must have exactly one private IPv4 address")
    }
    return NetworkBinding(name, privateAddresses.single())
}

internal fun availableNetworkInterfaceChoices(): List<NetworkInterfaceChoice> {
    val choices = mutableListOf(
        NetworkInterfaceChoice(null, "127.0.0.1", "Loopback only (127.0.0.1)"),
    )
    val interfaces = NetworkInterface.getNetworkInterfaces()?.asSequence().orEmpty()
    interfaces
        .filter { it.isUp && !it.isLoopback && !it.isVirtual }
        .map { networkInterface -> networkInterface to privateIpv4Addresses(networkInterface) }
        .filter { (_, addresses) -> addresses.size == 1 }
        .sortedBy { (networkInterface, _) -> networkInterface.name }
        .forEach { (networkInterface, addresses) ->
            choices += NetworkInterfaceChoice(
                networkInterface.name,
                addresses.single().hostAddress ?: "private IPv4",
                "${networkInterface.name} (${addresses.single().hostAddress})",
            )
        }
    return choices
}

internal fun selectedNetworkInterface(filesDir: File): String? {
    val file = File(filesDir, "network-interface")
    return if (file.isFile) file.readText(Charsets.US_ASCII).trim().ifEmpty { null } else null
}

private fun privateIpv4Addresses(networkInterface: NetworkInterface): List<Inet4Address> {
    val addresses = networkInterface.inetAddresses.asSequence().filterIsInstance<Inet4Address>().toList()
    return if (addresses.any { !isPrivateIpv4(it) }) emptyList() else addresses
}

private fun isPrivateIpv4(address: Inet4Address): Boolean {
    val bytes = address.address.map { it.toInt() and 0xff }
    val first = bytes[0]
    val second = bytes[1]
    return first == 10 ||
        (first == 172 && second in 16..31) ||
        (first == 192 && second == 168) ||
        (first == 169 && second == 254) ||
        (first == 100 && second in 64..127)
}

private data class HttpRequest(val method: String, val path: String, val headers: Map<String, String>, val body: ByteArray)

private fun readHttpRequest(input: BufferedInputStream, authToken: String,
    admit: (Long) -> Unit): HttpRequest {
    val headerBytes = java.io.ByteArrayOutputStream()
    var matched = 0
    var complete = false
    while (headerBytes.size() < MAX_HEADER_BYTES) {
        val next = input.read()
        if (next < 0) throw ProtocolFailure("TRANSPORT_TRUNCATED", "request headers are truncated")
        headerBytes.write(next)
        matched = when {
            matched == 0 && next == '\r'.code -> 1
            matched == 1 && next == '\n'.code -> 2
            matched == 2 && next == '\r'.code -> 3
            matched == 3 && next == '\n'.code -> {
                complete = true
                4
            }
            else -> 0
        }
        if (complete) break
    }
    if (!complete) throw ProtocolFailure("TRANSPORT_REQUEST_OVERSIZE", "HTTP headers exceed the worker limit")
    val lines = headerBytes.toByteArray().toString(Charsets.US_ASCII).removeSuffix("\r\n\r\n").split("\r\n")
    if (lines.isEmpty()) throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "request line is missing")
    val requestLine = lines.first().split(' ')
    if (requestLine.size != 3 || requestLine[2] != "HTTP/1.1") throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "HTTP request line is invalid")
    val headers = linkedMapOf<String, String>()
    for (line in lines.drop(1)) {
        val separator = line.indexOf(':')
        if (separator <= 0) throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "HTTP header is invalid")
        val name = line.substring(0, separator).lowercase()
        if (headers.containsKey(name)) throw ProtocolFailure("PROTOCOL_DUPLICATE_FIELD", "HTTP header is duplicated")
        headers[name] = line.substring(separator + 1).trim()
    }
    if (headers["authorization"] != "Bearer $authToken") {
        throw ProtocolFailure("TRANSPORT_AUTHENTICATION_FAILED", "authentication failed")
    }
    if (headers.containsKey("transfer-encoding") || headers.containsKey("expect")) {
        throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "unsupported HTTP framing")
    }
    val length = headers["content-length"]?.toLongOrNull()
        ?: if (requestLine[0] == "GET") 0L else throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "content length is required")
    if (length < 0L || length > WorkerConfig.maxRequestBytes) throw ProtocolFailure("TRANSPORT_REQUEST_OVERSIZE", "request exceeds the worker limit")
    // Authenticate and validate framing before reserving or allocating bytes.
    admit(requestAdmissionBytes(requestLine[0], requestLine[1], length))
    val body = ByteArray(length.toInt())
    var read = 0
    while (read < body.size) {
        val count = input.read(body, read, body.size - read)
        if (count < 0) throw ProtocolFailure("TRANSPORT_TRUNCATED", "request body is truncated")
        read += count
    }
    if (requestLine[0] == "GET" && body.isNotEmpty()) throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "GET request has a body")
    return HttpRequest(requestLine[0], requestLine[1], headers, body)
}

/** Heap held while one request is read and handled. Responses stream from
 * retained results (writeResponse), so a blocked wait holds only its body and
 * fixed framing, never a response-sized copy.
 */
internal fun requestAdmissionBytes(method: String, path: String, length: Long): Long {
    val binaryInput = method == "POST" && path in setOf(
        "/v1/sr-function/artifacts/chunk-binary", "/v1/sr-function/artifacts/copy",
        "/v1/sr-function/artifacts/patch", "/v1/sr-function/submissions")
    return (if (binaryInput) length else length * 6L) + 65536L
}

private fun writeResponse(socket: Socket, status: Int, value: JObject, keepAlive: Boolean = false) {
    // Count, then stream: materializing the text and its bytes would cost
    // several response-sized heap arrays for every concurrent result.
    val length = value.canonicalLength()
    if (length > WorkerConfig.maxResponseBytes) throw ProtocolFailure("TRANSPORT_RESPONSE_OVERSIZE", "response exceeds the worker limit")
    val phrase = when (status) { 200 -> "OK"; 400 -> "Bad Request"; 401 -> "Unauthorized"; 404 -> "Not Found"; 409 -> "Conflict"; 413 -> "Payload Too Large"; else -> "Error" }
    val output = BufferedOutputStream(socket.getOutputStream())
    val connection = if (keepAlive) "keep-alive" else "close"
    output.write("HTTP/1.1 $status $phrase\r\nContent-Type: application/json\r\nContent-Length: $length\r\nConnection: $connection\r\n\r\n".toByteArray(Charsets.US_ASCII))
    val body = CanonicalStreamWriter(output)
    value.writeCanonical(body)
    body.flush()
    check(body.count == length) { "response changed while streaming" }
    output.flush()
}

private const val FUNCTION_RESPONSE_CHUNK_BYTES = 64 * 1024

private fun writeFunctionBinaryResponse(socket: Socket, metadata: JObject, raw: NativePayload, keepAlive: Boolean) {
    val output = BufferedOutputStream(socket.getOutputStream(), FUNCTION_RESPONSE_CHUNK_BYTES)
    output.write(functionBinaryHeaders(metadata,raw.size,keepAlive))
    raw.writeTo(output, ByteArray(FUNCTION_RESPONSE_CHUNK_BYTES))
    output.flush()
}

internal fun functionBinaryHeaders(metadata: JObject, byteCount: Int, keepAlive: Boolean): ByteArray {
    if (byteCount < 96 || byteCount > 64 * 1024 * 1024 ||
        metadata.number("output_bytes") != byteCount.toLong() ||
        metadata.string("status") != "completed" ||
        !metadata.string("request_identity").matches(Regex("[0-9a-f]{64}")) ||
        !metadata.string("job_id").matches(Regex(FUNCTION_JOB_ID.pattern)) ||
        metadata.number("wall_time_ms") < 0L || metadata.number("queue_wait_ms") < 0L)
        throw ProtocolFailure("RESULT_RECOVERY_BINDING", "binary result binding differs")
    val connection = if (keepAlive) "keep-alive" else "close"
    val headers = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n" +
        "Content-Length: $byteCount\r\nConnection: $connection\r\n" +
        "X-Armport-Request-Identity: ${metadata.string("request_identity")}\r\n" +
        "X-Armport-Job-Id: ${metadata.string("job_id")}\r\n" +
        "X-Armport-Wall-Time-Ms: ${metadata.number("wall_time_ms")}\r\n" +
        "X-Armport-Queue-Wait-Ms: ${metadata.number("queue_wait_ms")}\r\n\r\n"
    return headers.toByteArray(Charsets.US_ASCII)
}

private fun httpStatus(reason: String): Int = when {
    reason == "TRANSPORT_AUTHENTICATION_FAILED" -> 401
    reason == "REQUEST_NOT_FOUND" || reason == "REQUEST_RETENTION_EXPIRED" -> 404
    reason == "REQUEST_IDENTITY_CONFLICT" || reason == "CAPABILITY_CHANGED" || reason == "STALE_PROVIDER_PROFILE" || reason == "ARTIFACT_IDENTITY_CONFLICT" -> 409
    reason.contains("OVERSIZE") -> 413
    reason == "WORKER_STORE_UNAVAILABLE" -> 503
    else -> 400
}
