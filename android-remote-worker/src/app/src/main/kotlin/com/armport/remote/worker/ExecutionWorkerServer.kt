package com.armport.remote.worker

import android.content.Context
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
    private val workerSession = WorkerSessionStore(context.filesDir)
    private val lock = Any()
    private val running = AtomicBoolean(false)
    // Four blocking /wait calls must not consume every control thread: leave
    // an equal reserve for cancellation, readiness, and recovery requests.
    private val workers: ExecutorService = ThreadPoolExecutor(
        nativeWorkerCount * 2 + 4,
        nativeWorkerCount * 2 + 4,
        0L, TimeUnit.MILLISECONDS, ArrayBlockingQueue<Runnable>(32),
    )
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
    private val sessionReleased = AtomicBoolean(false)
    private var acceptThread: Thread? = null
    private var storageFailed = false
    private val oracleJobs = linkedMapOf<String, OracleJob>()
    private val oracleJobsById = linkedMapOf<String, OracleJob>()
    private val functionJobs = linkedMapOf<String, OracleJob>()
    private val functionJobsById = linkedMapOf<String, OracleJob>()
    private val supportJobs = linkedMapOf<String, OracleJob>()
    private val supportJobsById = linkedMapOf<String, OracleJob>()
    private val loaderJobs = linkedMapOf<String, OracleJob>()
    private val loaderJobsById = linkedMapOf<String, OracleJob>()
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
    init {
        try {
        require(authToken.isNotEmpty()) { "worker authentication is required" }
        generation = workerSession.startNextGeneration()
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
        capabilities = WorkerConfig.capabilities(pageSize, processArchitecture, engineBuild)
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
        binding = selectNetworkBinding(context.filesDir)
        stats = WorkerStats(binding.interfaceName, binding.address.hostAddress ?: "127.0.0.1")
        // Construct an IPv4 socket explicitly. An IPv6 address on the selected
        // Android interface never becomes a listener.
        serverSocket = ServerSocket(LISTEN_PORT, 32, binding.address)
        } catch (failure: Throwable) {
            referenceController.close()
            workers.shutdownNow()
            nativeScheduler.shutdownNow()
            deadlines.shutdownNow()
            workerSession.close()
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
            queuedJobs = nativeJobStatesLocked().count { it == "queued" },
            runningJobs = nativeJobStatesLocked().count { it == "running" || it == "cancel_requested" },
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
        !closed.get() && !storageFailed && runCatching { workerSession.wallTime() }.isSuccess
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
        if (sessionReleased.get()) return
        closed.set(true)
        running.set(false)
        runCatching { serverSocket.close() }
        synchronized(connectionLock) {
            connections.keys.forEach { runCatching { it.close() } }
        }
        synchronized(lock) {
            for (family in listOf(oracleJobs, functionJobs, supportJobs, loaderJobs)) {
                family.values.forEach { it.cancellation.set(true) }
            }
        }
        referenceController.close()
        workers.shutdownNow()
        nativeScheduler.shutdownNow()
        deadlines.shutdownNow()
        acceptThread?.join(1000L)
        val workersStopped = workers.awaitTermination(5000L, TimeUnit.MILLISECONDS)
        val nativeSchedulerStopped = nativeScheduler.awaitTermination(
            5L * 60L * 1000L + 2000L, TimeUnit.MILLISECONDS,
        )
        check(workersStopped && nativeSchedulerStopped &&
            acceptThread?.isAlive != true) {
            "worker shutdown is incomplete; session ownership retained"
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
        workerSession.close()
        sessionReleased.set(true)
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
                val job = nativeJobRequest(request)
                if (job?.operation == "wait") {
                    synchronized(connectionLock) {
                        connections[connection]?.cancel(false)
                        connections[connection] = deadlines.schedule(
                            { runCatching { connection.close() } },
                            6L, TimeUnit.MINUTES,
                        )
                    }
                }
                synchronized(lock) { ensureOperationalLocked() }
                val binaryWait = job != null && job.family.kind == "function" && job.operation == "wait" &&
                    request.headers["accept"] == "application/octet-stream"
                val response = if (job != null) 200 to job.handle(binaryWait) else route(request)
                var retain = WorkerHttpConnections.retain(request.headers["connection"],requests)
                if (retain && !persistent) {
                    persistent = httpChannels.acquire(nativeWorkerCount)
                    retain = persistent
                }
                if (binaryWait && response.second.values["status"] == jString("completed")) {
                    // Hold a reference while streaming: a concurrent reclaim
                    // cannot free the native result under this response.
                    val output = synchronized(lock) {
                        findNativeJobLocked("function", functionJobsById, response.second.string("job_id"))
                            .functionOutput?.retain()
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

    private inner class NativeJobFamily(
        val kind: String,
        val ids: Regex,
        val jobs: MutableMap<String, OracleJob>,
        val byId: MutableMap<String, OracleJob>,
        val submit: (ByteArray) -> JObject,
        val readResult: ((String, Boolean) -> JObject)? = null,
        val releaseQueued: (OracleJob) -> Unit = {},
        val acknowledge: ((String, ByteArray) -> JObject)? = null,
    ) {
        fun retained(identity: String, body: ByteArray): OracleJob? {
            val job = jobs[identity] ?: return null
            if (!job.requestBytes.contentEquals(body)) {
                throw ProtocolFailure("REQUEST_IDENTITY_CONFLICT", "request identity has different content")
            }
            return job
        }

        fun reserveSlot() {
            if (jobs.size >= MAX_RETAINED_JOBS && !reclaimOldestTerminalOracleJobLocked(jobs, byId)) {
                throw ProtocolFailure("RESOURCE_LIMIT", "$kind job retention capacity is full")
            }
        }

        fun enqueue(job: OracleJob, execute: () -> Unit): JObject {
            jobs[job.requestIdentity] = job
            byId[job.jobId] = job
            try { nativeScheduler.submit { execute() } }
            catch (failure: java.util.concurrent.RejectedExecutionException) {
                jobs.remove(job.requestIdentity)
                byId.remove(job.jobId)
                releaseQueued(job)
                throw ProtocolFailure("RESOURCE_LIMIT", "$kind scheduler is unavailable")
            }
            stats.acceptedJobs.incrementAndGet()
            return nativeSubmission(job)
        }

        fun waitResult(id: String, body: ByteArray, binary: Boolean): JObject {
            val job = awaitNativeJob(kind, byId, id, body)
            val read = synchronized(lock) {
                if (job.state != "completed" || job.result == null) return nativeSubmission(job)
                readResult ?: return job.result!!
            }
            return read(id, binary)
        }
    }

    private inner class NativeJobRequest(
        val family: NativeJobFamily,
        val operation: String,
        val id: String,
        val body: ByteArray,
    ) {
        fun handle(binary: Boolean): JObject = when (operation) {
            "submit" -> family.submit(body)
            "status" -> nativeStatus(family.kind, family.byId, id)
            "result" -> family.readResult?.invoke(id, false) ?: nativeResult(family.kind, family.byId, id)
            "wait" -> family.waitResult(id, body, binary)
            "cancel" -> cancelNative(family.kind, family.byId, id, body, family.releaseQueued)
            "ack" -> family.acknowledge?.invoke(id, body)
                ?: throw ProtocolFailure("REQUEST_NOT_FOUND", "job has no acknowledgement route")
            else -> throw ProtocolFailure("REQUEST_NOT_FOUND", "unsupported job operation")
        }
    }

    private val nativeJobFamilies by lazy {
        listOf(
            NativeJobFamily("oracle", ORACLE_JOB_ID, oracleJobs, oracleJobsById, ::submitOracle),
            NativeJobFamily("function", FUNCTION_JOB_ID, functionJobs, functionJobsById,
                ::submitFunction, ::functionResult, { job ->
                    releaseFunctionJobMemoryLocked(job)
                    job.resultRecovery.completed(System.nanoTime())
                }, ::acknowledgeFunction),
            NativeJobFamily("support", SUPPORT_JOB_ID, supportJobs, supportJobsById, ::submitSupport),
            NativeJobFamily("loader", LOADER_JOB_ID, loaderJobs, loaderJobsById, ::submitLoader),
        ).associateBy { it.kind }
    }

    private fun nativeJobRequest(request: HttpRequest): NativeJobRequest? {
        val path = request.path
        if (path == "/v2/jobs" && request.method == "POST") {
            val record = parseCanonicalJson(request.body, "native job request",
                WorkerConfig.maxRequestBytes.toInt())
            val family = nativeJobFamilies[record.string("kind", 32)]
                ?: throw ProtocolFailure("REQUEST_NOT_FOUND", "unsupported job kind")
            val body = JObject(record.values - "kind").canonical().toByteArray(Charsets.US_ASCII)
            return NativeJobRequest(family, "submit", "", body)
        }
        val family: NativeJobFamily
        val suffix: String
        if (path.startsWith("/v2/jobs/")) {
            suffix = path.removePrefix("/v2/jobs/")
            val id = suffix.substringBefore('/')
            family = nativeJobFamilies.values.singleOrNull { id.matches(it.ids) } ?: return null
        } else {
            if (!path.startsWith("/v1/sr-")) return null
            val kind = path.removePrefix("/v1/sr-").substringBefore('/')
            family = nativeJobFamilies[kind] ?: return null
            val prefix = "/v1/sr-$kind/jobs"
            if (path == prefix && request.method == "POST") {
                return NativeJobRequest(family, "submit", "", request.body)
            }
            if (!path.startsWith("$prefix/")) return null
            suffix = path.removePrefix("$prefix/")
        }
        val id = suffix.substringBefore('/')
        if (!id.matches(family.ids)) return null
        val operation = suffix.substringAfter('/', "status")
        val expected = when (operation) {
            "status", "result" -> "GET"
            "wait", "cancel", "ack" -> "POST"
            else -> return null
        }
        if (request.method != expected) return null
        return NativeJobRequest(family, operation, id, request.body)
    }

    private fun route(request: HttpRequest): Pair<Int, JObject> {
        return when {
            request.method == "GET" && request.path == "/v1/capabilities" -> 200 to capabilities
            request.method == "GET" && request.path == "/v1/readiness" -> 200 to readiness()
            request.method == "GET" && request.path == "/v1/health" -> 200 to jObject("status" to jString("ok"))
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
            request.method == "POST" && request.path in FUNCTION_SUBMISSION_PATHS ->
                200 to submitFunctionEnvelope(request.body)
            request.method == "POST" && request.path == "/v1/sr-function/artifacts/release" ->
                200 to releaseUnusedFunctionArtifact(request.body)
            request.method == "GET" && request.path == "/v1/sr-support/capabilities" ->
                200 to operationalCapabilities(supportCapabilities)
            request.method == "GET" && request.path == "/v1/sr-support/readiness" ->
                200 to supportReadiness()
            request.method == "GET" && request.path == "/v1/sr-loader/capabilities" ->
                200 to operationalCapabilities(loaderCapabilities)
            request.method == "GET" && request.path == "/v1/sr-loader/readiness" ->
                200 to loaderReadiness()
            request.method == "POST" && request.path == "/v1/artifacts" -> 200 to ensureArtifact(request.body)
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

    private fun submitOracle(body: ByteArray): JObject =
        submitInline(body, nativeJobFamilies.getValue("oracle"), oracleCapabilities,
            WorkerConfig.oracleAbiVersion, WorkerConfig.oracleProviderProfile, 64L,
            { oracleJobId(generation, nextOracleJobNumber++) }, Arm32Adapter::executeOracle,
            extraKeys = setOf("census_binding")) { record ->
            val binding = record.obj("census_binding").exactKeys(setOf(
                "census_identity", "library", "qualification_class", "accepted_pc_count", "fallback_pc_count",
            ))
            if (!WorkerConfig.oracleCensusBindingAdmitted(binding)) {
                throw ProtocolFailure("ORACLE_CENSUS_ADMISSION", "only a canonical accepted census class is admitted")
            }
        }

    private fun submitInline(
        body: ByteArray, family: NativeJobFamily, workerCapabilities: JObject,
        schemaVersion: Long, providerProfile: String, minimumOutput: Long,
        nextId: () -> String, execute: (ByteArray, String, Int, Int, AtomicBoolean) -> ByteArray,
        extraKeys: Set<String> = emptySet(), validateExtra: (JObject) -> Unit = {},
    ): JObject {
        val kind = family.kind
        val record = parseCanonicalJson(body, "SR $kind job request", WorkerConfig.maxRequestBytes.toInt())
            .exactKeys(setOf(
                "schema_version", "provider_profile", "provider_identity", "capability_identity",
                "worker_session_generation", "batch_artifact", "limits", "run_label", "request_identity",
            ) + extraKeys)
        val requestIdentity = record.string("request_identity", 128)
        if (!record.string("run_label", 64).matches(Regex("[A-Za-z0-9._-]+"))) {
            throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "$kind run label is invalid")
        }
        synchronized(lock) {
            ensureOperationalLocked()
            family.retained(requestIdentity, body)?.let { return nativeSubmission(it) }
        }
        val identityBody = JObject(record.values - "request_identity")
        if (sha256Hex(identityBody.canonical().toByteArray(Charsets.US_ASCII)) != requestIdentity) {
            throw ProtocolFailure("REQUEST_IDENTITY_MISMATCH", "request identity does not match canonical content")
        }
        if (record.number("schema_version") != schemaVersion ||
            record.string("provider_profile") != providerProfile ||
            record.string("provider_identity") != capabilities.string("provider_identity") ||
            record.string("capability_identity") != workerCapabilities.string("capability_identity") ||
            record.number("worker_session_generation") != generation ||
            workerCapabilities.bool("native_child_available") != true ||
            workerCapabilities.bool("job_submission_available") != true) {
            throw ProtocolFailure("CAPABILITY_CHANGED", "$kind request is not bound to this worker")
        }
        validateExtra(record)
        val artifact = record.obj("batch_artifact").exactKeys(setOf("kind", "identity", "size_bytes"))
        if (artifact.string("kind") != "runtime_artifact") {
            throw ProtocolFailure("ARTIFACT_REFERENCE_INVALID", "$kind batch must be a runtime artifact")
        }
        val artifactKey = "runtime_artifact:${artifact.string("identity")}"
        val batch = synchronized(lock) {
            artifacts[artifactKey]?.copyOf()
                ?: throw ProtocolFailure("ARTIFACT_BYTES_REQUIRED", "$kind batch artifact is not present")
        }
        val advertised = workerCapabilities.obj("limits")
        if (batch.size.toLong() != artifact.number("size_bytes") ||
            batch.size.toLong() > advertised.number("max_batch_bytes")) {
            throw ProtocolFailure("TRANSPORT_ARTIFACT_OVERSIZE", "$kind batch exceeds its limit")
        }
        val limits = record.obj("limits").exactKeys(setOf("max_batch_bytes", "max_output_bytes", "max_wall_time_ms"))
        if (limits.number("max_batch_bytes") !in batch.size.toLong()..advertised.number("max_batch_bytes") ||
            limits.number("max_output_bytes") !in minimumOutput..advertised.number("max_output_bytes") ||
            limits.number("max_wall_time_ms") !in 1L..advertised.number("max_wall_time_ms")) {
            throw ProtocolFailure("INSUFFICIENT_LIMIT", "$kind request limit is invalid")
        }
        synchronized(lock) {
            ensureOperationalLocked()
            family.retained(requestIdentity, body)?.let { return nativeSubmission(it) }
            family.reserveSlot()
            val job = OracleJob(
                requestIdentity, nextId(), body.copyOf(), artifactKey, batch,
                limits.number("max_wall_time_ms").toInt(), limits.number("max_output_bytes").toInt(),
            )
            return family.enqueue(job) { runInlineJob(job, kind, execute) }
        }
    }

    private fun nativeSubmission(job: OracleJob): JObject = jObject(
        "request_identity" to jString(job.requestIdentity),
        "job_id" to jString(job.jobId),
        "state" to jString(job.state),
        "reason_code" to (job.reasonCode?.let(::jString) ?: JNull),
        "short_label" to (job.shortLabel?.let(::jString) ?: JNull),
    )

    private fun runInlineJob(
        job: OracleJob, kind: String, execute: (ByteArray, String, Int, Int, AtomicBoolean) -> ByteArray,
    ) {
        synchronized(lock) {
            if (job.state != "queued" || closed.get()) return
            job.state = "running"
        }
        try {
            val started = System.nanoTime()
            val raw = execute(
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
                    job.shortLabel = "$kind job cancelled after child termination"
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
                job.shortLabel = "$kind child failed"
            }
        }
        recordNativeCompletion(job)
        job.completion.countDown()
    }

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
        val now = workerSession.wallTime()
        val monotonicNow = System.nanoTime()
        val job = removeFirstReclaimable(retained) {
            isTerminalJob(it.state) &&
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
        val now = workerSession.wallTime()
        val key = functionArtifacts.keys.firstOrNull { key ->
            !artifactAdmissionLeases.protects(key, now) && functionJobs.values.none {
                it.artifactKey == key && !isTerminalJob(it.state)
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
        val now = workerSession.wallTime()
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

    private fun findNativeJobLocked(
        family: String, jobs: Map<String, OracleJob>, jobId: String,
    ): OracleJob = jobs[jobId]
        ?: throw ProtocolFailure("JOB_NOT_FOUND", "$family job is not retained")

    private fun nativeStatus(family: String, jobs: Map<String, OracleJob>, jobId: String): JObject =
        synchronized(lock) { nativeSubmission(findNativeJobLocked(family, jobs, jobId)) }

    private fun nativeResult(family: String, jobs: Map<String, OracleJob>, jobId: String): JObject =
        synchronized(lock) {
            val job = findNativeJobLocked(family, jobs, jobId)
            if (job.state == "completed" && job.result != null) job.result!!
            else jObject("status" to jString("not_ready"), "job_id" to jString(job.jobId))
        }

    private fun awaitNativeJob(
        family: String, jobs: Map<String, OracleJob>, jobId: String, body: ByteArray,
    ): OracleJob {
        val request = parseCanonicalJson(
            body, "$family wait request", WorkerConfig.maxRequestBytes.toInt(),
        ).exactKeys(setOf("timeout_ms"))
        val timeoutMs = request.number("timeout_ms", 1L)
        if (timeoutMs > 5L * 60L * 1000L + 5000L) {
            throw ProtocolFailure("INSUFFICIENT_LIMIT", "$family wait deadline is invalid")
        }
        val job = synchronized(lock) { findNativeJobLocked(family, jobs, jobId) }
        job.completion.await(timeoutMs, TimeUnit.MILLISECONDS)
        return job
    }

    private fun cancelNative(
        family: String, jobs: Map<String, OracleJob>, jobId: String, body: ByteArray,
        releaseQueued: (OracleJob) -> Unit = {},
    ): JObject = synchronized(lock) {
        parseCanonicalJson(body, "$family cancel request", WorkerConfig.maxRequestBytes.toInt())
            .exactKeys(emptySet())
        val job = findNativeJobLocked(family, jobs, jobId)
        when (job.state) {
            "queued" -> {
                job.state = "cancelled"
                job.reasonCode = "CANCELLED"
                job.shortLabel = "$family job cancelled before start"
                releaseQueued(job)
                job.completion.countDown()
            }
            "running" -> job.cancellation.set(true)
        }
        nativeSubmission(job)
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
        val busy = nativeJobStatesLocked().any {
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
                artifactAdmissionLeases.acquire(key,admissionToken,workerSession.wallTime())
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
                existing.deadlineMs = workerSession.wallTime() + WorkerConfig.retainedJobLifetimeSeconds * 1000L
                artifactAdmissionLeases.acquire(key,admissionToken,workerSession.wallTime())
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
                workerSession.wallTime() + WorkerConfig.retainedJobLifetimeSeconds * 1000L,
            )
            artifactAdmissionLeases.acquire(key,admissionToken,workerSession.wallTime())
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
            upload.deadlineMs = workerSession.wallTime() + WorkerConfig.retainedJobLifetimeSeconds * 1000L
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
        return rebuildFunctionArtifact(copy.identity, copy.baseIdentity, { upload, base ->
            if (upload.nextOffset != 0 || upload.size != copy.size ||
                copy.baseOffset > base.size || copy.size - copy.prefixSize != base.size - copy.baseOffset) {
                throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "function artifact copy binding differs")
            }
        }) { base, destination -> reconstructFunctionArtifact(copy,base,destination) }
    }

    private fun patchFunctionArtifact(body: ByteArray, offset: Int = 0,
        size: Int = body.size): JObject {
        val patch = parseFunctionArtifactPatch(body,offset,size)
        return rebuildFunctionArtifact(patch.identity, patch.baseIdentity, { upload, _ ->
            if (upload.nextOffset != 0 || upload.size != patch.size)
                throw ProtocolFailure("PROTOCOL_REQUEST_INVALID", "function artifact patch binding differs")
        }) { base, destination -> reconstructFunctionArtifact(patch,base,destination) }
    }

    /** Rebuild a begun upload from a retained base, outside [lock].
     * Reconstruction and the full-artifact SHA-256 dominate patch and copy
     * submissions; under the server lock they serialized every wait, ack and
     * job request behind one artifact. The claimed upload leaves
     * [functionUploads] and the base holds an extra owner, so eviction, expiry
     * or a concurrent sender cannot free or rewrite either meanwhile. A failed
     * rebuild drops the claim; its sender re-begins from offset 0.
     */
    private fun rebuildFunctionArtifact(
        identity: String, baseIdentity: String,
        validate: (FunctionArtifactUpload, NativePayload) -> Unit,
        rebuild: (NativePayload, NativePayload) -> Unit,
    ): JObject {
        val (upload, base) = synchronized(lock) {
            ensureOperationalLocked()
            expireArtifactsLocked()
            val upload = functionUploads[identity]
                ?: throw ProtocolFailure("ARTIFACT_BYTES_REQUIRED", "function artifact upload was not begun")
            val base = touchFunctionArtifactLocked("function_batch:$baseIdentity")
                ?: throw ProtocolFailure("ARTIFACT_BASE_REQUIRED", "function artifact base is no longer retained")
            validate(upload, base)
            functionUploads.remove(identity)
            Pair(upload, base.retain())
        }
        try {
            rebuild(base, upload.payload)
            requireFunctionArtifactIdentity(identity, upload.payload)
        } catch (failure: Throwable) {
            upload.payload.release()
            throw failure
        } finally {
            base.release()
        }
        synchronized(lock) {
            try {
                ensureOperationalLocked()
            } catch (failure: ProtocolFailure) {
                upload.payload.release()
                throw failure
            }
            upload.nextOffset = upload.size
            upload.deadlineMs = workerSession.wallTime() + WorkerConfig.retainedJobLifetimeSeconds * 1000L
            return publishFunctionArtifactLocked(identity, upload)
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
            functionUploads.remove(identity)
            return publishFunctionArtifactLocked(identity,upload)
    }

    /** Move a verified upload's ownership to the artifact map. */
    private fun publishFunctionArtifactLocked(identity: String, upload: FunctionArtifactUpload): JObject {
            val key = "function_batch:$identity"
            functionArtifacts.remove(key)?.release()
            functionArtifacts[key] = upload.payload
            artifactDeadlines[key] = upload.deadlineMs
            artifactAdmissionLeases.renew(key,workerSession.wallTime())
            return jObject(
                "state" to jString("complete"),
                "next_offset" to jNumber(upload.size.toLong()),
                "size_bytes" to jNumber(upload.size.toLong()),
            )
    }

    private fun submitFunction(body: ByteArray): JObject {
        val family = nativeJobFamilies.getValue("function")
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
            family.retained(requestIdentity, body)?.let {
                artifactAdmissionLeases.release(it.artifactKey, admissionToken)
                return nativeSubmission(it)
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
            family.retained(requestIdentity, body)?.let {
                artifactAdmissionLeases.release(it.artifactKey, admissionToken)
                return nativeSubmission(it)
            }
            family.reserveSlot()
            // The input may have been evicted since validation; bind it again.
            val input = functionArtifacts[key]
                ?: throw ProtocolFailure("ARTIFACT_BYTES_REQUIRED", "function batch is not present")
            if (input !== batch && input.size != batch.size)
                throw ProtocolFailure("ARTIFACT_IDENTITY_CONFLICT", "function artifact size differs")
            // Own the input first: reservation below may evict idle batches.
            val ownedInput = input.retain()
            // The child's output and its result are native-resident. A queued
            // or running job is charged the native initial output buffer;
            // completion charges the actual capacity or fails the job with the
            // retryable RESOURCE_LIMIT. Charging the declared 64 MiB worst
            // case let a few running jobs fill the 32-bit ledger and evict the
            // resident batches. Nothing here is charged to the Java heap.
            val outputLease = try { reserveNativeLocked(minOf(limits.number("max_output_bytes"),
                    WorkerConfig.functionOutputInitialBytes)) }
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
            artifactAdmissionLeases.release(key, admissionToken)
            return family.enqueue(job) { runFunctionJob(job) }
        }
    }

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
            ) { synchronized(lock) { reclaimNativeLocked() } }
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
            isTerminalJob(job.state))
        jObject("state" to jString("acknowledged"))
    }

    private fun functionResult(jobId: String, binary: Boolean = false): JObject {
        val snapshot = synchronized(lock) {
            val job = findNativeJobLocked("function", functionJobsById, jobId)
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

    private fun supportReadiness(): JObject = jObject(
        "native_child_available" to supportCapabilities["native_child_available"],
        "job_submission_available" to supportCapabilities["job_submission_available"],
        "readiness_code" to supportCapabilities["readiness_code"],
    )

    private fun submitSupport(body: ByteArray): JObject =
        submitInline(body, nativeJobFamilies.getValue("support"), supportCapabilities,
            WorkerConfig.supportAbiVersion, WorkerConfig.supportProviderProfile, 104L,
            { supportJobId(generation, nextSupportJobNumber++) }, Arm32Adapter::executeSupport)

    private fun loaderReadiness(): JObject = jObject(
        "native_child_available" to loaderCapabilities["native_child_available"],
        "job_submission_available" to loaderCapabilities["job_submission_available"],
        "readiness_code" to loaderCapabilities["readiness_code"],
    )

    private fun submitLoader(body: ByteArray): JObject =
        submitInline(body, nativeJobFamilies.getValue("loader"), loaderCapabilities,
            WorkerConfig.loaderAbiVersion, WorkerConfig.loaderProviderProfile, 72L,
            { loaderJobId(generation, nextLoaderJobNumber++) }, Arm32Adapter::executeLoader)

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
            artifactDeadlines.putIfAbsent(key, workerSession.wallTime() + WorkerConfig.retainedJobLifetimeSeconds * 1000L)
        }
        return jObject(
            "status" to jString("present"),
            "kind" to jString(kind),
            "identity" to jString(identity),
        )
    }

    private fun expireArtifactsLocked() {
        val now = workerSession.wallTime()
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
            throw ProtocolFailure("WORKER_STORE_UNAVAILABLE", "worker session is unavailable")
        }
        try {
            workerSession.wallTime()
        } catch (_: Exception) {
            storageFailed = true
            for (family in listOf(oracleJobs, functionJobs, supportJobs, loaderJobs)) {
                family.values.forEach { it.cancellation.set(true) }
            }
            throw ProtocolFailure("WORKER_STORE_UNAVAILABLE", "worker retention clock is unavailable")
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
    val binaryInput = method == "POST" && (path in setOf(
        "/v1/sr-function/artifacts/chunk-binary", "/v1/sr-function/artifacts/copy",
        "/v1/sr-function/artifacts/patch") || path in FUNCTION_SUBMISSION_PATHS)
    return (if (binaryInput) length else length * 6L) + 65536L
}

private val FUNCTION_SUBMISSION_PATHS = setOf("/v1/sr-function/submissions", "/v2/jobs/function/submissions")

private fun writeResponse(socket: Socket, status: Int, value: JObject, keepAlive: Boolean = false) {
    // Count, then stream: materializing the text and its bytes would cost
    // several response-sized heap arrays for every concurrent result.
    val length = value.canonicalLength()
    if (length > WorkerConfig.maxResponseBytes) throw ProtocolFailure("TRANSPORT_RESPONSE_OVERSIZE", "response exceeds the worker limit")
    val phrase = when (status) { 200 -> "OK"; 400 -> "Bad Request"; 401 -> "Unauthorized"; 404 -> "Not Found"; 409 -> "Conflict"; 413 -> "Payload Too Large"; else -> "Error" }
    val output = BufferedOutputStream(socket.getOutputStream())
    val connection = if (keepAlive) "keep-alive" else "close"
    output.write("HTTP/1.1 $status $phrase\r\nContent-Type: application/json\r\nContent-Length: $length\r\nX-Armport-Job-Api: 2\r\nConnection: $connection\r\n\r\n".toByteArray(Charsets.US_ASCII))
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
