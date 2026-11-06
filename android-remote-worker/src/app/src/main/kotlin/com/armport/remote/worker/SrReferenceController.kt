package com.armport.remote.worker

import android.accessibilityservice.AccessibilityService
import android.app.ActivityManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ActivityNotFoundException
import android.content.pm.PackageManager
import android.os.SystemClock
import android.os.Process
import android.graphics.Point
import android.view.WindowManager
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.ConnectException
import java.net.SocketTimeoutException
import java.io.File
import java.io.RandomAccessFile
import java.security.SecureRandom
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.ZipFile

private const val SR_REFERENCE_PACKAGE = "com.armport.reference.warband"
private const val SR_REFERENCE_LEGACY_PACKAGE = "com.taleworlds.mbwarband"
private const val SR_REFERENCE_ACTIVITY = "com.taleworlds.mbwarband.MBNativeActivity"
private const val SR_REFERENCE_TOKEN_EXTRA = "com.armport.sr.REFERENCE_TOKEN"
private const val SR_REFERENCE_GL_EXTRA = "com.armport.sr.GL_DIAGNOSTICS"
private const val SR_REFERENCE_CONTROL_PORT = 49322
private const val SR_REFERENCE_MAX_ACTIONS = 256
private const val SR_REFERENCE_MAX_TRACE_CHUNK = 256 * 1024
private val SR_REFERENCE_LOOPBACK = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
private class SrReferenceHandshakeFailure(val reason: String) : IllegalStateException(reason)
private data class SrReferenceCapture(
    val trace: File, val payloads: File, val status: String,
    val complete: Boolean, val errors: Long, val gl: File? = null,
)

private data class SrReferenceSession(
    val id: String,
    val packageName: String,
    val scenario: String,
    val token: String,
    val startedElapsedMs: Long,
    val glRequested: Boolean = false,
    var glStatus: SrReferenceGlStatus? = null,
    var state: String = "starting",
    var actionsSubmitted: Int = 0,
    var actionsCompleted: Int = 0,
    var failure: String? = null,
    var startupStage: String = "created",
    var failureReason: String? = null,
    var capture: SrReferenceCapture? = null,
    var gameProcessEnded: Boolean = false,
    var gameProcess: SrReferenceProcess? = null,
    var stopStage: String? = null,
    var frozenStatus: String? = null,
    var retentionDirectory: File? = null,
)

internal class SrReferenceController(context: Context) : AutoCloseable {
    private val applicationContext = context.applicationContext
    private val lock = Any()
    private val executor = Executors.newSingleThreadExecutor()
    private val nextSession = AtomicLong(1L)
    private val random = SecureRandom()
    private var session: SrReferenceSession? = null

    private fun referencePackage(): String = selectReferencePackage { name ->
        runCatching { applicationContext.packageManager.getApplicationInfo(name, 0) }.isSuccess
    }

    @Suppress("DEPRECATION")
    private fun landscapeDisplay(): JObject {
        val size = Point()
        applicationContext.getSystemService(WindowManager::class.java).defaultDisplay.getRealSize(size)
        return jObject("width" to jNumber(maxOf(size.x, size.y).toLong()),
            "height" to jNumber(minOf(size.x, size.y).toLong()))
    }

    private fun sessionActiveLocked(): Boolean {
        val current = session ?: return false
        return current.state in setOf("starting", "running", "replaying", "stopping") ||
            (current.state == "failed" && current.stopStage != null &&
                current.gameProcess?.let { referenceProcessExists(it.pid) } == true)
    }

    fun active(): Boolean = synchronized(lock) { sessionActiveLocked() }

    private fun captureDirectory(id: String) = File(applicationContext.filesDir, "sr-reference/$id")

    fun capabilities(): JObject = jObject(
        "accessibility_ready" to jBool(SrReferenceAccessibilityService.isReady()),
        "max_actions" to jNumber(SR_REFERENCE_MAX_ACTIONS.toLong()),
        "max_trace_chunk_bytes" to jNumber(SR_REFERENCE_MAX_TRACE_CHUNK.toLong()),
        "package" to jString(referencePackage()),
        "coexisting_reference_package" to jString(SR_REFERENCE_PACKAGE),
        "landscape_display" to landscapeDisplay(),
        "schema_version" to jNumber(1),
        "trace_collection" to jString("target_loopback_proxy"),
        "post_payload_collection" to jBool(true),
        "gl_diagnostic_collection" to jBool(true),
        "async_session_control" to jBool(true),
        "stop_preserves_capture_and_exits_game" to jBool(true),
        "game_exit_verification" to jString("authenticated_pid_absence"),
        "reference_installation" to installationStatus(),
    )

    // Read-only preflight: never launch, grant permissions, or inspect game data.
    @Suppress("DEPRECATION")
    private fun installationStatus(packageName: String = referencePackage()): JObject {
        val manager = applicationContext.packageManager
        val application = runCatching { manager.getApplicationInfo(packageName, 0) }.getOrNull()
        val activity = runCatching {
            manager.getActivityInfo(ComponentName(packageName, SR_REFERENCE_ACTIVITY), PackageManager.GET_META_DATA)
        }.getOrNull()
        val library = activity?.metaData?.getString("android.app.lib_name")
        val apk = application?.sourceDir?.let(::File)
        val libraryPackaged = if (apk != null && apk.length() in 1..(512L * 1024 * 1024) &&
            library != null && library.matches(Regex("[A-Za-z0-9_]+"))) {
            runCatching { ZipFile(apk).use { it.getEntry("lib/armeabi-v7a/lib$library.so") != null } }.getOrNull()
        } else null
        return jObject(
            "installed" to jBool(application != null),
            "activity_available" to jBool(activity != null && activity.enabled && application?.enabled == true),
            "native_library" to (library?.let(::jString) ?: JNull),
            "native_library_packaged" to (libraryPackaged?.let(::jBool) ?: JNull),
            "read_external_storage_granted" to jBool(application != null &&
                manager.checkPermission("android.permission.READ_EXTERNAL_STORAGE", packageName) == PackageManager.PERMISSION_GRANTED),
            "write_external_storage_granted" to jBool(application != null &&
                manager.checkPermission("android.permission.WRITE_EXTERNAL_STORAGE", packageName) == PackageManager.PERMISSION_GRANTED),
        )
    }

    fun status(): JObject {
        val accessibilityReady = SrReferenceAccessibilityService.isReady()
        val current = synchronized(lock) { session }
            ?: return jObject(
                "accessibility_ready" to jBool(accessibilityReady),
                "session" to JNull,
                "reference_installation" to installationStatus(),
            )
        val target = current.capture?.status ?: current.frozenStatus ?: if (current.state == "running" || current.state == "replaying")
            runCatching { targetCommand(current, "STATUS") }.getOrNull() else null
        return synchronized(lock) { sessionObject(current, target) }
    }

    fun start(body: ByteArray): JObject {
        val request = parseCanonicalJson(body, "SR reference session", WorkerConfig.maxRequestBytes.toInt())
        val suppliedId = request.values.containsKey("session_id")
        val fields = mutableSetOf("scenario")
        if (suppliedId) fields.add("session_id")
        val glRequested = request.values.containsKey("gl_diagnostics") && request.bool("gl_diagnostics")
        if (request.values.containsKey("gl_diagnostics")) fields.add("gl_diagnostics")
        request.exactKeys(fields)
        val scenario = request.string("scenario", 64)
        if (!scenario.matches(Regex("[A-Za-z0-9._-]+"))) {
            throw ProtocolFailure("PROTOCOL_FIELD_INVALID", "scenario label is invalid")
        }
        val tokenBytes = ByteArray(32).also(random::nextBytes)
        val requestedId = if (suppliedId) request.string("session_id", 64) else null
        if (requestedId != null && !requestedId.matches(Regex("reference-[A-Za-z0-9_-]+"))) {
            throw ProtocolFailure("PROTOCOL_FIELD_INVALID", "reference session identity is invalid")
        }
        val packageName = referencePackage()
        val current = synchronized(lock) {
            if (sessionActiveLocked()) {
                throw ProtocolFailure("SR_REFERENCE_SESSION_ACTIVE", "stop the active reference session first")
            }
            val id = requestedId ?: generateSequence {
                "reference-" + nextSession.getAndIncrement().toString().padStart(8, '0')
            }
                .first { it != session?.id && !captureDirectory(it).exists() }
            if (id == session?.id || captureDirectory(id).exists()) {
                throw ProtocolFailure("SR_REFERENCE_SESSION_EXISTS", "reference session identity is already in use")
            }
            SrReferenceSession(id, packageName, scenario, tokenBytes.hex(),
                SystemClock.elapsedRealtime(), glRequested).also { session = it }
        }
        executor.submit { launchReference(current) }
        return synchronized(lock) { sessionObject(current, null) }
    }

    private fun launchReference(current: SrReferenceSession) {
        try {
            if (SrReferenceAccessibilityService.isReady()) {
                SrReferenceAccessibilityService.globalAction(AccessibilityService.GLOBAL_ACTION_HOME)
                Thread.sleep(1_000L)
            }
            val activityManager = applicationContext.getSystemService(ActivityManager::class.java)
            activityManager.killBackgroundProcesses(current.packageName)
            Thread.sleep(750L)
            val launch = Intent().apply {
                component = ComponentName(current.packageName, SR_REFERENCE_ACTIVITY)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
                putExtra(SR_REFERENCE_TOKEN_EXTRA, current.token)
                putExtra(SR_REFERENCE_GL_EXTRA, current.glRequested)
            }
            synchronized(lock) { current.startupStage = "activity_launch" }
            applicationContext.startActivity(launch)
            synchronized(lock) { current.startupStage = "target_handshake" }
            targetStart(current)
            val gameUid = applicationContext.packageManager.getApplicationInfo(current.packageName, 0).uid
            val process = parseReferenceProcess(targetCommand(current, "PROCESS"), gameUid, Process.myPid())
            synchronized(lock) { current.gameProcess = process }
            if (current.glRequested) {
                val gl = parseReferenceGlStatus(targetCommand(current, "GL_STATUS"))
                check(gl.enabled && !gl.complete && gl.errors == 0L) { "GL diagnostic reference required" }
                synchronized(lock) { current.glStatus = gl }
            }
            synchronized(lock) { current.startupStage = "target_status" }
            val target = targetCommand(current, "STATUS")
            if (target.trim().split(' ').size != 5) throw IllegalStateException("capture status is invalid")
            synchronized(lock) {
                current.startupStage = "ready"
                if (current.state == "starting") current.state = "running"
            }
        } catch (failure: Throwable) {
            synchronized(lock) {
                current.state = "failed"
                current.failure = "SR_REFERENCE_START_HANDSHAKE_FAILED"
                current.failureReason = when (failure) {
                    is SrReferenceHandshakeFailure -> failure.reason
                    is ActivityNotFoundException -> "ACTIVITY_NOT_FOUND"
                    is SecurityException -> "ACTIVITY_PERMISSION_DENIED"
                    is ConnectException -> "TARGET_CONNECTION_REFUSED"
                    is SocketTimeoutException -> "TARGET_CONNECTION_TIMEOUT"
                    else -> "STARTUP_EXCEPTION"
                }
            }
        }
    }

    fun replay(body: ByteArray): JObject {
        val request = parseCanonicalJson(body, "SR reference replay", WorkerConfig.maxRequestBytes.toInt())
            .exactKeys(setOf("actions", "session_id"))
        val sessionId = request.string("session_id", 64)
        val actions = request.array("actions").values
        if (actions.isEmpty() || actions.size > SR_REFERENCE_MAX_ACTIONS) {
            throw ProtocolFailure("SR_REFERENCE_ACTIONS_INVALID", "action count is outside the supported range")
        }
        val validated = actions.mapIndexed { index, value -> validateAction(index, value) }
        val current = synchronized(lock) {
            val active = requireSession(sessionId)
            if (active.state != "running") {
                throw ProtocolFailure("SR_REFERENCE_STATE_INVALID", "session is not accepting actions")
            }
            active.state = "replaying"
            active.actionsSubmitted += validated.size
            active
        }
        executor.submit { executeActions(current, validated) }
        return synchronized(lock) { sessionObject(current, null) }
    }

    fun stop(body: ByteArray): JObject {
        val request = parseCanonicalJson(body, "SR reference stop", WorkerConfig.maxRequestBytes.toInt())
            .exactKeys(setOf("session_id"))
        val current = synchronized(lock) {
            val active = requireSession(request.string("session_id", 64))
            if (active.state == "replaying") {
                throw ProtocolFailure("SR_REFERENCE_STATE_INVALID", "wait for replay completion before stopping")
            }
            if (active.state == "stopped" || active.state == "stopping")
                return sessionObject(active, active.capture?.status)
            active.state = "stopping"
            active
        }
        executor.submit { freezeAndExit(current) }
        return synchronized(lock) { sessionObject(current, current.capture?.status) }
    }

    private fun freezeAndExit(current: SrReferenceSession) {
        try {
            if (current.capture == null) {
                synchronized(lock) { current.stopStage = "freeze" }
                val target = current.frozenStatus ?: targetCommand(current, "FREEZE")
                val fields = target.trim().split(' ')
                if (fields.size != 5 || fields[0] != "OK" || fields[2] != "1")
                    throw IllegalStateException("freeze status is invalid")
                val traceBytes = fields[1].toLong()
                if (traceBytes !in 64..(512L * 1024 * 1024)) throw IllegalStateException("trace size is invalid")
                synchronized(lock) { current.frozenStatus = target }
                val resume = current.retentionDirectory != null
                val directory = current.retentionDirectory ?: captureDirectory(current.id).also {
                    check(it.mkdirs()) { "fresh capture directory required" }
                    current.retentionDirectory = it
                }
                val trace = File(directory, "capture.trace")
                val payloads = File(directory, "capture.payload")
                synchronized(lock) { current.stopStage = "retain_trace" }
                retainReferenceStream(trace, traceBytes, 512L * 1024 * 1024, SR_REFERENCE_MAX_TRACE_CHUNK, resume) {
                    offset, length -> targetRead(current, offset, length, "trace")
                }
                synchronized(lock) { current.stopStage = "retain_payloads" }
                val payload = retainReferenceStream(payloads, null, 64L * 1024 * 1024, SR_REFERENCE_MAX_TRACE_CHUNK, resume) {
                    offset, length -> targetRead(current, offset, length, "payloads")
                }
                var glFile: File? = null
                if (current.glRequested) {
                    synchronized(lock) { current.stopStage = "retain_gl" }
                    val gl = parseReferenceGlStatus(targetCommand(current, "GL_STATUS"))
                    synchronized(lock) { current.glStatus = gl }
                    check(gl.enabled) { "GL diagnostics not enabled" }
                    glFile = File(directory, "capture.gl")
                    val retained = retainReferenceStream(glFile, null, 64L * 1024 * 1024, SR_REFERENCE_MAX_TRACE_CHUNK, resume) {
                        offset, length -> targetRead(current, offset, length, "gl")
                    }
                    val retainedStatus = retainedReferenceGlStatus(gl, retained)
                    synchronized(lock) { current.glStatus = retainedStatus }
                }
                syncDirectory(directory)
                syncDirectory(checkNotNull(directory.parentFile))
                syncDirectory(applicationContext.filesDir)
                synchronized(lock) {
                    current.capture = SrReferenceCapture(trace, payloads, target, payload.complete, payload.errors, glFile)
                }
            }
            // All requested frozen bytes, including rejected prefixes, are
            // durable BEFORE the only game-process exit. No acceptance here.
            synchronized(lock) { current.stopStage = "game_exit" }
            val process = current.gameProcess ?: throw IllegalStateException("reference process identity unavailable")
            if (referenceProcessExists(process.pid) && targetCommand(current, "EXIT") != "OK") {
                throw IllegalStateException("game exit rejected")
            }
            synchronized(lock) { current.stopStage = "verify_game_exit" }
            awaitReferenceProcessExit(process, ::referenceProcessExists, SystemClock::elapsedRealtime, Thread::sleep)
            synchronized(lock) {
                current.gameProcessEnded = true
                current.state = "stopped"
                current.stopStage = "done"
                if (current.failure == "SR_REFERENCE_STOP_FAILED") {
                    current.failure = null
                    current.failureReason = null
                }
            }
        } catch (failure: Throwable) {
            synchronized(lock) {
                current.state = "failed"
                current.failure = current.failure ?: "SR_REFERENCE_STOP_FAILED"
                current.failureReason = current.failureReason ?: when (failure) {
                    is ConnectException -> "TARGET_CONNECTION_REFUSED"
                    is SocketTimeoutException -> "TARGET_CONNECTION_TIMEOUT"
                    else -> "CAPTURE_RETENTION_OR_EXIT_FAILED"
                }
            }
        }
    }

    fun traceChunk(body: ByteArray): JObject {
        val request = parseCanonicalJson(body, "SR reference trace chunk", WorkerConfig.maxRequestBytes.toInt())
        val hasStream = request.values.containsKey("stream")
        request.exactKeys(if (hasStream) setOf("length", "offset", "session_id", "stream")
                          else setOf("length", "offset", "session_id"))
        val stream = if (hasStream) request.string("stream", 8) else "trace"
        if (stream !in setOf("trace", "payloads", "gl"))
            throw ProtocolFailure("PROTOCOL_FIELD_INVALID", "unknown capture stream")
        val offset = request.number("offset")
        val length = request.number("length", 1L)
        if (length > SR_REFERENCE_MAX_TRACE_CHUNK) {
            throw ProtocolFailure("TRANSPORT_RESPONSE_OVERSIZE", "trace chunk exceeds its byte limit")
        }
        val current = synchronized(lock) {
            val active = requireSession(request.string("session_id", 64))
            if (active.state != "stopped") {
                throw ProtocolFailure("SR_REFERENCE_STATE_INVALID", "trace is readable only after stop")
            }
            active
        }
        val capture = current.capture ?: throw ProtocolFailure("SR_REFERENCE_STATE_INVALID", "capture was not retained")
        val payloads = stream == "payloads"
        val file = when (stream) {
            "payloads" -> capture.payloads
            "gl" -> capture.gl ?: throw ProtocolFailure("SR_REFERENCE_STATE_INVALID", "GL diagnostics were not requested")
            else -> capture.trace
        }
        val total = file.length()
        val count = minOf(length, (total - offset).coerceAtLeast(0)).toInt()
        val bytes = ByteArray(count)
        RandomAccessFile(file, "r").use { input -> input.seek(offset); input.readFully(bytes) }
        val glStatus = if (stream == "gl") current.glStatus else null
        val chunk = SrReferenceChunk(bytes, total, glStatus?.complete ?: capture.complete, glStatus?.errors ?: capture.errors)
        val fields = linkedMapOf<String, JValue>(
            "data_hex" to jString(chunk.bytes.hex()),
            "length" to jNumber(chunk.bytes.size.toLong()),
            "offset" to jNumber(offset),
            "session_id" to jString(current.id),
        )
        if (stream != "trace") {
            fields["total_bytes"] = jNumber(chunk.total)
            fields["complete"] = jBool(chunk.complete)
            fields["capture_errors"] = jNumber(chunk.errors)
        }
        return JObject(fields)
    }

    private data class Action(
        val type: String,
        val delayMs: Long,
        val values: IntArray,
        val durationMs: Long = 0L,
        val marker: Long = 0L,
    )

    private fun validateAction(index: Int, value: JValue): Action {
        val action = value as? JObject
            ?: throw ProtocolFailure("SR_REFERENCE_ACTIONS_INVALID", "action $index is not an object")
        val type = action.string("type", 16)
        return when (type) {
            "tap" -> {
                action.exactKeys(setOf("delay_ms", "type", "x", "y"))
                Action(type, action.number("delay_ms"), intArrayOf(coordinate(action, "x"), coordinate(action, "y")))
            }
            "swipe" -> {
                action.exactKeys(setOf("delay_ms", "duration_ms", "type", "x1", "x2", "y1", "y2"))
                val duration = action.number("duration_ms", 1L)
                if (duration > 60_000L) throw ProtocolFailure("SR_REFERENCE_ACTIONS_INVALID", "swipe duration is too large")
                Action(type, action.number("delay_ms"), intArrayOf(
                    coordinate(action, "x1"), coordinate(action, "y1"),
                    coordinate(action, "x2"), coordinate(action, "y2"),
                ), duration)
            }
            "mark" -> {
                action.exactKeys(setOf("delay_ms", "type", "value"))
                Action(type, action.number("delay_ms"), intArrayOf(), marker = action.number("value"))
            }
            "back" -> {
                action.exactKeys(setOf("delay_ms", "type"))
                Action(type, action.number("delay_ms"), intArrayOf())
            }
            else -> throw ProtocolFailure("SR_REFERENCE_ACTIONS_INVALID", "action $index has unsupported type")
        }.also {
            if (it.delayMs > 10L * 60L * 1000L) {
                throw ProtocolFailure("SR_REFERENCE_ACTIONS_INVALID", "action delay is too large")
            }
        }
    }

    private fun coordinate(action: JObject, key: String): Int {
        val value = action.number(key)
        if (value > 16_383L) throw ProtocolFailure("SR_REFERENCE_ACTIONS_INVALID", "gesture coordinate is invalid")
        return value.toInt()
    }

    private fun executeActions(current: SrReferenceSession, actions: List<Action>) {
        try {
            for (action in actions) {
                if (action.delayMs > 0) Thread.sleep(action.delayMs)
                if (action.type != "mark") {
                    val phase = synchronized(lock) { current.actionsCompleted + 1 }
                    targetCommand(current, "MARK $phase")
                }
                val ok = when (action.type) {
                    "tap" -> SrReferenceAccessibilityService.tap(action.values[0], action.values[1])
                    "swipe" -> SrReferenceAccessibilityService.swipe(
                        action.values[0], action.values[1], action.values[2], action.values[3], action.durationMs,
                    )
                    "back" -> SrReferenceAccessibilityService.globalAction(AccessibilityService.GLOBAL_ACTION_BACK)
                    "mark" -> {
                        targetCommand(current, "MARK ${action.marker}")
                        true
                    }
                    else -> false
                }
                if (!ok) throw IllegalStateException("action was not completed")
                synchronized(lock) { current.actionsCompleted += 1 }
            }
            synchronized(lock) { if (current.state == "replaying") current.state = "running" }
        } catch (_: Throwable) {
            synchronized(lock) {
                current.state = "failed"
                current.failure = "SR_REFERENCE_ACTION_FAILED"
            }
        }
    }

    private fun requireSession(id: String): SrReferenceSession {
        val current = session
        if (current == null || current.id != id) {
            throw ProtocolFailure("SR_REFERENCE_SESSION_NOT_FOUND", "reference session is not retained")
        }
        return current
    }

    private fun sessionObject(current: SrReferenceSession, target: String?): JObject {
        val targetFields = target?.trim()?.split(' ')
        val trace = if (targetFields != null && targetFields.size == 5 && targetFields[0] == "OK") {
            jObject(
                "bytes" to jNumber(targetFields[1].toLong()),
                "capture_errors" to jNumber(targetFields[4].toLong()),
                "full" to jBool(targetFields[3] == "1"),
                "paused" to jBool(targetFields[2] == "1"),
            )
        } else JNull
        return jObject(
            "accessibility_ready" to jBool(SrReferenceAccessibilityService.isReady()),
            "actions_completed" to jNumber(current.actionsCompleted.toLong()),
            "actions_submitted" to jNumber(current.actionsSubmitted.toLong()),
            "failure" to (current.failure?.let(::jString) ?: JNull),
            "failure_reason" to (current.failureReason?.let(::jString) ?: JNull),
            "startup_stage" to jString(current.startupStage),
            "reference_installation" to installationStatus(current.packageName),
            "scenario" to jString(current.scenario),
            "session_id" to jString(current.id),
            "state" to jString(current.state),
            "game_process_ended" to jBool(current.gameProcessEnded),
            "gl_diagnostics" to (current.glStatus?.let { gl -> jObject(
                "enabled" to jBool(gl.enabled), "bytes" to jNumber(gl.bytes),
                "complete" to jBool(gl.complete), "capture_errors" to jNumber(gl.errors),
            ) } ?: JNull),
            "stop_stage" to (current.stopStage?.let(::jString) ?: JNull),
            "trace" to trace,
        )
    }

    private fun targetStart(current: SrReferenceSession) {
        val deadline = SystemClock.elapsedRealtime() + 5_000L
        var lastReason = "TARGET_UNAVAILABLE"
        while (SystemClock.elapsedRealtime() < deadline) {
            try {
                Socket().use { socket ->
                    socket.connect(InetSocketAddress(SR_REFERENCE_LOOPBACK, SR_REFERENCE_CONTROL_PORT), 500)
                    socket.soTimeout = 1_000
                    val output = BufferedOutputStream(socket.getOutputStream())
                    output.write("${current.token} START\n".toByteArray(Charsets.US_ASCII))
                    output.flush()
                    when (readLine(BufferedInputStream(socket.getInputStream()))) {
                        "OK" -> return
                        "ERR LATE" -> throw SrReferenceHandshakeFailure("TARGET_CAPTURE_WINDOW_CLOSED")
                        "ERR AUTH" -> throw SrReferenceHandshakeFailure("TARGET_TOKEN_REJECTED")
                        else -> throw SrReferenceHandshakeFailure("TARGET_START_REJECTED")
                    }
                }
            } catch (failure: Throwable) {
                lastReason = when (failure) {
                    is SrReferenceHandshakeFailure -> failure.reason
                    is ConnectException -> "TARGET_CONNECTION_REFUSED"
                    is SocketTimeoutException -> "TARGET_CONNECTION_TIMEOUT"
                    else -> "TARGET_TRANSPORT_FAILED"
                }
                Thread.sleep(100L)
            }
        }
        throw SrReferenceHandshakeFailure(lastReason)
    }

    private fun targetCommand(current: SrReferenceSession, command: String): String {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(SR_REFERENCE_LOOPBACK, SR_REFERENCE_CONTROL_PORT), 2_000)
            socket.soTimeout = 5_000
            val output = BufferedOutputStream(socket.getOutputStream())
            output.write("${current.token} $command\n".toByteArray(Charsets.US_ASCII))
            output.flush()
            val line = readLine(BufferedInputStream(socket.getInputStream()))
            if (!line.startsWith("OK ") && line != "OK") throw IllegalStateException("target rejected command")
            return line
        }
    }

    private fun referenceProcessExists(pid: Int): Boolean {
        try {
            Os.kill(pid, 0) // Existence probe only: never send a terminating signal across app UIDs.
            return true
        } catch (failure: ErrnoException) {
            return when (failure.errno) {
                OsConstants.ESRCH -> false
                OsConstants.EPERM -> true
                else -> throw failure
            }
        }
    }

    private fun targetRead(current: SrReferenceSession, offset: Long, length: Int, stream: String): SrReferenceChunk {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(SR_REFERENCE_LOOPBACK, SR_REFERENCE_CONTROL_PORT), 2_000)
            socket.soTimeout = 10_000
            val output = BufferedOutputStream(socket.getOutputStream())
            val payloads = stream != "trace"
            val command = when(stream) { "payloads" -> "READ_PAYLOADS"; "gl" -> "READ_GL"; else -> "READ" }
            output.write("${current.token} $command $offset $length\n".toByteArray(Charsets.US_ASCII))
            output.flush()
            val input = BufferedInputStream(socket.getInputStream())
            val line = readLine(input)
            val fields = line.split(' ')
            if (fields.size != (if (payloads) 5 else 2) || fields[0] != "OK")
                throw ProtocolFailure("SR_REFERENCE_TARGET_PROTOCOL", "capture response is invalid")
            val count = fields[1].toIntOrNull()
                ?: throw ProtocolFailure("SR_REFERENCE_TARGET_PROTOCOL", "trace shim returned an invalid length")
            if (count !in 0..length) throw ProtocolFailure("SR_REFERENCE_TARGET_PROTOCOL", "trace shim length is invalid")
            val total = if (payloads) fields[2].toLongOrNull() else 0L
            val errors = if (payloads) fields[4].toLongOrNull() else 0L
            if (total == null || errors == null || total !in 0..(64L * 1024 * 1024) || errors < 0 ||
                (payloads && fields[3] !in setOf("0", "1")))
                throw ProtocolFailure("SR_REFERENCE_TARGET_PROTOCOL", "capture status is invalid")
            val result = ByteArray(count)
            var read = 0
            while (read < count) {
                val amount = input.read(result, read, count - read)
                if (amount < 0) throw ProtocolFailure("TRANSPORT_TRUNCATED", "trace shim response is truncated")
                read += amount
            }
            return SrReferenceChunk(result, total, payloads && fields[3] == "1", errors)
        }
    }

    private fun readLine(input: BufferedInputStream): String {
        val bytes = java.io.ByteArrayOutputStream()
        while (bytes.size() < 256) {
            val next = input.read()
            if (next < 0) throw IllegalStateException("target response is truncated")
            if (next == '\n'.code) return bytes.toByteArray().toString(Charsets.US_ASCII)
            if (next != '\r'.code) bytes.write(next)
        }
        throw IllegalStateException("target response is oversized")
    }

    override fun close() {
        executor.shutdownNow()
    }
}
