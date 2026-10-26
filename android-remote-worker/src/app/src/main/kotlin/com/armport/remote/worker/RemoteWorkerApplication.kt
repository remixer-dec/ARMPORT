package com.armport.remote.worker

import android.app.Application
import java.io.File
import java.security.SecureRandom

class RemoteWorkerApplication : Application() {
    private var server: ExecutionWorkerServer? = null
    private var startupFailure: String? = null

    override fun onCreate() {
        super.onCreate()
        try {
            // The worker's socket policy is IPv4-only. This property also
            // prevents the Java networking stack from selecting AF_INET6 for
            // any future control socket.
            System.setProperty("java.net.preferIPv4Stack", "true")
            val token = provisionedToken()
            WorkerConfig.loadOracleCensusBindings(assets.open("census-bindings.json").use { it.readBytes() })
            WorkerConfig.loadRuntimeCensusBindings(File(filesDir, "census-bindings-runtime.json"))
            server = ExecutionWorkerServer(this, token, applicationInfo.nativeLibraryDir).also { it.start() }
        } catch (error: Throwable) {
            startupFailure = error.message ?: "worker is unavailable"
        }
    }

    @Synchronized
    fun statusText(): String {
        val failure = startupFailure
        return if (failure != null) {
            "ARMport remote worker\n\nUNAVAILABLE\n$failure"
        } else {
            val active = server ?: return "ARMport remote worker\n\nUNAVAILABLE"
            val stats = active.stats()
            "ARMport remote worker\n\n${if (active.isOperational()) "CONTROL READY" else "UNAVAILABLE"}\n" +
                "Bind: ${stats.boundInterface} ${stats.boundAddress}:${active.port}\n" +
                "IPv6 listener: ${if (stats.ipv6Listener) "yes" else "disabled"}\n" +
                "Authentication: configured\n" +
                "Profile: ${WorkerConfig.providerProfile}\n" +
                "ABI: ${WorkerConfig.fixtureAbiVersion}\n" +
                "Mode: ARM32 ARM\n" +
                "Execution: ${if (stats.executionAvailable) "available" else "UNSUPPORTED"} [${stats.readinessCode}" +
                "${stats.readinessProbeReasonCode?.let { ": $it" } ?: ""}]\n\n" +
                "Requests: ${stats.requests}\n" +
                "Jobs accepted: ${stats.acceptedJobs}\n" +
                "Native worker count: ${active.schedulingStatus().number("worker_count")}\n" +
                "Queued / running: ${stats.queuedJobs} / ${stats.runningJobs}\n" +
                "Completed: ${stats.completedJobs}\n" +
                "Failed: ${stats.failedJobs}\n" +
                "Cancelled: ${stats.cancelledJobs}"
        }
    }

    @Synchronized
    fun selectedInterfaceName(): String? = selectedNetworkInterface(filesDir)

    @Synchronized
    fun workerCount(): Int = server?.schedulingStatus()?.number("worker_count")?.toInt() ?: 4

    @Synchronized
    fun configureWorkerCount(count: Int): String? = try {
        (server ?: error("worker unavailable")).configureWorkerCount(count)
        null
    } catch (failure: Exception) {
        failure.message ?: "worker count could not be changed"
    }

    @Synchronized
    fun configureInterface(interfaceName: String?): Boolean {
        if (interfaceName != null && availableNetworkInterfaceChoices().none { it.interfaceName == interfaceName }) {
            return false
        }
        val file = File(filesDir, "network-interface")
        val oldName = selectedNetworkInterface(filesDir)
        if (oldName == interfaceName && server?.isOperational() == true) return true
        try {
            server?.close()
        } catch (error: Exception) {
            startupFailure = error.message ?: "worker could not stop"
            return false
        }
        server = null
        startupFailure = null
        return try {
            writeSelectedInterface(file, interfaceName)
            server = ExecutionWorkerServer(this, provisionedToken(), applicationInfo.nativeLibraryDir).also { it.start() }
            true
        } catch (error: Throwable) {
            startupFailure = error.message ?: "worker is unavailable"
            // Keep the prior configured listener recoverable after an invalid
            // interface choice or a bind race.
            runCatching { writeSelectedInterface(file, oldName) }
            runCatching {
                server = ExecutionWorkerServer(this, provisionedToken(), applicationInfo.nativeLibraryDir).also { it.start() }
                startupFailure = null
            }
            false
        }
    }

    @Synchronized
    fun stopServer() {
        server?.close()
        server = null
    }

    private fun writeSelectedInterface(file: File, interfaceName: String?) {
        if (interfaceName == null) {
            if (file.exists() && !file.delete()) error("could not clear selected interface")
        } else {
            durableReplace(file, interfaceName.toByteArray(Charsets.US_ASCII))
        }
    }

    override fun onTerminate() {
        stopServer()
        super.onTerminate()
    }

    private fun provisionedToken(): String {
        val tokenFile = File(filesDir, "auth-token")
        if (tokenFile.isFile) {
            val token = tokenFile.readText(Charsets.US_ASCII).trim()
            if (token.length in 32..128 && token.all { it in "0123456789abcdef" }) return token
            throw IllegalStateException("authentication token is malformed")
        }
        val bytes = ByteArray(32)
        SecureRandom().nextBytes(bytes)
        val token = bytes.hex()
        durableReplace(tokenFile, token.toByteArray(Charsets.US_ASCII))
        return token
    }
}
