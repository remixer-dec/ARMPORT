package com.armport.remote.worker

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.util.Base64
import java.io.BufferedInputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom

/** Generic same-signer archive transport; roots belong to the target's manifest. */
internal class SrDataBackupController(context: Context) {
    private val context = context.applicationContext
    private var id: String? = null
    private var token: String? = null
    private var finished = false
    private val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))

    @Synchronized fun active(): Boolean = id != null && !finished

    @Suppress("DEPRECATION")
    @Synchronized fun begin(body: ByteArray): JObject {
        val request = parseCanonicalJson(body, "game data backup", 2048)
            .exactKeys(setOf("package", "backup_id"))
        val target = request.string("package", 192)
        val requestedId = request.string("backup_id", 80)
        if (!target.matches(Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")) ||
            !requestedId.matches(Regex("backup-[A-Za-z0-9_-]{1,64}")))
            throw ProtocolFailure("BACKUP_REQUEST_INVALID", "backup target or label is invalid")
        if (id == requestedId) return status()
        if (active()) throw ProtocolFailure("BACKUP_ACTIVE", "finish the owned backup first")
        val manager = context.packageManager
        if (manager.checkSignatures(context.packageName, target) != PackageManager.SIGNATURE_MATCH)
            throw ProtocolFailure("BACKUP_SIGNER_MISMATCH", "backup helper must have the worker signer")
        val component = ComponentName(target, "com.armport.reference.DataBackupActivity")
        val activity = try { manager.getActivityInfo(component, 0) }
            catch (_: PackageManager.NameNotFoundException) {
                throw ProtocolFailure("BACKUP_HELPER_NOT_INSTALLED", "install the reference backup update without clearing data")
            }
        if (!activity.enabled || !activity.exported || activity.permission != "com.armport.reference.DATA_BACKUP")
            throw ProtocolFailure("BACKUP_HELPER_INVALID", "backup helper must be signature protected")
        val newToken = ByteArray(32).also(SecureRandom()::nextBytes).hex()
        context.startActivity(Intent().apply {
            this.component = component
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            putExtra("com.armport.backup.TOKEN", newToken)
            putExtra("com.armport.backup.ID", requestedId)
        })
        id = requestedId; token = newToken; finished = false
        return jObject("backup_id" to jString(requestedId), "state" to jString("starting"))
    }

    private fun connect(): Socket = Socket().apply {
        connect(InetSocketAddress(loopback, 49323), 2_000)
        soTimeout = 10_000
    }

    private fun send(socket: Socket, command: String) {
        val ownedToken = token ?: throw ProtocolFailure("BACKUP_NOT_STARTED", "start a backup first")
        socket.getOutputStream().apply {
            write("$ownedToken $command\n".toByteArray(Charsets.US_ASCII)); flush()
        }
    }

    private fun line(input: BufferedInputStream): ByteArray {
        val bytes = java.io.ByteArrayOutputStream()
        while (bytes.size() < 4096) {
            val value = input.read()
            if (value < 0) throw ProtocolFailure("BACKUP_TRUNCATED", "backup helper response is truncated")
            if (value == '\n'.code) return bytes.toByteArray()
            bytes.write(value)
        }
        throw ProtocolFailure("BACKUP_RESPONSE_INVALID", "backup helper response is oversized")
    }

    @Synchronized fun status(): JObject {
        val ownedId = id ?: return jObject("backup_id" to JNull, "state" to jString("none"))
        if (finished) return jObject("backup_id" to jString(ownedId), "state" to jString("closed"))
        try {
            connect().use { socket ->
                send(socket, "STATUS")
                val result = parseCanonicalJson(line(BufferedInputStream(socket.getInputStream())), "backup status", 4096)
                    .exactKeys(setOf("backup_id", "state", "reason_code", "archive_bytes", "archive_sha256"))
                if (result.string("backup_id") != ownedId || result.number("archive_bytes") < 0 ||
                    result.string("state") !in setOf("preparing", "streaming", "complete", "failed"))
                    throw ProtocolFailure("BACKUP_RESPONSE_INVALID", "backup helper status is invalid")
                return result
            }
        } catch (_: java.net.ConnectException) {
            return jObject("backup_id" to jString(ownedId), "state" to jString("starting"))
        }
    }

    @Synchronized fun read(body: ByteArray): JObject {
        val request = parseCanonicalJson(body, "backup read", 2048).exactKeys(setOf("backup_id", "offset", "length"))
        val offset = request.number("offset")
        val length = request.number("length")
        if (request.string("backup_id") != id || finished || offset < 0 || length !in 1..(256L * 1024))
            throw ProtocolFailure("BACKUP_RANGE_INVALID", "backup identity or byte range is invalid")
        connect().use { socket ->
            send(socket, "READ $offset $length")
            val input = BufferedInputStream(socket.getInputStream())
            val header = line(input).toString(Charsets.US_ASCII).split(' ')
            val count = if (header.size == 2 && header[0] == "OK") header[1].toIntOrNull() else null
            if (count == null || count !in 0..length.toInt())
                throw ProtocolFailure("BACKUP_RESPONSE_INVALID", "backup helper returned an invalid length")
            val bytes = ByteArray(count)
            var consumed = 0
            while (consumed < count) {
                val amount = input.read(bytes, consumed, count - consumed)
                if (amount < 0) throw ProtocolFailure("BACKUP_TRUNCATED", "backup chunk is truncated")
                consumed += amount
            }
            return jObject("backup_id" to jString(id!!), "offset" to jNumber(offset),
                "bytes_base64" to jString(Base64.encodeToString(bytes, Base64.NO_WRAP)), "count" to jNumber(count.toLong()))
        }
    }

    @Synchronized fun close(body: ByteArray): JObject {
        val request = parseCanonicalJson(body, "backup close", 2048).exactKeys(setOf("backup_id"))
        if (request.string("backup_id") != id) throw ProtocolFailure("BACKUP_IDENTITY_INVALID", "backup identity is invalid")
        connect().use { socket ->
            send(socket, "CLOSE")
            if (line(BufferedInputStream(socket.getInputStream())).toString(Charsets.US_ASCII) != "OK")
                throw ProtocolFailure("BACKUP_CLOSE_REJECTED", "backup is not complete")
        }
        finished = true
        return status()
    }
}
