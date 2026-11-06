package com.armport.remote.worker

import android.system.Os
import android.system.OsConstants
import java.io.File
import java.io.FileOutputStream

internal fun syncDirectory(directory: File) {
    val fd = Os.open(directory.path, OsConstants.O_RDONLY, 0)
    try {
        Os.fsync(fd)
    } finally {
        Os.close(fd)
    }
}

internal fun readBounded(file: File, limit: Int): ByteArray {
    require(file.isFile && file.length() <= limit.toLong()) { "stored record exceeds its limit or is unavailable" }
    return file.inputStream().use { input ->
        val output = java.io.ByteArrayOutputStream(minOf(file.length().toInt(), 8192))
        val buffer = ByteArray(8192)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            require(output.size().toLong() + count <= limit.toLong()) { "stored record exceeds its limit" }
            output.write(buffer, 0, count)
        }
        output.toByteArray()
    }
}

// Callers serialize writes and stop serving if a commit has an ambiguous result.
internal fun durableReplace(file: File, bytes: ByteArray) {
    val directory = file.parentFile ?: error("record has no parent directory")
    val temporary = File(directory, "${file.name}.pending")
    val directoryFd = Os.open(directory.path, OsConstants.O_RDONLY, 0)
    try {
        FileOutputStream(temporary).use { output ->
            output.write(bytes)
            output.fd.sync()
        }
        Os.rename(temporary.path, file.path)
        Os.fsync(directoryFd)
    } finally {
        Os.close(directoryFd)
    }
}
