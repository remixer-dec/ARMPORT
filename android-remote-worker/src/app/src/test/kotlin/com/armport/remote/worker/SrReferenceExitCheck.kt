package com.armport.remote.worker

internal fun checkReferenceExit() {
    val process = parseReferenceProcess("OK 1234 10123", 10123, 5678)
    check(process == SrReferenceProcess(1234, 10123))
    for (reply in listOf("OK", "OK 1234", "ERR 1234 10123", "OK 1234 10124",
                         "OK 5678 10123", "OK 0 10123", "OK -1 10123", "OK 1 10123",
                         "OK 2147483648 10123", "OK 1234 10123 extra")) {
        check(runCatching { parseReferenceProcess(reply, 10123, 5678) }.isFailure)
    }
    for (delay in listOf(0L, 1L, 200L, 20_000L)) {
        var elapsed = 0L
        var probes = 0
        awaitReferenceProcessExit(process, { pid ->
            check(pid == process.pid); probes++; elapsed < delay
        }, { elapsed }, { elapsed += it })
        check(elapsed >= delay && probes > 0)
    }
    var elapsed = 0L
    check(runCatching {
        awaitReferenceProcessExit(process, { true }, { elapsed }, { elapsed += it }, 200L)
    }.isFailure)
    check(elapsed == 200L)
    // Permission/transport failures cannot masquerade as an absent process.
    check(runCatching {
        awaitReferenceProcessExit(process, { error("probe failed") }, { 0L }, { error("must not wait") })
    }.isFailure)
    check(runCatching {
        awaitReferenceProcessExit(process, { true }, { 0L }, { throw InterruptedException() })
    }.isFailure)
    println("SR reference exit: PASS identity=bound acknowledgement_is_not_exit=checked delayed_exit=checked")
}
