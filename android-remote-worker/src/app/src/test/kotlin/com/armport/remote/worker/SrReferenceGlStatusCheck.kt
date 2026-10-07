package com.armport.remote.worker
internal fun checkReferenceGlStatus() {
    check(parseReferenceGlStatus("OK 1 48 0 0") == SrReferenceGlStatus(true,48,false,0))
    check(parseReferenceGlStatus("OK 1 232 1 0") == SrReferenceGlStatus(true,232,true,0))
    check(!parseReferenceGlStatus("OK 0 0 0 0").enabled)
    val rejected = retainedReferenceGlStatus(SrReferenceGlStatus(true,232,false,1), SrReferenceChunk(ByteArray(0),232,false,4))
    check(!rejected.complete && rejected.errors == 4L)
    val completeWithGlobalErrors = retainedReferenceGlStatus(SrReferenceGlStatus(true,232,true,0), SrReferenceChunk(ByteArray(0),232,true,2))
    check(completeWithGlobalErrors.complete && completeWithGlobalErrors.errors == 2L)
    for (bad in listOf(SrReferenceChunk(ByteArray(0),233,false,4), SrReferenceChunk(ByteArray(0),232,true,4), SrReferenceChunk(ByteArray(0),232,false,0)))
        check(runCatching { retainedReferenceGlStatus(SrReferenceGlStatus(true,232,false,1),bad) }.isFailure)
    for (bad in listOf("OK 1 47 1 0", "OK 1 67108865 1 0", "OK 0 48 1 0", "OK 2 48 1 0", "OK 1 48 2 0", "OK 1 48 1 -1", "OK 1 48 1", "ERR COMMAND"))
        check(runCatching { parseReferenceGlStatus(bad) }.isFailure)
    println("SR reference GL status: PASS bounded_enabled_finalized malformed=8")
}
