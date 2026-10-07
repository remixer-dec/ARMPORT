package com.armport.remote.worker

/** Prefer the isolated reference without changing legacy worker clients. */
internal fun selectReferencePackage(installed: (String) -> Boolean): String =
    if (installed("com.armport.reference.warband")) "com.armport.reference.warband"
    else "com.taleworlds.mbwarband"
