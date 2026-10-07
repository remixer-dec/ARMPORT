package com.armport.remote.worker

internal fun checkReferencePackage() {
    for (legacy in listOf(false, true)) {
        check(selectReferencePackage { it == "com.armport.reference.warband" || legacy } ==
            "com.armport.reference.warband")
        check(selectReferencePackage { it == "com.taleworlds.mbwarband" && legacy } ==
            "com.taleworlds.mbwarband")
    }
    println("SR reference package: PASS dedicated=preferred legacy=compatible")
}
