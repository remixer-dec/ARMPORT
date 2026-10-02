Plain SR-E4 game compatibility host

This shell carries the public engine-facing fields and methods from the supplied
`/workspace/android-mod-starter/src/app/src/main/kotlin/com/taleworlds/mbwarband/game/GameActivity.kt`.
That source already uses unpacked `/sdcard/mnb/main` and `/sdcard/mnb/patch` data,
preloads FMOD, and implements `play_intro_video()` as an empty method. The host
loads the two game libraries directly. It includes no mod runtime or launcher.

The entry class, sharedUserId and versionCode71 preserve update compatibility with the installed
SR APK and its capture commands. This does not edit the parallel app's version2
project. Its min/target24/29 follow the supplied source's storage contract.

This is a new Java app input, not a translation waiver. Rebind D5/native-product
evidence to its APK. The historical E1 traces used another Java input and remain
useful diagnostics; full parity needs reference traces with this same host.
Native lifecycle callbacks and translation guards retain their contracts.
