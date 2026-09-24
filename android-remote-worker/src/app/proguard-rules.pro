# AGP generates keep rules for manifest components, including MainActivity.
# Add rules here only for code accessed through reflection.
# The native adapter is looked up by its stable JNI symbol names.
-keep class com.armport.remote.worker.Arm32Adapter { *; }
-keep class com.armport.remote.worker.RemoteWorkerApplication { *; }
-keep class com.armport.remote.worker.WorkerService { *; }
-keep class com.armport.remote.worker.MainActivity { *; }
-keep class com.armport.remote.worker.ProtocolFailure { *; }
