# Frontend EGL registration

Compile `org/armport/runtime/SrEgl.java` with the current frontend sources.
After loading and initializing the product's SR runtime owner, wrap the EGL
interface at acquisition, before creating any context:

```java
import org.armport.runtime.SrEgl;

EGL10 egl = (EGL10) SrEgl.wrap(EGLContext.getEGL());
```

Use that decorated interface for every create/share, make-current, destroy and
terminate operation. One default session spans repeated wrappers and render
threads. The proxy preserves the public EGL10/EGL11 interfaces and their return
values and exceptions. It observes successful lifecycle operations only and
does not consume EGL errors. It does not reflect Android implementation fields.
Unknown sharing/binding contexts are rejected before changing native state.
If registration fails after a successful EGL operation, the session is poisoned:
stop guest entry and report the failure. Do not catch and continue rendering.

The native service binds opaque Java context tokens to the actual calling
thread's EGL handles after make-current. Sharing parents can be registered
before their first bind. Native destruction is deferred while a context is
current; SR thread-exit cleanup releases its binding bookkeeping. For a
successful external `eglReleaseThread`, call `SrEgl.releasedThread(display)` on
that same thread. EGL10 itself has no release-thread method. Public
`SrEgl.Session(Events)` supports hosts that supply their own registration edge.

New native product kits with `gl_buffer_shadows=tracked_cpu_uploads_v1` publish
the integration declaration as `native-integration.json`'s `frontend_egl` field.
The generated owner wrapper includes `frontend/sr_gl_frontend_jni.c` and exports
`Java_org_armport_runtime_SrEgl_nativeEvent`. Keep this bridge in the frontend's
original native owner when moving runtime services to a launcher DSO; it calls
the launcher's exported `sr_rt_gl_frontend_event`. Do not load a second runtime
owner. Native recipes compile the bridge with NDK JNI headers. The standalone
guest marshal compile gate deliberately excludes frontend sources.

If shrinking/obfuscating the frontend, preserve the JNI class and method names:

```proguard
-keep class org.armport.runtime.SrEgl {
    private static native int nativeEvent(int, long, long, long);
}
```

OES-only fallback needs complete tracked CPU buffer contents. Every imported
buffer upload and deletion must use the new plan's generated edges, across all
sharing contexts. Before native frontend/mod code writes a buffer outside those
edges, call `sr_rt_gl_external_buffer_write(object)` on its current context and
check the returned trap reason. It revokes guest leases and complete shadows;
the caller still owns the native write/unmap. A complete later tracked upload
can establish new contents. GPU/copy-capable sharing contexts permanently
disable CPU shadows for that share group; readable-range snapshots remain
available when advertised. There are no GPU vendor-name rules.

This adapter is source infrastructure. DMTest's recovered Java startup must
still adopt the acquisition hook and complete its source-bound JNI/startup
contract before an official APK build. Retained DEX is not a replacement for
compiling these current sources. No APK or device validation is implied.
