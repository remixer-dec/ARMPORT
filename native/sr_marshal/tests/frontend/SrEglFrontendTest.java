import java.util.ArrayList;
import java.util.List;
import javax.microedition.khronos.egl.EGL10;
import javax.microedition.khronos.egl.EGL11;
import org.armport.runtime.SrEgl;

public final class SrEglFrontendTest {
    static int checks;
    private static native void setCurrent(long display, long context);
    static final class Handle {
        final long value;
        Handle(long value) { this.value = value; }
        @Override public boolean equals(Object obj) { return obj instanceof Handle && ((Handle) obj).value == value; }
        @Override public int hashCode() { return Long.hashCode(value); }
    }
    public static final class Provider implements EGL11 {
        long next = 1000;
        int calls, error = 0x3000;
        boolean fail, throwNext;
        final ThreadLocal<Object> current = new ThreadLocal<>();
        @Override public Object eglGetDisplay(Object obj) { return new Handle(13); }
        @Override public Object eglCreateContext(Object d, Object cfg, Object share, int[] attrs) {
            ++calls;return fail ? EGL_NO_CONTEXT : new Handle(next++);
        }
        @Override public boolean eglMakeCurrent(Object d, Object draw, Object read, Object c) {
            ++calls;if (fail) return false;
            current.set(c);
            setCurrent(((Handle) d).value, c == EGL_NO_CONTEXT ? 0 : ((Handle) c).value);
            return true;
        }
        @Override public boolean eglDestroyContext(Object d, Object c) { ++calls;return !fail; }
        @Override public boolean eglTerminate(Object d) { ++calls;return !fail; }
        @Override public int eglGetError() { ++calls;int result = error;error = 0x3000;return result; }
        @Override public boolean eglSwapBuffers(Object d, Object s) {
            ++calls;if (throwNext) throw new UnsupportedOperationException("provider exception");return !fail;
        }
        @Override public boolean eglSurfaceAttrib(Object d, Object s, int a, int v) { ++calls;return !fail; }
    }
    static void check(boolean value) { if (!value) throw new AssertionError("check " + checks);++checks; }
    static void reject(Class<? extends Throwable> type, Runnable work) {
        try { work.run();throw new AssertionError("expected " + type); }
        catch (Throwable failure) { if (!type.isInstance(failure)) throw failure; }
        ++checks;
    }
    static void adapter() throws Exception {
        List<long[]> events = new ArrayList<>();
        SrEgl.Session session = new SrEgl.Session((e,d,c,s) -> { events.add(new long[]{e,d,c,s});return 0; });
        Provider nativeEgl = new Provider();
        EGL10 egl = (EGL10) session.wrap(nativeEgl);
        EGL10 second = (EGL10) session.wrap(nativeEgl);
        check(egl instanceof EGL11);
        check(session.wrap(egl) == egl);
        reject(IllegalArgumentException.class, () -> SrEgl.wrap(egl));
        reject(IllegalArgumentException.class, () -> session.wrap(new Object()));
        Object d = egl.eglGetDisplay(null), alias = second.eglGetDisplay(null);
        check(d != alias && d.equals(alias));
        Object root = egl.eglCreateContext(d, null, EGL10.EGL_NO_CONTEXT, null);
        Object child = second.eglCreateContext(alias, null, root, null);
        check(events.size() == 2);
        check(events.get(0)[0] == 0 && events.get(0)[3] == 0);
        check(events.get(0)[1] == events.get(1)[1] && events.get(0)[2] == events.get(1)[3]);
        check(egl.eglMakeCurrent(d, null, null, child));
        check(events.get(2)[0] == 2 && events.get(2)[2] == events.get(1)[2]);
        int count = events.size();
        nativeEgl.error = 0x3009;
        check(egl.eglSwapBuffers(d, null));
        check(((EGL11) egl).eglSurfaceAttrib(d, null, 1, 2));
        check(events.size() == count && nativeEgl.error == 0x3009);
        check(egl.eglGetError() == 0x3009 && egl.eglGetError() == 0x3000);
        nativeEgl.fail = true;
        check(egl.eglCreateContext(d, null, root, null) == EGL10.EGL_NO_CONTEXT);
        check(!egl.eglMakeCurrent(d, null, null, root));
        check(!egl.eglDestroyContext(d, root));check(!egl.eglTerminate(d));
        check(events.size() == count);
        nativeEgl.fail = false;
        int calls = nativeEgl.calls;
        reject(IllegalStateException.class, () -> egl.eglCreateContext(d, null, new Handle(99), null));
        reject(IllegalStateException.class, () -> egl.eglMakeCurrent(d, null, null, new Handle(99)));
        reject(IllegalStateException.class, () -> egl.eglDestroyContext(d, new Handle(99)));
        check(nativeEgl.calls == calls);
        nativeEgl.throwNext = true;
        reject(UnsupportedOperationException.class, () -> egl.eglSwapBuffers(d, null));
        nativeEgl.throwNext = false;
        check(egl.equals(egl) && !egl.equals(second) && egl.hashCode() == System.identityHashCode(egl));
        check(egl.toString().equals("SR EGL10 frontend"));
        check(egl.eglDestroyContext(d, child));
        check(events.get(events.size()-1)[0] == 1);
        check(egl.eglMakeCurrent(d, null, null, EGL10.EGL_NO_CONTEXT));
        check(events.get(events.size()-1)[2] == 0);
        session.releasedThread(d);check(events.get(events.size()-1)[2] == 0);
        check(egl.eglTerminate(d));check(events.get(events.size()-1)[0] == 3);
        long oldDisplay = events.get(events.size()-1)[1];
        root = egl.eglCreateContext(d, null, EGL10.EGL_NO_CONTEXT, null);
        check(events.get(events.size()-1)[1] != oldDisplay);
        check(egl.eglDestroyContext(d, root));check(egl.eglTerminate(d));
        SrEgl.Session rejected = new SrEgl.Session((e,di,c,s) -> 23);
        EGL10 broken = (EGL10) rejected.wrap(new Provider());
        reject(IllegalStateException.class, () -> broken.eglCreateContext(d, null, EGL10.EGL_NO_CONTEXT, null));
        reject(IllegalStateException.class, () -> broken.eglSwapBuffers(d, null));
    }
    static void realJni() throws Exception {
        java.lang.reflect.Method event = SrEgl.class.getDeclaredMethod("nativeEvent", int.class, long.class, long.class, long.class);
        event.setAccessible(true); // our own class, never platform handle internals
        check(((Integer) event.invoke(null, 0, -1L, 1L, 0L)) != 0);
        check(((Integer) event.invoke(null, 0, 1L, -1L, 0L)) != 0);
        check(((Integer) event.invoke(null, 0, 1L, 1L, -1L)) != 0);
        check(((Integer) event.invoke(null, 99, 1L, 1L, 0L)) != 0);
        Provider nativeEgl = new Provider();
        EGL10 egl = (EGL10) SrEgl.wrap(nativeEgl);
        Object d = egl.eglGetDisplay(null);
        Object root = egl.eglCreateContext(d, null, EGL10.EGL_NO_CONTEXT, null);
        Object child = egl.eglCreateContext(d, null, root, null);
        check(egl.eglMakeCurrent(d, null, null, child)); // native parent never bound
        check(egl.eglDestroyContext(d, root));
        check(egl.eglDestroyContext(d, child)); // deferred until successful unbind
        check(egl.eglMakeCurrent(d, null, null, EGL10.EGL_NO_CONTEXT));
        check(egl.eglTerminate(d));
        Object released = egl.eglCreateContext(d, null, EGL10.EGL_NO_CONTEXT, null);
        check(egl.eglMakeCurrent(d, null, null, released));check(egl.eglDestroyContext(d, released));
        setCurrent(((Handle) d).value, 0); // external successful eglReleaseThread
        SrEgl.releasedThread(d);check(egl.eglTerminate(d));
        Object next = egl.eglCreateContext(d, null, EGL10.EGL_NO_CONTEXT, null);
        Thread thread = new Thread(() -> {
            check(egl.eglMakeCurrent(d, null, null, next));
            check(egl.eglDestroyContext(d, next));
            // Native pthread destructor releases the pending current context.
        });
        final Throwable[] failure = {null};
        thread.setUncaughtExceptionHandler((t, f) -> failure[0] = f);
        thread.start();thread.join();check(failure[0] == null);
        check(egl.eglTerminate(d));
    }
    public static void main(String[] args) throws Exception {
        System.load(args[0]);adapter();realJni();
        System.out.println("category=FRONTEND_EGL checks=" + checks + " decision=PASS");
    }
}
