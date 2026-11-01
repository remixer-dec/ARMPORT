package org.armport.runtime;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

/** Decorates an EGL10/EGL11 frontend's public interface. No private Android
 * handle fields or modified platform classes are needed. Load and initialize
 * the SR runtime owner before wrapping the frontend's EGLContext.getEGL(). */
public final class SrEgl {
    private SrEgl() {}
    private static final int CREATE = 0, DESTROY = 1, CURRENT = 2, TERMINATE = 3;
    private static final AtomicLong NEXT = new AtomicLong(1);
    private static native int nativeEvent(int event, long display, long context, long share);
    private static final Session DEFAULT = new Session(SrEgl::nativeEvent);

    /** Example: EGL10 egl = (EGL10) SrEgl.wrap(EGLContext.getEGL()); */
    public static Object wrap(Object egl) { return DEFAULT.wrap(egl); }
    public static void releasedThread(Object display) { DEFAULT.releasedThread(display); }

    public interface Events {
        int event(int event, long display, long context, long share);
    }

    /** A session spans all frontend EGL wrappers and render threads using one
     * SR runtime owner. Injectable events support native hosts and fixtures. */
    public static final class Session {
        private final Events events;
        // EGL handle wrappers define public equality; getDisplay can return
        // distinct Java objects for the same display. Never use private fields.
        private final Map<Object, Long> displays = new HashMap<>();
        private final Map<Object, Context> contexts = new HashMap<>();
        private boolean failed;

        public Session(Events events) {
            if (events == null) throw new NullPointerException("events");
            this.events = events;
        }

        public Object wrap(Object egl) {
            if (egl == null) throw new NullPointerException("egl");
            if (Proxy.isProxyClass(egl.getClass())) {
                InvocationHandler h = Proxy.getInvocationHandler(egl);
                if (h instanceof Adapter) {
                    if (((Adapter) h).session != this)
                        throw new IllegalArgumentException("EGL belongs to another SR session");
                    return egl;
                }
            }
            Set<Class<?>> api = new LinkedHashSet<>();
            for (Class<?> c = egl.getClass(); c != null; c = c.getSuperclass())
                for (Class<?> i : c.getInterfaces()) collect(i, api);
            Class<?> egl10 = null;
            for (Class<?> i : api)
                if (i.getName().equals("javax.microedition.khronos.egl.EGL10")) egl10 = i;
            if (egl10 == null) throw new IllegalArgumentException("EGL10 interface required");
            try {
                Object noContext = egl10.getField("EGL_NO_CONTEXT").get(null);
                return Proxy.newProxyInstance(egl10.getClassLoader(), api.toArray(new Class<?>[0]),
                        new Adapter(this, egl, noContext));
            } catch (ReflectiveOperationException e) {
                throw new IllegalArgumentException("EGL10 public constants unavailable", e);
            }
        }

        private static void collect(Class<?> api, Set<Class<?>> result) {
            if (!api.getName().startsWith("javax.microedition.khronos.egl.")) return;
            if (result.add(api)) for (Class<?> parent : api.getInterfaces()) collect(parent, result);
        }

        private static long token() {
            long value = NEXT.getAndIncrement();
            if (value <= 0) throw new IllegalStateException("SR EGL token capacity exhausted");
            return value;
        }

        private long display(Object display) {
            Long value = displays.get(display);
            if (value == null) { value = token(); displays.put(display, value); }
            return value;
        }

        private Context context(Object context, Object display) {
            Context c = contexts.get(context);
            if (c == null || !c.display.equals(display))
                throw new IllegalStateException("EGL context was not created through this SR session");
            return c;
        }

        private void report(int event, long display, long context, long share) {
            // After a successful EGL operation, a registration failure cannot
            // be hidden. Poison the session; the caller must stop guest entry.
            try {
                int status = events.event(event, display, context, share);
                if (status != 0) throw new IllegalStateException("SR EGL registration failed: " + status);
            } catch (RuntimeException | Error failure) {
                failed = true;
                throw failure;
            }
        }

        /** Call on the render thread after a successful external
         * eglReleaseThread. EGL10 itself does not expose that EGL 1.2 API. */
        public synchronized void releasedThread(Object display) {
            if (failed) throw new IllegalStateException("SR EGL session failed");
            report(CURRENT, display(display), 0, 0);
        }
    }

    private static final class Context {
        final long token;
        final Object display;
        Context(long token, Object display) { this.token = token; this.display = display; }
    }

    private static final class Adapter implements InvocationHandler {
        final Session session;
        final Object egl, noContext;
        Adapter(Session session, Object egl, Object noContext) {
            this.session = session; this.egl = egl; this.noContext = noContext;
        }
        private boolean absent(Object context) { return context == null || noContext.equals(context); }

        @Override public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            String name = method.getName();
            if (method.getDeclaringClass() == Object.class) {
                if (name.equals("equals")) return proxy == args[0];
                if (name.equals("hashCode")) return System.identityHashCode(proxy);
                if (name.equals("toString")) return "SR EGL10 frontend";
            }
            boolean create = name.equals("eglCreateContext"), destroy = name.equals("eglDestroyContext");
            boolean current = name.equals("eglMakeCurrent"), terminate = name.equals("eglTerminate");
            synchronized (session) {
                if (session.failed) throw new IllegalStateException("SR EGL session failed");
                // Reject unknown sharing/binding before changing native state.
                if (create && !absent(args[2])) session.context(args[2], args[0]);
                if (current && !absent(args[3])) session.context(args[3], args[0]);
                if (destroy && !absent(args[1])) session.context(args[1], args[0]);
            }
            Object result;
            // EGL calls must not hold the session lock: another render thread
            // may need to unbind while this call waits on the driver.
            try { result = method.invoke(egl, args); }
            catch (InvocationTargetException failure) { throw failure.getCause(); }
            synchronized (session) {
                try {
                    if (session.failed) throw new IllegalStateException("SR EGL session failed");
                    if (create && !absent(result)) {
                        long display = session.display(args[0]);
                        long share = absent(args[2]) ? 0 : session.context(args[2], args[0]).token;
                        Context c = new Context(Session.token(), args[0]);
                        session.report(CREATE, display, c.token, share);
                        session.contexts.put(result, c);
                    } else if (Boolean.TRUE.equals(result)) {
                        if (current) session.report(CURRENT, session.display(args[0]),
                                absent(args[3]) ? 0 : session.context(args[3], args[0]).token, 0);
                        else if (destroy && !absent(args[1])) {
                            Context c = session.context(args[1], args[0]);
                            session.report(DESTROY, session.display(args[0]), c.token, 0);
                            session.contexts.remove(args[1]);
                        } else if (terminate) {
                            session.report(TERMINATE, session.display(args[0]), 0, 0);
                            Iterator<Context> contexts = session.contexts.values().iterator();
                            while (contexts.hasNext())
                                if (contexts.next().display.equals(args[0])) contexts.remove();
                            session.displays.remove(args[0]);
                        }
                    }
                } catch (RuntimeException | Error failure) {
                    if (create || destroy || current || terminate) session.failed = true;
                    throw failure;
                }
            }
            return result;
        }
    }
}
