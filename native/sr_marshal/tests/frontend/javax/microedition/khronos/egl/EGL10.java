package javax.microedition.khronos.egl;

/** Minimal public-interface provider for host execution; no Android internals. */
public interface EGL10 {
    Object EGL_NO_CONTEXT = new Object();
    Object eglGetDisplay(Object display);
    Object eglCreateContext(Object display, Object config, Object share, int[] attributes);
    boolean eglMakeCurrent(Object display, Object draw, Object read, Object context);
    boolean eglDestroyContext(Object display, Object context);
    boolean eglTerminate(Object display);
    int eglGetError();
    boolean eglSwapBuffers(Object display, Object surface);
}
