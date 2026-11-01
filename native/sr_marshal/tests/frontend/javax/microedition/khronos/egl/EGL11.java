package javax.microedition.khronos.egl;

public interface EGL11 extends EGL10 {
    boolean eglSurfaceAttrib(Object display, Object surface, int attribute, int value);
}
