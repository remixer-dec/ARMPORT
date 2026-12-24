package org.armport.start;

import android.app.Activity;
import android.app.Application;
import android.graphics.Point;
import android.os.Build;
import android.os.Bundle;
import android.view.Display;
import android.view.Gravity;
import android.view.Surface;
import android.view.SurfaceView;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewTreeObserver;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import java.util.Map;
import java.util.TreeMap;
import java.util.WeakHashMap;

/** Applies "display" of the product profile to the window of every activity of
    the game. Each Android generation has its own way to hide the bars, use the
    area around a camera cutout and choose the refresh rate, and games undo some
    of them, so all that the device knows are used and applied again whenever
    the window returns or the bars appear. */
final class GameWindow implements Application.ActivityLifecycleCallbacks {
    private static final int BARS = View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY | View.SYSTEM_UI_FLAG_FULLSCREEN
        | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION | View.SYSTEM_UI_FLAG_LAYOUT_STABLE
        | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION;
    private final boolean immersive;
    private final Map<View, Boolean> watched = new WeakHashMap<>();

    GameWindow(boolean immersive) { this.immersive = immersive; }

    /** Refresh rates of the display at its current resolution, rounded, with their mode ids (0 before Android 6). */
    static TreeMap<Integer, Integer> rates(Display display) {
        TreeMap<Integer, Integer> result = new TreeMap<>();
        if (Build.VERSION.SDK_INT < 23) {
            for (float rate : display.getSupportedRefreshRates()) result.put(Math.round(rate), 0);
            return result;
        }
        Display.Mode now = display.getMode();
        for (Display.Mode mode : display.getSupportedModes())
            if (mode.getPhysicalWidth() == now.getPhysicalWidth() && mode.getPhysicalHeight() == now.getPhysicalHeight())
                result.put(Math.round(mode.getRefreshRate()), mode.getModeId());
        return result;
    }

    /** The supported rate closest to {@code wanted}; the higher one of two equally close. */
    static int closest(TreeMap<Integer, Integer> rates, int wanted) {
        Integer below = rates.floorKey(wanted), above = rates.ceilingKey(wanted);
        if (below == null || above == null) return below != null ? below : above != null ? above : 0;
        return wanted - below < above - wanted ? below : above;
    }

    /** Window attributes; unlike the decor view they may be set before the game requests window features. */
    private void attributes(Activity activity) {
        Window window = activity.getWindow();
        WindowManager.LayoutParams values = window.getAttributes();
        if (immersive) {
            values.flags |= WindowManager.LayoutParams.FLAG_FULLSCREEN;
            if (Build.VERSION.SDK_INT >= 30)
                values.layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_ALWAYS;
            else if (Build.VERSION.SDK_INT >= 28)
                values.layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES;
        }
        if (StartSettings.refreshRate != 0) {
            TreeMap<Integer, Integer> rates = rates(activity.getWindowManager().getDefaultDisplay());
            int rate = closest(rates, StartSettings.refreshRate);
            values.preferredRefreshRate = rate;
            if (Build.VERSION.SDK_INT >= 23 && rate != 0) values.preferredDisplayModeId = rates.get(rate);
        }
        if (StartSettings.wide) {  // The window itself, so touches stay relative to the picture.
            Point size = new Point();
            activity.getWindowManager().getDefaultDisplay().getRealSize(size);
            int longest = Math.min(size.x, size.y) * 16 / 9;
            values.width = Math.min(size.x, longest);
            values.height = Math.min(size.y, longest);
            values.gravity = Gravity.CENTER;
        }
        window.setAttributes(values);
    }

    private void apply(Activity activity) {
        attributes(activity);
        View decor = activity.getWindow().getDecorView();
        if (immersive) {
            decor.setSystemUiVisibility(BARS);
            if (Build.VERSION.SDK_INT >= 30) {
                activity.getWindow().setDecorFitsSystemWindows(false);
                WindowInsetsController bars = decor.getWindowInsetsController();
                if (bars != null) {
                    bars.setSystemBarsBehavior(WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
                    bars.hide(WindowInsets.Type.systemBars());
                }
            }
        }
        if (StartSettings.refreshRate != 0 && Build.VERSION.SDK_INT >= 30) surfaces(decor);
    }

    private static void surfaces(View view) {
        if (view instanceof SurfaceView) {
            Surface surface = ((SurfaceView) view).getHolder().getSurface();
            if (surface != null && surface.isValid())
                surface.setFrameRate(StartSettings.refreshRate, Surface.FRAME_RATE_COMPATIBILITY_DEFAULT);
        }
        if (view instanceof ViewGroup)
            for (int i = 0; i < ((ViewGroup) view).getChildCount(); i++) surfaces(((ViewGroup) view).getChildAt(i));
    }

    @Override public void onActivityCreated(Activity activity, Bundle state) {
        if (!(activity instanceof StartScreen)) attributes(activity);
    }

    @Override public void onActivityResumed(final Activity activity) {
        if (activity instanceof StartScreen) return;
        View decor = activity.getWindow().getDecorView();
        if (watched.put(decor, true) == null) {
            decor.getViewTreeObserver().addOnWindowFocusChangeListener(new ViewTreeObserver.OnWindowFocusChangeListener() {
                @Override public void onWindowFocusChanged(boolean focused) { if (focused) apply(activity); }
            });
            if (immersive) decor.setOnSystemUiVisibilityChangeListener(new View.OnSystemUiVisibilityChangeListener() {
                @Override public void onSystemUiVisibilityChange(int visibility) {
                    if ((visibility & View.SYSTEM_UI_FLAG_HIDE_NAVIGATION) == 0) apply(activity);
                }
            });
        }
        apply(activity);
    }

    @Override public void onActivityStarted(Activity activity) {}
    @Override public void onActivityPaused(Activity activity) {}
    @Override public void onActivityStopped(Activity activity) {}
    @Override public void onActivitySaveInstanceState(Activity activity, Bundle state) {}
    @Override public void onActivityDestroyed(Activity activity) {}
}
