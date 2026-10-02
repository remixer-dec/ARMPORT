package com.taleworlds.mbwarband;

import android.app.NativeActivity;
import android.content.Intent;
import android.graphics.Point;
import android.os.Bundle;
import android.os.Build;
import android.util.Log;
import android.view.InputDevice;
import android.view.InputEvent;
import android.view.KeyCharacterMap;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.View;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.view.inputmethod.InputMethodManager;

/** Plain host of the supplied GameActivity's engine-facing Java interface.
 * Source: android-mod-starter/.../game/GameActivity.kt. This isolated shell
 * retains the original APK's entry class for the existing capture commands.
 * Public field names, types and method descriptors are the native JNI ABI.
 */
public final class MBNativeActivity extends NativeActivity {
    public int[] gamepadAxisIndices;
    public float[] gamepadAxisMaxVals;
    public float[] gamepadAxisMinVals;
    public int[] gamepadButtonIndices;
    public int screenWidth;
    public int screenHeight;
    public String main_obb_path;
    public String patch_obb_path;
    public String main_obb_mounted_path;
    public String patch_obb_mounted_path;
    public boolean checked_license = true;
    public boolean is_licensed = true;
    public String responseData;
    public String signedData;
    public String signature;

    private static final String MAIN = "/sdcard/mnb/main";
    private static final String PATCH = "/sdcard/mnb/patch";
    private static final int[] BUTTONS = {
        188,189,190,191,192,193,194,195,196,197,198,199,200,201,202,203,
        96,97,98,99,100,101,102,104,103,105,108,109,110,3,19,20,21,22,23
    };

    static {
        System.loadLibrary("fmodex");
        System.loadLibrary("MBExpMobile");
    }

    @Override public void onCreate(Bundle savedState) {
        requestWindowFeature(Window.FEATURE_NO_TITLE);
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_FULLSCREEN,
                             WindowManager.LayoutParams.FLAG_FULLSCREEN);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        enterImmersiveMode();
        Point size = new Point();
        getWindowManager().getDefaultDisplay().getSize(size);
        screenWidth = size.x;
        screenHeight = size.y;
        main_obb_path = "/sdcard/Android/obb/com.taleworlds.mbwarband/main.40.com.taleworlds.mbwarband.obb";
        patch_obb_path = "/sdcard/Android/obb/com.taleworlds.mbwarband/patch.60.com.taleworlds.mbwarband.obb";
        main_obb_mounted_path = MAIN;
        patch_obb_mounted_path = PATCH;
        Log.i("GameCompat", "plain supplied Java interface; unpacked data; intro disabled in source");
        super.onCreate(savedState);
    }

    // Same window policy as the supplied GameActivity: native screen metrics
    // and the EGL surface must cover the same display, including lower UI.
    private void enterImmersiveMode() {
        if (Build.VERSION.SDK_INT >= 30) {
            getWindow().setDecorFitsSystemWindows(false);
            WindowInsetsController controller = getWindow().getDecorView().getWindowInsetsController();
            if (controller != null) {
                controller.hide(WindowInsets.Type.systemBars());
                controller.setSystemBarsBehavior(WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
            }
        } else {
            getWindow().getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY |
                View.SYSTEM_UI_FLAG_HIDE_NAVIGATION | View.SYSTEM_UI_FLAG_FULLSCREEN |
                View.SYSTEM_UI_FLAG_LAYOUT_STABLE | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION |
                View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN);
        }
    }

    @Override public void onWindowFocusChanged(boolean focus) {
        super.onWindowFocusChanged(focus);
        if (focus) enterImmersiveMode();
    }

    public void pause_app() {
        startActivity(new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME)
                      .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
    }
    public void check_strict() { checked_license = true; is_licensed = true; }
    public void mount_obb_files() {
        main_obb_mounted_path = MAIN;
        patch_obb_mounted_path = PATCH;
        Log.d("GameCompat", "unpacked main=" + MAIN + " patch=" + PATCH);
    }
    // This method is empty in the supplied GameActivity.kt, not a native bypass.
    public void play_intro_video() {}
    public int get_unicode_char(InputEvent event) { return ((KeyEvent)event).getUnicodeChar(); }
    public void show_soft_keyboard() {
        ((InputMethodManager)getSystemService(INPUT_METHOD_SERVICE))
            .showSoftInput(getWindow().getDecorView(), 0);
    }
    public void hide_soft_keyboard() {
        ((InputMethodManager)getSystemService(INPUT_METHOD_SERVICE))
            .hideSoftInputFromWindow(getWindow().getDecorView().getWindowToken(), 0);
    }
    public InputDevice findBySource(int source) {
        for (int id : InputDevice.getDeviceIds()) {
            InputDevice device = InputDevice.getDevice(id);
            if (device != null && (device.getSources() & -256 & source) != 0) return device;
        }
        return null;
    }
    public InputDevice findJoystick() { return findBySource(0x01000010); }
    public String dumpJoystickInfo(InputDevice device) {
        int count = device.getMotionRanges().size();
        gamepadAxisIndices = new int[count];
        gamepadAxisMinVals = new float[count];
        gamepadAxisMaxVals = new float[count];
        StringBuilder text = new StringBuilder();
        int i = 0;
        for (InputDevice.MotionRange range : device.getMotionRanges()) {
            if (i == 0) text.append("\tAxes:\n");
            text.append("\t\t").append(MotionEvent.axisToString(range.getAxis()))
                .append(" (").append(range.getMin()).append(", ").append(range.getMax()).append(")\n");
            gamepadAxisIndices[i] = range.getAxis();
            gamepadAxisMinVals[i] = range.getMin();
            gamepadAxisMaxVals[i++] = range.getMax();
        }
        return text.append('\n').toString();
    }
    public String dumpGamepadButtons() {
        int count = 0;
        for (int code : BUTTONS) if (KeyCharacterMap.deviceHasKey(code)) ++count;
        gamepadButtonIndices = new int[count];
        StringBuilder text = new StringBuilder();
        int i = 0;
        for (int code : BUTTONS) if (KeyCharacterMap.deviceHasKey(code)) {
            if (i == 0) text.append("Has Buttons: ");
            text.append(KeyEvent.keyCodeToString(code)).append(' ');
            gamepadButtonIndices[i++] = code;
        }
        return text.toString();
    }
}
