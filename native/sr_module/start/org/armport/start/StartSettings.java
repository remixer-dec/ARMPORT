package org.armport.start;

import android.app.Application;
import android.content.SharedPreferences;
import android.os.Build;
import android.system.Os;
import android.util.Log;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** Applies the product's start choices ("start_screen" in the product profile)
    before any activity runs, so a process that Android restarts without the
    start screen still has the saved ones. An option can replace fields of
    android.os.Build and add text the runtime puts into the game's start text
    buffer when its library loads (sr_library_ctor.c). */
public final class StartSettings extends Application {
    static final String TAG = "ArmPort";
    static JSONObject config;
    private static SharedPreferences saved;
    private static final Map<String, String> device = new HashMap<>();

    @Override public void onCreate() {
        super.onCreate();
        saved = getSharedPreferences("armport_start", MODE_PRIVATE);
        try (InputStream input = getAssets().open("armport-start.json")) {
            byte[] bytes = new byte[input.available()];
            int length = 0, count;
            while (length < bytes.length && (count = input.read(bytes, length, bytes.length - length)) > 0) length += count;
            config = new JSONObject(new String(bytes, 0, length, "UTF-8"));
            apply(saved());
        } catch (Exception failure) {
            throw new IllegalStateException("start screen settings", failure);
        }
    }

    /** The saved option of every choice; the first option until one is saved. */
    static int[] saved() throws JSONException {
        JSONArray choices = config.getJSONArray("choices");
        int[] picks = new int[choices.length()];
        for (int i = 0; i < picks.length; i++) {
            JSONObject choice = choices.getJSONObject(i);
            JSONArray options = choice.getJSONArray("options");
            String name = saved.getString(choice.getString("name"), "");
            for (int k = 0; k < options.length(); k++)
                if (options.getJSONObject(k).getString("name").equals(name)) picks[i] = k;
        }
        return picks;
    }

    static void save(int[] picks) throws JSONException {
        SharedPreferences.Editor edit = saved.edit();
        for (int i = 0; i < picks.length; i++)
            edit.putString(config.getJSONArray("choices").getJSONObject(i).getString("name"),
                           option(i, picks[i]).getString("name"));
        edit.commit();
    }

    static JSONObject option(int choice, int pick) throws JSONException {
        return config.getJSONArray("choices").getJSONObject(choice).getJSONArray("options").getJSONObject(pick);
    }

    /** Applies the picked options to this process. */
    static void apply(int[] picks) throws Exception {
        Map<String, String> build = new HashMap<>(device);
        StringBuilder text = new StringBuilder(), names = new StringBuilder();
        for (int i = 0; i < picks.length; i++) {
            JSONObject option = option(i, picks[i]);
            names.append(i == 0 ? "" : ", ").append(option.getString("name"));
            if (option.has("text")) text.append(text.length() == 0 ? "" : " ").append(option.getString("text"));
            JSONObject fields = option.optJSONObject("build"), known = option.optJSONObject("build_unless");
            for (Iterator<String> keys = fields == null ? null : fields.keys(); keys != null && keys.hasNext();) {
                String key = keys.next();
                if (!device.containsKey(key)) device.put(key, (String) Build.class.getField(key).get(null));
                JSONArray keep = known == null ? null : known.optJSONArray(key);
                boolean own = false;
                for (int k = 0; keep != null && k < keep.length(); k++) own |= keep.getString(k).equals(device.get(key));
                build.put(key, own ? device.get(key) : fields.getString(key));
            }
        }
        for (Map.Entry<String, String> entry : build.entrySet()) {
            Field field = Build.class.getField(entry.getKey());
            field.setAccessible(true);
            field.set(null, entry.getValue());
        }
        Os.setenv("ARMPORT_START_TEXT", text.toString(), true);
        Log.i(TAG, "start options: " + names + "; device " + device + " as " + build + "; text " + text);
    }
}
