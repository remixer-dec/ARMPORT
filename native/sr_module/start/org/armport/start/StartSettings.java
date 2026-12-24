package org.armport.start;

import android.app.Application;
import android.content.SharedPreferences;
import android.hardware.display.DisplayManager;
import android.os.Build;
import android.os.LocaleList;
import android.system.Os;
import android.util.Log;
import android.view.Display;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** Applies the product's start choices ("start_screen" in the product profile)
    before any activity runs, so a process that Android restarts without the
    start screen still has the saved ones. An option can replace fields of
    android.os.Build and add text the runtime puts into the game's start text
    buffer when its library loads (sr_library_ctor.c). "display" in the profile
    sets up the game's windows (GameWindow). "languages" are translations of the
    game: archives that the runtime mounts over the APK (sr_export_bridge.c) and
    texts that it draws instead of the game's (sr_unity_text.c). package-android.sh makes this class
    extend the game's own application class if it has one. */
public final class StartSettings extends Application {
    static final String TAG = "ArmPort";
    static JSONObject config;
    private static StartSettings app;
    private static SharedPreferences saved;
    private static final Map<String, String> device = new HashMap<>();
    /** The display refresh rate to ask for, or 0 to leave it to Android; and the one the product locks. */
    static int refreshRate, lockedRate;
    /** Whether the picture keeps 16:9 on longer screens; and whether the product decides so. */
    static boolean wide, lockedWide;

    @Override public void onCreate() {
        super.onCreate();
        app = this;
        saved = getSharedPreferences("armport_start", MODE_PRIVATE);
        try (InputStream input = getAssets().open("armport-start.json")) {
            byte[] bytes = new byte[input.available()];
            int length = 0, count;
            while (length < bytes.length && (count = input.read(bytes, length, bytes.length - length)) > 0) length += count;
            config = new JSONObject(new String(bytes, 0, length, "UTF-8"));
            languages();
            display();
            apply(saved());
            if (config.optBoolean("development")) PushedLibraries.load(this);
        } catch (Exception failure) {
            throw new IllegalStateException("start screen settings", failure);
        }
    }

    /** Prepares "languages": a choice that starts with the translation that suits the phone, if there is one. */
    private void languages() throws JSONException {
        JSONArray languages = config.optJSONArray("languages");
        if (languages == null) return;
        JSONArray options = new JSONArray().put(new JSONObject().put("name", "Original"));
        List<Locale> phone = new ArrayList<>(), available = new ArrayList<>();
        if (Build.VERSION.SDK_INT >= 24) {
            LocaleList list = getResources().getConfiguration().getLocales();
            for (int i = 0; i < list.size(); i++) phone.add(list.get(i));
        } else phone.add(Locale.getDefault());
        for (int i = 0; i < languages.length(); i++) {
            String name = languages.getJSONObject(i).getString("name");
            Locale locale = Locale.forLanguageTag(languages.getJSONObject(i).getString("tag"));
            boolean known = !locale.getLanguage().isEmpty() && !locale.getDisplayLanguage().equals(locale.getLanguage());
            options.put(new JSONObject().put("name", known ? locale.getDisplayName(locale) : name).put("language", i));
            available.add(known ? locale : Locale.ROOT);
        }
        JSONArray choices = new JSONArray().put(new JSONObject().put("name", "Language").put("options", options)
            .put("preselected", Languages.closest(phone, available) + 1));
        JSONArray others = config.getJSONArray("choices");
        for (int i = 0; i < others.length(); i++) choices.put(others.get(i));
        config.put("choices", choices);
    }

    /** Prepares "display": the refresh rates this screen has become a choice, or one of them is locked. */
    private void display() throws JSONException {
        JSONObject display = config.optJSONObject("display");
        if (display == null) return;
        Object wanted = display.opt("refresh_rate");
        if (wanted != null) {
            TreeMap<Integer, Integer> rates = GameWindow.rates(
                ((DisplayManager) getSystemService(DISPLAY_SERVICE)).getDisplay(Display.DEFAULT_DISPLAY));
            if (wanted.equals("highest")) lockedRate = rates.isEmpty() ? 0 : rates.lastKey();
            else if (wanted instanceof Integer) lockedRate = GameWindow.closest(rates, (Integer) wanted);
            else if (rates.size() > 1) {
                JSONArray options = new JSONArray().put(new JSONObject().put("name", "Default"));
                for (int rate : rates.keySet())
                    options.put(new JSONObject().put("name", rate + " Hz").put("refresh_rate", rate));
                config.getJSONArray("choices").put(new JSONObject().put("name", "Refresh rate").put("options", options));
            }
        }
        String shape = display.optString("shape");
        lockedWide = shape.equals("16:9");
        if (shape.equals("choose"))
            config.getJSONArray("choices").put(new JSONObject().put("name", "Picture").put("options", new JSONArray()
                .put(new JSONObject().put("name", "Whole screen"))
                .put(new JSONObject().put("name", "16:9, smaller buttons").put("wide", true))));
        registerActivityLifecycleCallbacks(new GameWindow(display.optBoolean("immersive")));
    }

    /** The saved option of every choice; the preselected or first option until one is saved. */
    static int[] saved() throws JSONException {
        JSONArray choices = config.getJSONArray("choices");
        int[] picks = new int[choices.length()];
        for (int i = 0; i < picks.length; i++) {
            JSONObject choice = choices.getJSONObject(i);
            JSONArray options = choice.getJSONArray("options");
            String name = saved.getString(choice.getString("name"), "");
            picks[i] = choice.optInt("preselected");
            for (int k = 0; k < options.length(); k++)
                if (options.getJSONObject(k).getString("name").equals(name)) picks[i] = k;
        }
        return picks;
    }

    static void save(int[] picks) throws JSONException {
        SharedPreferences.Editor edit = saved.edit();
        for (int i = 0; i < picks.length; i++) {
            JSONObject choice = config.getJSONArray("choices").getJSONObject(i);
            String name = choice.getString("name");
            // An untouched language keeps following the phone's.
            if (choice.has("preselected") && picks[i] == choice.getInt("preselected") && !saved.contains(name)) continue;
            edit.putString(name, option(i, picks[i]).getString("name"));
        }
        edit.commit();
    }

    static JSONObject option(int choice, int pick) throws JSONException {
        return config.getJSONArray("choices").getJSONObject(choice).getJSONArray("options").getJSONObject(pick);
    }

    /** Applies the picked options to this process. */
    static void apply(int[] picks) throws Exception {
        Map<String, String> build = new HashMap<>(device);
        StringBuilder text = new StringBuilder(), names = new StringBuilder();
        int rate = lockedRate;
        boolean shaped = lockedWide;
        int language = -1;
        for (int i = 0; i < picks.length; i++) {
            JSONObject option = option(i, picks[i]);
            names.append(i == 0 ? "" : ", ").append(option.getString("name"));
            rate = option.optInt("refresh_rate", rate);
            shaped = option.optBoolean("wide", shaped);
            language = option.optInt("language", language);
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
        refreshRate = rate;
        wide = shaped;
        Os.setenv("ARMPORT_LANGUAGE_ARCHIVE", language < 0 ? "" : languageFile(language, "zip"), true);
        Os.setenv("ARMPORT_LANGUAGE_TEXTS", language < 0 ? "" : languageFile(language, "texts"), true);
        languagePrefs(language >= 0);
        Os.setenv("ARMPORT_FRAME_LIMIT", rate == 0 ? "" : "off", true);
        Os.setenv("ARMPORT_START_TEXT", text.toString(), true);
        Log.i(TAG, "start options: " + names + "; device " + device + " as " + build + "; text " + text
            + "; refresh rate " + (rate == 0 ? "automatic" : rate + " Hz"));
    }

    /** A part of the translation as a file, because the game's engine reads archives by path; empty without one. */
    private static String languageFile(int number, String kind) throws Exception {
        String name = number + (kind.equals("zip") ? ".changes" : "." + kind);
        if (!Arrays.asList(app.getAssets().list("armport-language")).contains(name)) return "";
        File folder = new File(app.getFilesDir(), "armport-language");
        long update = app.getPackageManager().getPackageInfo(app.getPackageName(), 0).lastUpdateTime;
        File result = new File(folder, number + "-" + update + "." + kind);
        if (result.isFile()) return result.getPath();
        folder.mkdirs();
        File[] old = folder.listFiles();
        for (File file : old == null ? new File[0] : old)
            if (!file.getName().startsWith(number + "-" + update + ".")) file.delete();
        File part = new File(folder, "part");
        try (InputStream input = app.getAssets().open("armport-language/" + name);
             OutputStream output = new BufferedOutputStream(new FileOutputStream(part))) {
            if (kind.equals("zip")) LanguageArchive.write(new DataInputStream(new BufferedInputStream(input)), output, new LanguageArchive.Files() {
                @Override public InputStream open(String asset) throws IOException { return app.getAssets().open(asset); }
            }, new File(folder, "game"));
            else LanguageArchive.copy(input, output, Long.MAX_VALUE);
        }
        if (!part.renameTo(result)) throw new IOException("cannot store " + result);
        return result.getPath();
    }

    /** Sets "language_prefs", the game's own settings that go with a translation, or puts back what they replaced. */
    private static void languagePrefs(boolean translated) throws JSONException {
        JSONObject wanted = config.optJSONObject("language_prefs");
        if (wanted == null) return;
        SharedPreferences game = app.getSharedPreferences(app.getPackageName(), MODE_PRIVATE);
        SharedPreferences.Editor edit = game.edit(), keep = saved.edit();
        for (Iterator<String> keys = wanted.keys(); keys.hasNext();) {
            String key = keys.next(), kept = "game." + key;
            // A game that has not stored the setting yet asks or decides by itself.
            if (translated && game.contains(key) && !saved.contains(kept)) {
                keep.putInt(kept, game.getInt(key, 0));
                edit.putInt(key, wanted.getInt(key));
            } else if (!translated && saved.contains(kept)) {
                edit.putInt(key, saved.getInt(kept, 0));
                keep.remove(kept);
            }
        }
        edit.commit();
        keep.commit();
    }
}
