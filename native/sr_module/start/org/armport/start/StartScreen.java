package org.armport.start;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.content.Intent;
import android.os.Bundle;
import android.util.Log;
import android.widget.ArrayAdapter;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;
import org.json.JSONArray;

/** The packaged game's launcher: a popup with one list per start choice and
    two buttons.
    Try uses the choices for this start only; Save also keeps them. */
public final class StartScreen extends Activity {
    private static boolean started;
    private Spinner[] lists;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        if (started) {  // The launcher icon of a game that still runs.
            finish();
            return;
        }
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        int space = Math.round(24 * getResources().getDisplayMetrics().density);
        page.setPadding(space, space, space, space);
        boolean choice = false;
        try {
            JSONArray choices = StartSettings.config.getJSONArray("choices");
            int[] saved = StartSettings.saved();
            lists = new Spinner[choices.length()];
            for (int i = 0; i < lists.length; i++) {
                TextView title = new TextView(this);
                title.setText(choices.getJSONObject(i).getString("name"));
                page.addView(title);
                JSONArray options = choices.getJSONObject(i).getJSONArray("options");
                String[] names = new String[options.length()];
                choice |= names.length > 1;
                for (int k = 0; k < names.length; k++) names[k] = options.getJSONObject(k).getString("name");
                ArrayAdapter<String> adapter = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item, names);
                adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
                lists[i] = new Spinner(this);
                lists[i].setAdapter(adapter);
                lists[i].setSelection(saved[i]);
                page.addView(lists[i]);
            }
        } catch (Exception failure) {
            throw new IllegalStateException("start screen", failure);
        }
        if (!choice) {  // Such as a screen with one refresh rate.
            start(false);
            return;
        }
        ScrollView scroll = new ScrollView(this);
        scroll.addView(page);
        new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert)
            .setTitle(getApplicationInfo().loadLabel(getPackageManager())).setView(scroll)
            .setNeutralButton("Try", button(false)).setPositiveButton("Save", button(true))
            .setOnCancelListener(new DialogInterface.OnCancelListener() {
                @Override public void onCancel(DialogInterface dialog) { finish(); }
            }).show();
    }

    private DialogInterface.OnClickListener button(final boolean save) {
        return new DialogInterface.OnClickListener() {
            @Override public void onClick(DialogInterface dialog, int which) { start(save); }
        };
    }

    private void start(boolean save) {
        if (started) return;
        try {
            int[] picks = new int[lists.length];
            for (int i = 0; i < picks.length; i++) picks[i] = lists[i].getSelectedItemPosition();
            StartSettings.apply(picks);
            if (save) StartSettings.save(picks);
            Intent game = new Intent(Intent.ACTION_MAIN);
            game.setClassName(this, StartSettings.config.getString("activity"));
            startActivity(game);
            started = true;
        } catch (Exception failure) {
            Log.e(StartSettings.TAG, "start options", failure);
            Toast.makeText(this, failure.toString(), Toast.LENGTH_LONG).show();
        }
        finish();
    }
}
