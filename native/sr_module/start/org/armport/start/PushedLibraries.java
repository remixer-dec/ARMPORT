package org.armport.start;

import android.content.Context;
import android.util.Log;
import dalvik.system.BaseDexClassLoader;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Array;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.util.zip.GZIPInputStream;

/** Development builds only: runs the game with newer libraries than its APK has, so a
    rebuilt one needs no new installation. They are NAME.gz files in the folder
    Android/data/PACKAGE/files/armport-libs, which adb can write; its file "order" names
    them one per line, a library after those it links to. Without that file nothing changes. */
final class PushedLibraries {
    private PushedLibraries() {}

    static void load(Context context) throws Exception {
        File source = context.getExternalFilesDir("armport-libs"), order = new File(source, "order");
        if (source == null || !order.isFile()) return;
        File folder = context.getDir("armport_libs", Context.MODE_PRIVATE);
        searchFirst(context.getClassLoader(), folder);
        try (BufferedReader names = new BufferedReader(new FileReader(order))) {
            for (String name; (name = names.readLine()) != null;) {
                if (!name.matches("lib[A-Za-z0-9_.+-]+\\.so")) throw new IOException("library name: " + name);
                File library = new File(folder, name);
                unpack(new File(source, name + ".gz"), library);
                // Its own dependents then find it by name instead of the APK's.
                System.load(library.getPath());
                Log.i(StartSettings.TAG, "development library: " + library);
            }
        }
    }

    private static void unpack(File packed, File library) throws IOException {
        if (library.isFile() && library.lastModified() / 1000 == packed.lastModified() / 1000) return;
        File partial = new File(library.getPath() + ".partial");
        try (InputStream input = new GZIPInputStream(new FileInputStream(packed), 1 << 16);
             OutputStream output = new FileOutputStream(partial)) {
            byte[] bytes = new byte[1 << 16];
            for (int count; (count = input.read(bytes)) > 0;) output.write(bytes, 0, count);
        }
        if (!partial.setLastModified(packed.lastModified()) || !partial.renameTo(library))
            throw new IOException("cannot store " + library);
    }

    /** Makes System.loadLibrary look into {@code folder} before the APK's libraries. */
    private static void searchFirst(ClassLoader loader, File folder) throws Exception {
        Field listField = BaseDexClassLoader.class.getDeclaredField("pathList");
        listField.setAccessible(true);
        Object list = listField.get(loader);
        Field field = list.getClass().getDeclaredField("nativeLibraryPathElements");
        field.setAccessible(true);
        Object old = field.get(list);
        Class<?> element = old.getClass().getComponentType();
        Constructor<?> create = element.getDeclaredConstructor(File.class);
        create.setAccessible(true);
        Object elements = Array.newInstance(element, Array.getLength(old) + 1);
        Array.set(elements, 0, create.newInstance(folder));
        System.arraycopy(old, 0, elements, 1, Array.getLength(old));
        field.set(list, elements);
    }
}
