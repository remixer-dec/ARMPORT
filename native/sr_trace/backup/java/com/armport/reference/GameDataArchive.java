package com.armport.reference;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.zip.*;

/** Explicitly scoped, read-only snapshot. No product names or device paths. */
public final class GameDataArchive {
    public static final class Root {
        final String label;
        final File directory;
        final Set<String> excluded;
        public Root(String label, File directory, String... excluded) throws IOException {
            if (!label.matches("[A-Za-z0-9_-]+")) throw new IOException("ROOT_LABEL_INVALID");
            this.label = label;
            this.directory = directory.getCanonicalFile();
            this.excluded = new TreeSet<>(Arrays.asList(excluded));
        }
    }

    private static final class Item {
        final File file;
        final String name;
        final boolean directory;
        final long size, modified;
        Item(File file, String name) {
            this.file = file; this.name = name;
            directory = file.isDirectory();
            size = directory ? 0 : file.length();
            modified = directory ? 0 : file.lastModified();
        }
        String identity() { return name + "\u0000" + directory + "\u0000" + size + "\u0000" + modified; }
    }

    private static void scan(File file, String name, List<Item> result) throws IOException {
        if (!file.getAbsoluteFile().equals(file.getCanonicalFile())) throw new IOException("SOURCE_SYMLINK");
        if (!file.isFile() && !file.isDirectory()) throw new IOException("SOURCE_NOT_REGULAR");
        if (result.size() >= 1_000_000) throw new IOException("SOURCE_ENTRY_LIMIT");
        result.add(new Item(file, name));
        if (file.isDirectory()) {
            File[] children = file.listFiles();
            if (children == null) throw new IOException("SOURCE_UNREADABLE");
            Arrays.sort(children, Comparator.comparing(File::getName));
            for (File child : children) scan(child, name + "/" + child.getName(), result);
        }
    }

    private static List<Item> inventory(List<Root> roots) throws IOException {
        List<Item> items = new ArrayList<>();
        Set<String> labels = new HashSet<>();
        for (Root root : roots) {
            if (!labels.add(root.label)) throw new IOException("ROOT_LABEL_DUPLICATE");
            if (!root.directory.getAbsoluteFile().equals(root.directory.getCanonicalFile()))
                throw new IOException("SOURCE_SYMLINK");
            if (!root.directory.exists()) continue;
            File[] children = root.directory.listFiles();
            if (children == null) throw new IOException("SOURCE_UNREADABLE");
            items.add(new Item(root.directory, root.label));
            Arrays.sort(children, Comparator.comparing(File::getName));
            for (File child : children) {
                if (!root.excluded.contains(child.getName())) scan(child, root.label + "/" + child.getName(), items);
            }
        }
        return items;
    }

    private static String quote(String value) {
        StringBuilder result = new StringBuilder("\"");
        for (char ch : value.toCharArray()) {
            if (ch == '"' || ch == '\\') result.append('\\').append(ch);
            else if (ch < 32) result.append(String.format(Locale.ROOT, "\\u%04x", (int) ch));
            else result.append(ch);
        }
        return result.append('"').toString();
    }

    public static void write(List<Root> roots, OutputStream destination) throws IOException {
        List<Item> before = inventory(roots);
        if (before.isEmpty()) throw new IOException("SOURCE_EMPTY");
        byte[] buffer = new byte[64 * 1024];
        long files = 0, bytes = 0;
        try (ZipOutputStream zip = new ZipOutputStream(destination)) {
            zip.setLevel(1);
            for (Item item : before) {
                ZipEntry entry = new ZipEntry(item.name + (item.directory ? "/" : ""));
                entry.setTime(item.file.lastModified());
                zip.putNextEntry(entry);
                if (!item.directory) {
                    long copied = 0;
                    // Recheck the semantic preimage at open, not just after the whole transfer.
                    if (!item.file.getAbsoluteFile().equals(item.file.getCanonicalFile()) ||
                        item.file.length() != item.size || item.file.lastModified() != item.modified)
                        throw new IOException("SOURCE_CHANGED");
                    try (InputStream input = new FileInputStream(item.file)) {
                        int count;
                        while ((count = input.read(buffer)) != -1) {
                            copied = Math.addExact(copied, count);
                            if (copied > item.size) throw new IOException("SOURCE_CHANGED");
                            zip.write(buffer, 0, count);
                        }
                    }
                    if (copied != item.size) throw new IOException("SOURCE_CHANGED");
                    files++;
                    bytes = Math.addExact(bytes, copied);
                }
                zip.closeEntry();
            }
            List<Item> after = inventory(roots);
            if (before.size() != after.size()) throw new IOException("SOURCE_CHANGED");
            for (int i = 0; i < before.size(); i++) {
                if (!before.get(i).identity().equals(after.get(i).identity())) throw new IOException("SOURCE_CHANGED");
            }
            StringBuilder manifest = new StringBuilder("{\"schema\":\"armport_game_data_backup_v1\",\"files\":")
                .append(files).append(",\"bytes\":").append(bytes).append(",\"roots\":[");
            for (int i = 0; i < roots.size(); i++) {
                Root root = roots.get(i);
                if (i > 0) manifest.append(',');
                manifest.append("{\"label\":").append(quote(root.label))
                    .append(",\"source\":").append(quote(root.directory.getPath()))
                    .append(",\"state\":").append(quote(root.directory.exists() ? "present" : "absent"))
                    .append(",\"excluded\":[");
                int j = 0;
                for (String exclusion : root.excluded) {
                    if (j++ > 0) manifest.append(',');
                    manifest.append(quote(exclusion));
                }
                manifest.append("]}");
            }
            manifest.append("]}\n");
            zip.putNextEntry(new ZipEntry("backup-manifest.json"));
            zip.write(manifest.toString().getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
    }
}
