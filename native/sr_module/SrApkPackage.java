import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;

/** Preserve the original APK payload; replace only its signatures and ARM64 DSOs. */
class SrApkPackage {
    static boolean signature(String name) {
        String upper = name.toUpperCase(Locale.ROOT);
        return upper.startsWith("META-INF/") && (upper.equals("META-INF/MANIFEST.MF") ||
            upper.endsWith(".SF") || upper.endsWith(".RSA") ||
            upper.endsWith(".DSA") || upper.endsWith(".EC"));
    }

    static Map<String, ZipEntry> entries(ZipFile zip) throws IOException {
        Map<String, ZipEntry> result = new TreeMap<>();
        Enumeration<? extends ZipEntry> values = zip.entries();
        while (values.hasMoreElements()) {
            ZipEntry entry = values.nextElement();
            String name = entry.getName();
            if (name.startsWith("/") || name.contains("\\") ||
                Arrays.asList(name.split("/")).contains("..") ||
                result.put(name, entry) != null)
                throw new IOException("unsafe or duplicate APK entry");
        }
        return result;
    }

    static void put(ZipOutputStream output, String name, byte[] bytes, int method)
            throws IOException {
        ZipEntry entry = new ZipEntry(name);
        entry.setTime(0);
        entry.setMethod(method);
        if (method == ZipEntry.STORED) {
            CRC32 crc = new CRC32(); crc.update(bytes);
            entry.setSize(bytes.length); entry.setCompressedSize(bytes.length);
            entry.setCrc(crc.getValue());
        }
        output.putNextEntry(entry); output.write(bytes); output.closeEntry();
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 5 || !(args[0].equals("pack") || args[0].equals("audit")))
            throw new IllegalArgumentException("pack|audit ORIGINAL OUTPUT LIBRARY_DIR LIBRARY...");
        Map<String, Path> libraries = new TreeMap<>();
        for (int i = 4; i < args.length; i++) {
            if (!args[i].matches("lib[A-Za-z0-9_]+\\.so") ||
                libraries.put("lib/arm64-v8a/" + args[i], Paths.get(args[3], args[i])) != null)
                throw new IOException("invalid library allowlist");
        }
        try (ZipFile original = new ZipFile(args[1])) {
            Map<String, ZipEntry> source = entries(original);
            for (String name : source.keySet())
                if (name.startsWith("lib/arm64-v8a/") && !name.endsWith("/") &&
                    !libraries.containsKey(name)) throw new IOException("unexpected source ARM64 library");
            if (args[0].equals("pack")) {
                try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(
                        Paths.get(args[2]), StandardOpenOption.CREATE_NEW))) {
                    for (ZipEntry entry : source.values()) {
                        String name = entry.getName();
                        if (signature(name) || libraries.containsKey(name)) continue;
                        try (InputStream input = original.getInputStream(entry)) {
                            put(output, name, input.readAllBytes(), entry.getMethod());
                        }
                    }
                    for (Map.Entry<String, Path> lib : libraries.entrySet())
                        put(output, lib.getKey(), Files.readAllBytes(lib.getValue()), ZipEntry.STORED);
                }
            }
            try (ZipFile result = new ZipFile(args[2])) {
                Map<String, ZipEntry> actual = entries(result);
                Set<String> expected = new TreeSet<>(libraries.keySet());
                int preserved = 0;
                for (ZipEntry entry : source.values()) {
                    String name = entry.getName();
                    if (signature(name) || libraries.containsKey(name)) continue;
                    expected.add(name);
                    if (!actual.containsKey(name)) throw new IOException("missing original entry: " + name);
                    try (InputStream a = original.getInputStream(entry);
                         InputStream b = result.getInputStream(actual.get(name))) {
                        if (!Arrays.equals(a.readAllBytes(), b.readAllBytes()))
                            throw new IOException("original payload changed: " + name);
                    }
                    preserved++;
                }
                for (Map.Entry<String, Path> lib : libraries.entrySet()) {
                    ZipEntry entry = actual.get(lib.getKey());
                    if (entry == null || entry.getMethod() != ZipEntry.STORED)
                        throw new IOException("missing or compressed ARM64 library");
                    try (InputStream input = result.getInputStream(entry)) {
                        if (!Arrays.equals(input.readAllBytes(), Files.readAllBytes(lib.getValue())))
                            throw new IOException("packaged library differs");
                    }
                }
                actual.keySet().removeIf(SrApkPackage::signature);
                if (!actual.keySet().equals(expected)) throw new IOException("unexpected APK payload");
                System.out.println("sr-apk-payload=PASS preserved_entries=" + preserved +
                    " arm64_libraries=" + libraries.size());
            }
        }
    }
}
