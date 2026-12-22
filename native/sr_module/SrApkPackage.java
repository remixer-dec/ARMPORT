import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;

/** Preserve the original APK payload; replace only its signatures, ARM64 DSOs
    and, on request, the ARM32 DSOs they replace. */
class SrApkPackage {
    static boolean arm32(String name) {
        return name.startsWith("lib/armeabi/") || name.startsWith("lib/armeabi-v7a/");
    }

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
        if (args.length < 7 || !(args[0].equals("pack") || args[0].equals("audit")) ||
            !(args[4].equals("stored") || args[4].equals("compressed")) ||
            !(args[5].equals("keep-arm32") || args[5].equals("drop-arm32")))
            throw new IllegalArgumentException("pack|audit ORIGINAL OUTPUT LIBRARY_DIR " +
                "stored|compressed keep-arm32|drop-arm32 LIBRARY...");
        int method = args[4].equals("stored") ? ZipEntry.STORED : ZipEntry.DEFLATED;
        boolean dropArm32 = args[5].equals("drop-arm32");
        Map<String, Path> libraries = new TreeMap<>();
        for (int i = 6; i < args.length; i++) {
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
                    output.setLevel(Deflater.BEST_COMPRESSION);
                    for (ZipEntry entry : source.values()) {
                        String name = entry.getName();
                        if (signature(name) || libraries.containsKey(name) ||
                            (dropArm32 && arm32(name))) continue;
                        try (InputStream input = original.getInputStream(entry)) {
                            put(output, name, input.readAllBytes(), entry.getMethod());
                        }
                    }
                    for (Map.Entry<String, Path> lib : libraries.entrySet())
                        put(output, lib.getKey(), Files.readAllBytes(lib.getValue()), method);
                }
            }
            try (ZipFile result = new ZipFile(args[2])) {
                Map<String, ZipEntry> actual = entries(result);
                Set<String> expected = new TreeSet<>(libraries.keySet());
                int preserved = 0, dropped = 0;
                for (ZipEntry entry : source.values()) {
                    String name = entry.getName();
                    if (signature(name) || libraries.containsKey(name)) continue;
                    if (dropArm32 && arm32(name)) { dropped++; continue; }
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
                    if (entry == null || entry.getMethod() != method)
                        throw new IOException("missing ARM64 library or wrong compression");
                    try (InputStream input = result.getInputStream(entry)) {
                        if (!Arrays.equals(input.readAllBytes(), Files.readAllBytes(lib.getValue())))
                            throw new IOException("packaged library differs");
                    }
                }
                actual.keySet().removeIf(SrApkPackage::signature);
                if (!actual.keySet().equals(expected)) throw new IOException("unexpected APK payload");
                System.out.println("sr-apk-payload=PASS preserved_entries=" + preserved +
                    " arm64_libraries=" + libraries.size() + " arm64_method=" + args[4] +
                    " dropped_arm32_entries=" + dropped);
            }
        }
    }
}
