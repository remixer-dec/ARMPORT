import java.io.*;
import java.nio.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.util.zip.*;

/** Preserve the original APK payload; replace only its signatures, ARM64 DSOs
    and, on request, the ARM32 DSOs they replace. With -Dsr.egl.depth.bits=N the
    EGL attribute lists in the app's Java code also ask for N depth bits. With
    -Dsr.start.dir=DIR the start screen (DIR/classes.dex, DIR/start-screen.json)
    becomes the launcher and starts the app's own launcher activity. With
    -Dsr.full.aspect=1 Android gives the app the whole of any screen; it otherwise
    letterboxes apps made before Android 8 on screens longer than 1.86:1. Java
    code that looks for ARM32 CPU features in /proc/cpuinfo finds them. */
class SrApkPackage {
    /** What Unity's Java code asks EGL for: 16 or, with this setting, 24 bits, but 16 where 24 does not exist. */
    static final String UNITY_SETTINGS = "assets/bin/Data/settings.xml",
        SHALLOW_DEPTH = "<bool name=\"24bit_depth\">False</bool>", DEEP_DEPTH = "<bool name=\"24bit_depth\">True</bool>";
    static final int DEPTH_BITS = Integer.getInteger("sr.egl.depth.bits", 0);
    static int depthLists, cpuChecks;
    /** ARM32 names for what every ARM64 CPU has, but a 64-bit process reads as "fp asimd". */
    static final Set<String> CPU_FEATURES = Set.of("vfp", "vfpv3", "neon");
    static final String START_DIR = System.getProperty("sr.start.dir", "");
    /** false: every start choice has one option, so they apply without a popup. */
    static final boolean START_POPUP = !System.getProperty("sr.start.popup", "1").equals("0");
    static final boolean FULL_ASPECT = Boolean.parseBoolean(System.getProperty("sr.full.aspect", "false"));
    static final String MANIFEST = "AndroidManifest.xml", START_OPTIONS = "assets/armport-start.json",
        LANGUAGES = "assets/armport-language/";
    static String gameActivity;
    /** The app's own application class, or empty. */
    static String gameApplication = "";

    static boolean dex(String name) {
        return name.matches("classes[0-9]*\\.dex");
    }

    /** What the APK ships for an original entry. */
    static byte[] payload(String name, byte[] bytes) throws GeneralSecurityException, IOException {
        if (!START_DIR.isEmpty() && name.equals(MANIFEST)) return startManifest(bytes);
        if (name.equals(UNITY_SETTINGS) && DEPTH_BITS > 16) {
            String text = new String(bytes, StandardCharsets.UTF_8), deep = text.replace(SHALLOW_DEPTH, DEEP_DEPTH);
            if (deep.equals(text)) return bytes;
            depthLists++;
            return deep.getBytes(StandardCharsets.UTF_8);
        }
        if (!dex(name)) return bytes;
        ByteBuffer code = ByteBuffer.wrap(bytes.clone()).order(ByteOrder.LITTLE_ENDIAN);
        int changed = 0;
        // Constant int arrays: ident 0x0300, element width 4, count, elements.
        for (int at = 0; DEPTH_BITS != 0 && at + 8 <= bytes.length; at += 4) {
            if (code.getInt(at) != 0x00040300) continue;
            int count = code.getInt(at + 4);
            if (count < 3 || count > 256 || at + 8 + 4L * count > bytes.length) continue;
            changed += raiseDepth(code, at + 8, count);
        }
        depthLists += changed;
        int checks = grantCpuFeatures(code);
        cpuChecks += checks;
        if (changed + checks == 0) return bytes;
        byte[] result = code.array();
        MessageDigest sha = MessageDigest.getInstance("SHA-1");
        sha.update(result, 32, result.length - 32);
        System.arraycopy(sha.digest(), 0, result, 12, 20);
        Adler32 checksum = new Adler32();
        checksum.update(result, 12, result.length - 12);
        code.putInt(8, (int) checksum.getValue());
        return result;
    }

    static String dexString(ByteBuffer dex, int index) {
        int[] at = {dex.getInt(dex.getInt(60) + 4 * index)};
        int length = unsigned(dex, at);
        return new String(dex.array(), at[0], Math.min(length, dex.capacity() - at[0]), StandardCharsets.UTF_8);
    }

    /** Makes {@code features.contains("vfp")} and the like true in a dex file: Unity
        loads none of its libraries without them. Returns how many tests changed. */
    static int grantCpuFeatures(ByteBuffer dex) {
        if (dex.capacity() < 112 || dex.getInt(0) != 0x0a786564) return 0;
        Set<Integer> features = new HashSet<>(), contains = new HashSet<>();
        boolean reads = false;
        for (int i = 0; i < dex.getInt(56); i++) {
            String text = dexString(dex, i);
            if (CPU_FEATURES.contains(text)) features.add(i);
            reads |= text.equals("/proc/cpuinfo");
        }
        if (!reads || features.isEmpty()) return 0;
        for (int i = 0; i < dex.getInt(88); i++) {
            int method = dex.getInt(92) + 8 * i;
            int type = dex.getInt(dex.getInt(68) + 4 * (dex.getShort(method) & 0xffff));
            if (dexString(dex, dex.getInt(method + 4)).equals("contains") &&
                dexString(dex, type).equals("Ljava/lang/String;")) contains.add(i);
        }
        int changed = 0;
        // const-string vA, FEATURE; invoke-virtual {vB, vA}, contains; move-result vC
        for (int at = dex.getInt(108); at + 12 <= dex.capacity(); at += 2) {
            if (dex.get(at) != 0x1a || dex.getShort(at + 4) != 0x206e || dex.get(at + 10) != 0x0a) continue;
            int operands = dex.getShort(at + 8) & 0xffff;
            if (!features.contains(dex.getShort(at + 2) & 0xffff) || !contains.contains(dex.getShort(at + 6) & 0xffff)
                || operands >> 4 != (dex.get(at + 1) & 0xff)) continue;
            // const/16 vC, 1; nop; nop
            dex.putShort(at + 4, (short) (dex.get(at + 11) << 8 | 0x13));
            dex.putShort(at + 6, (short) 1);
            dex.putInt(at + 8, 0);
            changed++;
        }
        return changed;
    }

    /** Raises EGL_DEPTH_SIZE in a list of name/value pairs that ends with
        EGL_NONE and also names a color size; anything else is not an EGL list. */
    static int raiseDepth(ByteBuffer code, int start, int count) {
        int depth = -1;
        boolean color = false;
        for (int i = 0; i < count; i += 2) {
            int name = code.getInt(start + 4 * i);
            if (name == 0x3038) {
                if (depth < 0 || !color || code.getInt(depth) >= DEPTH_BITS) return 0;
                code.putInt(depth, DEPTH_BITS);
                return 1;
            }
            if (name < 0x3020 || name > 0x30ff || i + 1 == count) return 0;
            if (name == 0x3025) depth = start + 4 * (i + 1);
            if (name >= 0x3022 && name <= 0x3024) color = true;
        }
        return 0;
    }

    static int startTag(ByteBuffer xml, int at) {
        return xml.getShort(at) == 0x102 ? xml.getInt(at + 20) : -1;
    }

    /** Offset of the attribute of the element at {@code at} that has this name, or -1. */
    static int attribute(ByteBuffer xml, int at, int name) {
        int first = at + 16 + xml.getShort(at + 24);
        for (int i = 0; i < xml.getShort(at + 28); i++)
            if (xml.getInt(first + 20 * i + 4) == name) return first + 20 * i;
        return -1;
    }

    static String string(List<String> pool, ByteBuffer xml, int attribute) {
        return attribute < 0 || xml.getInt(attribute + 8) < 0 ? "" : pool.get(xml.getInt(attribute + 8));
    }

    static byte[] slice(byte[] bytes, int from, int to) { return Arrays.copyOfRange(bytes, from, to); }

    static ByteBuffer little(byte[] bytes) { return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN); }

    /** The binary manifest with StartScreen as the launcher: a copy of the app's
        launcher activity under that name takes over its MAIN/LAUNCHER filter as
        a popup (translucent theme, orientation of the screen behind it), and
        StartSettings, which extends the app's own class, becomes the application class. */
    static byte[] startManifest(byte[] bytes) throws IOException {
        ByteBuffer xml = little(bytes);
        int count = xml.getInt(16), flags = xml.getInt(24), data = 8 + xml.getInt(28), poolEnd = 8 + xml.getInt(12);
        boolean utf8 = (flags & 0x100) != 0;
        if (xml.getShort(0) != 3 || xml.getShort(8) != 1 || xml.getInt(20) != 0)
            throw new IOException("unknown manifest format");
        List<String> pool = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            int at = data + xml.getInt(8 + xml.getShort(10) + 4 * i);
            int length = utf8 ? xml.get(at + 1) : xml.getShort(at);
            if (length < 0) throw new IOException("long manifest string");
            pool.add(utf8 ? new String(bytes, at + 2, length, StandardCharsets.UTF_8)
                          : new String(bytes, at + 2, 2 * length, StandardCharsets.UTF_16LE));
        }
        int nameId = -1, application = -1, activity = -1, filter = -1, launcher = -1, launcherEnd = -1;
        int filterStart = -1, filterEnd = -1, applicationEnd = -1;
        boolean main = false, home = false;
        String packageName = "";
        for (int at = poolEnd; at < bytes.length; at += xml.getInt(at + 4)) {
            if (xml.getShort(at) == 0x180) {
                for (int i = 0; 8 + 4 * i < xml.getInt(at + 4); i++)
                    if (xml.getInt(at + 8 + 4 * i) == 0x01010003) nameId = i;
                continue;
            }
            int tag = startTag(xml, at);
            String element = tag < 0 ? "" : pool.get(tag);
            String value = tag < 0 ? "" : string(pool, xml, attribute(xml, at, nameId));
            if (element.equals("manifest")) packageName = string(pool, xml, attribute(xml, at, pool.indexOf("package")));
            if (element.equals("application")) application = at;
            if (element.equals("activity")) activity = at;
            if (element.equals("activity-alias")) activity = -1;
            if (element.equals("intent-filter")) { filter = at; main = home = false; }
            if (element.equals("action")) main |= value.equals("android.intent.action.MAIN");
            if (element.equals("category")) home |= value.equals("android.intent.category.LAUNCHER");
            if (xml.getShort(at) != 0x103) continue;
            String closed = pool.get(xml.getInt(at + 20));
            int next = at + xml.getInt(at + 4);
            if (closed.equals("intent-filter") && main && home) {
                if (launcher >= 0 || activity < 0) throw new IOException("the start screen needs one launcher activity");
                launcher = activity; filterStart = filter; filterEnd = next;
                main = home = false;
            }
            if (closed.equals("activity") && launcher >= 0 && launcherEnd < 0) launcherEnd = at;
            if (closed.equals("application")) applicationEnd = at;
        }
        if (nameId < 0 || application < 0 || launcherEnd < 0)
            throw new IOException("the start screen needs one launcher activity");
        int ownApplication = attribute(xml, application, nameId);
        gameActivity = qualified(packageName, string(pool, xml, attribute(xml, launcher, nameId)));
        gameApplication = qualified(packageName, string(pool, xml, ownApplication));

        String[] added = FULL_ASPECT
            ? new String[] {"org.armport.start.StartScreen", "org.armport.start.StartSettings", "meta-data", "android.max_aspect", "value"}
            : new String[] {"org.armport.start.StartScreen", "org.armport.start.StartSettings"};
        ByteArrayOutputStream strings = new ByteArrayOutputStream();
        strings.write(slice(bytes, data, poolEnd));
        ByteBuffer offsets = little(new byte[4 * (count + added.length)]);
        for (int i = 0; i < count; i++) offsets.putInt(xml.getInt(8 + xml.getShort(10) + 4 * i));
        for (String text : added) {
            offsets.putInt(strings.size());
            strings.write(text.length());
            strings.write(utf8 ? text.length() : 0);
            strings.write(text.getBytes(utf8 ? StandardCharsets.UTF_8 : StandardCharsets.UTF_16LE));
            strings.write(new byte[utf8 ? 1 : 2]);
        }
        while (strings.size() % 4 != 0) strings.write(0);
        ByteBuffer pooled = little(new byte[28]);
        pooled.put(bytes, 8, 28).putInt(4, 28 + offsets.capacity() + strings.size())
            .putInt(8, count + added.length).putInt(20, 28 + offsets.capacity());

        // The application element with a name attribute; attributes stay sorted by resource id.
        int size = xml.getInt(application + 4), first = application + 16 + xml.getShort(application + 24);
        int attributes = xml.getShort(application + 28), at = 0, resources = poolEnd + 8;
        while (at < attributes && xml.getInt(first + 20 * at + 4) < (xml.getInt(poolEnd + 4) - 8) / 4 &&
               xml.getInt(resources + 4 * xml.getInt(first + 20 * at + 4)) < 0x01010003) at++;
        ByteArrayOutputStream named = new ByteArrayOutputStream();
        if (ownApplication >= 0) {  // Replace its value.
            named.write(slice(bytes, application, application + size));
        } else {
            named.write(slice(bytes, application, first + 20 * at));
            named.write(little(new byte[20]).putInt(xml.getInt(attribute(xml, launcher, nameId))).putInt(nameId)
                .putInt(count + 1).putInt(0x03000008).putInt(count + 1).array());
            named.write(slice(bytes, first + 20 * at, application + size));
        }
        byte[] applicationTag = named.toByteArray();
        if (ownApplication >= 0)
            little(applicationTag).putInt(ownApplication - application + 8, count + 1).putInt(ownApplication - application + 16, count + 1);
        else little(applicationTag).putInt(4, size + 20).putShort(28, (short) (attributes + 1));

        byte[] startTag = slice(bytes, launcher, launcher + xml.getInt(launcher + 4));
        int name = attribute(xml, launcher, nameId) - launcher;
        little(startTag).putInt(name + 8, count).putInt(name + 16, count);
        for (int k = 0; k < xml.getShort(launcher + 28); k++) {
            int row = 16 + xml.getShort(launcher + 24) + 20 * k, id = xml.getInt(launcher + row + 4);
            if (id < 0 || id >= (xml.getInt(poolEnd + 4) - 8) / 4) continue;
            id = xml.getInt(resources + 4 * id);
            if (id == 0x01010000) little(startTag).putInt(row + 16, 0x01030010);  // Theme.Translucent.NoTitleBar
            if (id == 0x0101001e) little(startTag).putInt(row + 16, -1);  // screenOrientation unspecified
        }
        int activityEnd = launcherEnd + xml.getInt(launcherEnd + 4);
        byte[] map = slice(bytes, poolEnd, poolEnd + xml.getInt(poolEnd + 4)), aspect = new byte[0];
        if (FULL_ASPECT) {
            // Attribute names get their ids from the map by string index; 0 is an unnamed one.
            byte[] longer = Arrays.copyOf(map, 8 + 4 * (count + added.length));
            little(longer).putInt(4, longer.length).putInt(8 + 4 * (count + 4), 0x01010024);
            int space = xml.getInt(attribute(xml, launcher, nameId));
            aspect = little(new byte[36 + 2 * 20 + 24]).putShort((short) 0x102).putShort((short) 16).putInt(76)
                .putInt(1).putInt(-1).putInt(-1).putInt(count + 2)
                .putShort((short) 20).putShort((short) 20).putShort((short) 2).putShort((short) 0).putInt(0)
                .putInt(space).putInt(nameId).putInt(count + 3).putInt(0x03000008).putInt(count + 3)
                .putInt(space).putInt(count + 4).putInt(-1).putInt(0x04000008).putInt(Float.floatToIntBits(100f))
                .putShort((short) 0x103).putShort((short) 16).putInt(24).putInt(1).putInt(-1).putInt(-1).putInt(count + 2)
                .array();
            map = longer;
        }
        ByteArrayOutputStream result = new ByteArrayOutputStream();
        byte[][] activities = START_POPUP
            ? new byte[][] {slice(bytes, application + size, filterStart), slice(bytes, filterEnd, activityEnd), startTag,
                            slice(bytes, filterStart, filterEnd), slice(bytes, launcherEnd, applicationEnd)}
            : new byte[][] {slice(bytes, application + size, applicationEnd)};
        for (byte[] part : new byte[][] {slice(bytes, 0, 8), pooled.array(), offsets.array(), strings.toByteArray(),
                map, slice(bytes, poolEnd + xml.getInt(poolEnd + 4), application), applicationTag}) result.write(part);
        for (byte[] part : activities) result.write(part);
        result.write(aspect);
        result.write(slice(bytes, applicationEnd, bytes.length));
        byte[] manifest = result.toByteArray();
        little(manifest).putInt(4, manifest.length);
        return manifest;
    }

    static String qualified(String packageName, String name) {
        if (name.isEmpty() || name.indexOf('.') > 0) return name;
        return packageName + (name.startsWith(".") ? "" : ".") + name;
    }

    static int unsigned(ByteBuffer dex, int[] at) {
        int value = 0, shift = 0, next;
        do { next = dex.get(at[0]++); value |= (next & 127) << shift; shift += 7; } while (next < 0);
        return value;
    }

    /** Whether the dex file declares the class (descriptor {@code type}) as final. */
    static boolean finalClass(byte[] bytes, String type) {
        ByteBuffer dex = little(bytes);
        int strings = dex.getInt(60), types = dex.getInt(68), classes = dex.getInt(100);
        for (int i = 0; i < dex.getInt(96); i++) {
            int definition = classes + 32 * i;
            int[] at = {dex.getInt(strings + 4 * dex.getInt(types + 4 * dex.getInt(definition)))};
            int length = unsigned(dex, at);
            if (length == type.length() && type.equals(new String(bytes, at[0], length, StandardCharsets.UTF_8)))
                return (dex.getInt(definition + 4) & 0x10) != 0;
        }
        return false;
    }

    /** Prints the class StartSettings has to extend, or nothing. */
    static void application(ZipFile apk) throws Exception {
        startManifest(apk.getInputStream(apk.getEntry(MANIFEST)).readAllBytes());
        String type = "L" + gameApplication.replace('.', '/') + ";";
        for (ZipEntry entry : Collections.list(apk.entries()))
            if (dex(entry.getName()) && finalClass(apk.getInputStream(entry).readAllBytes(), type))
                throw new IOException("the app's application class is final: " + gameApplication);
        System.out.println(gameApplication);
    }

    /** Entries the start screen adds: its code as the next dex file, its options, and translations. */
    static Map<String, byte[]> startEntries(Set<String> source) throws IOException {
        Map<String, byte[]> result = new TreeMap<>();
        if (START_DIR.isEmpty()) return result;
        int number = 2;
        while (source.contains("classes" + number + ".dex")) number++;
        String options = Files.readString(Paths.get(START_DIR, "start-screen.json")).trim();
        result.put("classes" + number + ".dex", Files.readAllBytes(Paths.get(START_DIR, "classes.dex")));
        result.put(START_OPTIONS, ("{\"activity\":\"" + gameActivity + "\"," + options.substring(1))
            .getBytes(StandardCharsets.UTF_8));
        File[] languages = new File(START_DIR, "languages").listFiles();
        for (File language : languages == null ? new File[0] : languages)
            result.put(LANGUAGES + language.getName(), Files.readAllBytes(language.toPath()));
        if (source.contains(START_OPTIONS)) throw new IOException("the APK already has a start screen");
        return result;
    }

    /** ARM32 libraries, including those an app unpacks itself when the APK has their replacement. */
    static boolean arm32(String name, Set<String> libraries) {
        if (name.startsWith("lib/armeabi/") || name.startsWith("lib/armeabi-v7a/")) return true;
        String[] parts = name.split("/");
        return parts.length > 2 && parts[0].equals("assets") && parts[parts.length - 2].startsWith("armeabi") &&
            libraries.contains("lib/arm64-v8a/" + parts[parts.length - 1]);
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
        if (args.length == 2 && args[0].equals("application")) {
            try (ZipFile apk = new ZipFile(args[1])) { application(apk); }
            return;
        }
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
                            (dropArm32 && arm32(name, libraries.keySet()))) continue;
                        try (InputStream input = original.getInputStream(entry)) {
                            put(output, name, payload(name, input.readAllBytes()), entry.getMethod());
                        }
                    }
                    for (Map.Entry<String, byte[]> entry : startEntries(source.keySet()).entrySet())
                        put(output, entry.getKey(), entry.getValue(), ZipEntry.DEFLATED);
                    for (Map.Entry<String, Path> lib : libraries.entrySet())
                        put(output, lib.getKey(), Files.readAllBytes(lib.getValue()), method);
                }
            }
            try (ZipFile result = new ZipFile(args[2])) {
                Map<String, ZipEntry> actual = entries(result);
                Set<String> expected = new TreeSet<>(libraries.keySet());
                int preserved = 0, dropped = 0;
                depthLists = cpuChecks = 0;
                for (ZipEntry entry : source.values()) {
                    String name = entry.getName();
                    if (signature(name) || libraries.containsKey(name)) continue;
                    if (dropArm32 && arm32(name, libraries.keySet())) { dropped++; continue; }
                    expected.add(name);
                    if (!actual.containsKey(name)) throw new IOException("missing original entry: " + name);
                    try (InputStream a = original.getInputStream(entry);
                         InputStream b = result.getInputStream(actual.get(name))) {
                        if (!Arrays.equals(payload(name, a.readAllBytes()), b.readAllBytes()))
                            throw new IOException("original payload changed: " + name);
                    }
                    preserved++;
                }
                for (Map.Entry<String, byte[]> added : startEntries(source.keySet()).entrySet()) {
                    expected.add(added.getKey());
                    if (!actual.containsKey(added.getKey())) throw new IOException("missing start screen");
                    try (InputStream input = result.getInputStream(actual.get(added.getKey()))) {
                        if (!Arrays.equals(input.readAllBytes(), added.getValue()))
                            throw new IOException("packaged start screen differs");
                    }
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
                if (DEPTH_BITS != 0 && depthLists == 0)
                    throw new IOException("no EGL attribute list asks for less than " + DEPTH_BITS + " depth bits");
                actual.keySet().removeIf(SrApkPackage::signature);
                if (!actual.keySet().equals(expected)) throw new IOException("unexpected APK payload");
                System.out.println("sr-apk-payload=PASS preserved_entries=" + preserved +
                    " arm64_libraries=" + libraries.size() + " arm64_method=" + args[4] +
                    " dropped_arm32_entries=" + dropped + " raised_depth_lists=" + depthLists +
                    " cpu_feature_checks=" + cpuChecks +
                    " start_screen=" + (START_DIR.isEmpty() ? "none" : gameActivity));
            }
        }
    }
}
