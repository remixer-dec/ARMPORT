package com.armport.remote.worker;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Locale;

/** Run against an APK on dalvikvm32, without installing or starting its worker.
 * Reflection keeps this diagnostic independent of Kotlin/compiler internals.
 * Both implementations hash the same native bytes; no identities are printed.
 */
public final class NativePayloadDigestProbe {
    public static void main(String[] args) throws Exception {
        Class<?> type = Class.forName("com.armport.remote.worker.NativePayloadMemory");
        Object memory = type.getField("INSTANCE").get(null);
        Method allocate = type.getMethod("allocate", int.class);
        Method free = type.getMethod("free", long.class);
        Method write = type.getMethod("write", long.class, int.class, byte[].class, int.class, int.class);
        Method hash = type.getMethod("sha256", long.class);
        byte[] chunk = new byte[65536];
        for (int i = 0; i < chunk.length; ++i) chunk[i] = (byte)(i * 37 + i / 251);
        int cases = 0;
        for (int size : new int[]{1, 55, 56, 63, 64, 65, 127, 128, 129, 65537, 26 * 1024 * 1024}) {
            long handle = (Long)allocate.invoke(memory, size);
            if (handle == 0) throw new AssertionError("allocation rejected");
            try {
                MessageDigest expected = MessageDigest.getInstance("SHA-256");
                for (int offset = 0; offset < size;) {
                    int length = Math.min(chunk.length, size - offset);
                    write.invoke(memory, handle, offset, chunk, 0, length);
                    expected.update(chunk, 0, length);
                    offset += length;
                }
                byte[] reference = expected.digest();
                if (!Arrays.equals(reference, (byte[])hash.invoke(memory, handle)))
                    throw new AssertionError("native extent differs: " + size);
                // Reusing a pointer must not reuse a stale digest after mutation.
                byte[] changed = {(byte)(chunk[(size - 1) % chunk.length] ^ 1)};
                write.invoke(memory, handle, size - 1, changed, 0, 1);
                if (Arrays.equals(reference, (byte[])hash.invoke(memory, handle)))
                    throw new AssertionError("mutation was not observed");
                write.invoke(memory, handle, size - 1, chunk, (size - 1) % chunk.length, 1);
                if (!Arrays.equals(reference, (byte[])hash.invoke(memory, handle)))
                    throw new AssertionError("restoration differs");
                ++cases;
                if (size > 1024 * 1024) {
                    int repeats = 5;
                    long start = System.nanoTime();
                    for (int i = 0; i < repeats; ++i)
                        if (!Arrays.equals(reference, (byte[])hash.invoke(memory, handle)))
                            throw new AssertionError("repeat differs");
                    double seconds = (System.nanoTime() - start) / 1e9;
                    System.out.printf(Locale.ROOT,
                        "native_digest size_mib=26 repeats=%d mean_ms=%.3f mib_per_s=%.1f%n",
                        repeats, seconds * 1000 / repeats, 26 * repeats / seconds);
                }
            } finally {
                free.invoke(memory, handle);
            }
        }
        try {
            hash.invoke(memory, 0L);
            throw new AssertionError("null native handle accepted");
        } catch (InvocationTargetException expected) {
            if (!expected.getCause().getClass().getName().equals(
                    "com.armport.remote.worker.ProtocolFailure")) throw expected;
        }
        System.out.println("native_digest=PASS cases=" + cases + " mutation_checks=" + cases + " invalid_handle=1");
    }
}
