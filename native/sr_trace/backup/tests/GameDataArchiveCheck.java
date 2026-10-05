import com.armport.reference.GameDataArchive;
import com.armport.reference.BackupStreamCursor;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;

public class GameDataArchiveCheck {
    public static void main(String[] args) throws Exception {
        Path temporary = Files.createTempDirectory("sr-data-backup-check-");
        File root = Files.createDirectory(temporary.resolve("source")).toFile();
        Files.write(root.toPath().resolve("save.dat"), new byte[]{1, 2, 3});
        Files.createDirectory(root.toPath().resolve("empty"));
        Files.createDirectory(root.toPath().resolve("cache"));
        Files.write(root.toPath().resolve("cache/temp.dat"), new byte[]{4});
        List<GameDataArchive.Root> roots = Arrays.asList(new GameDataArchive.Root("private", root, "cache"),
            new GameDataArchive.Root("optional", temporary.resolve("absent").toFile()));
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        GameDataArchive.write(roots, output);
        Set<String> names = new HashSet<>();
        try (ZipInputStream zip = new ZipInputStream(new ByteArrayInputStream(output.toByteArray()))) {
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                names.add(entry.getName());
                while (zip.read() != -1) { }
            }
        }
        if (!names.contains("private/save.dat") || !names.contains("private/empty/") ||
            !names.contains("backup-manifest.json") || names.contains("private/cache/")) throw new AssertionError("scope");
        Files.write(temporary.resolve("outside"), new byte[]{8});
        Files.createSymbolicLink(root.toPath().resolve("escape"), temporary.resolve("outside"));
        try {
            GameDataArchive.write(roots, new ByteArrayOutputStream()); throw new AssertionError("symlink accepted");
        } catch (IOException expected) {
            if (!expected.getMessage().equals("SOURCE_SYMLINK")) throw expected;
        }
        Files.delete(root.toPath().resolve("escape"));
        Files.createSymbolicLink(root.toPath().resolve("dangling"), temporary.resolve("missing"));
        try {
            GameDataArchive.write(roots, new ByteArrayOutputStream()); throw new AssertionError("dangling symlink accepted");
        } catch (IOException expected) { }
        Files.delete(root.toPath().resolve("dangling"));
        OutputStream mutate = new ByteArrayOutputStream() {
            boolean changed;
            @Override public void write(byte[] bytes, int offset, int count) {
                if (!changed) {
                    changed = true;
                    try { Files.write(root.toPath().resolve("new-save.dat"), new byte[]{9}); }
                    catch (IOException failure) { throw new RuntimeException(failure); }
                }
                super.write(bytes, offset, count);
            }
        };
        try {
            GameDataArchive.write(roots, mutate); throw new AssertionError("source change accepted");
        } catch (IOException expected) {
            if (!expected.getMessage().equals("SOURCE_CHANGED")) throw expected;
        }
        try {
            new GameDataArchive.Root("../unsafe", root); throw new AssertionError("unsafe label accepted");
        } catch (IOException expected) { }
        BackupStreamCursor cursor = new BackupStreamCursor(new ByteArrayInputStream(new byte[]{1, 2, 3}));
        byte[] first = cursor.read(0, 2);
        if (!Arrays.equals(first, new byte[]{1, 2}) || !Arrays.equals(cursor.read(0, 2), first))
            throw new AssertionError("lost-response retry");
        for (long offset : new long[]{-1, 1, 10}) {
            try { cursor.read(offset, 2); throw new AssertionError("wrong cursor accepted"); }
            catch (IOException expected) { }
        }
        for (int length : new int[]{0, 256 * 1024 + 1}) {
            try { cursor.read(2, length); throw new AssertionError("wrong range accepted"); }
            catch (IOException expected) { }
        }
        if (!Arrays.equals(cursor.read(2, 2), new byte[]{3}) || cursor.read(3, 2).length != 0 ||
            cursor.read(3, 2).length != 0) throw new AssertionError("complete tail");
        System.out.println("game-data-archive=PASS scope=generic empty_dirs=preserved symlinks=rejected changed_source=rejected retry_cursor=checked");
    }
}
