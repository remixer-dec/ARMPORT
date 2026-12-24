package org.armport.start;

import java.io.DataInputStream;
import java.io.EOFException;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/** Makes the game's data files for a translation from the original ones and
    their changes (_changed_file in unity_text.py), so the APK needs no copies. */
final class LanguageArchive {
    interface Files { InputStream open(String asset) throws IOException; }

    private LanguageArchive() {}

    /** Writes the archive, whose entries are not compressed. "original" is a file to work with. */
    static void write(DataInputStream changes, OutputStream output, Files game, File original) throws IOException {
        ZipOutputStream archive = new ZipOutputStream(output);
        archive.setMethod(ZipOutputStream.STORED);
        for (int files = changes.readInt(); files > 0; files--) {
            String name = changes.readUTF();
            ZipEntry entry = new ZipEntry(name);
            long left = changes.readInt();
            entry.setSize(left);
            entry.setCompressedSize(left);
            entry.setCrc(changes.readInt() & 0xFFFFFFFFL);  // closeEntry() checks it.
            archive.putNextEntry(entry);
            RandomAccessFile source = null;
            try {
                while (left > 0) {
                    int length = changes.readInt(), offset = changes.readInt();
                    if (offset < 0) {
                        copy(changes, archive, length);
                    } else {
                        if (source == null) source = stored(game, name, original);
                        source.seek(offset);
                        byte[] buffer = new byte[1 << 16];
                        for (int done = 0, count; done < length; done += count) {
                            count = source.read(buffer, 0, Math.min(buffer.length, length - done));
                            if (count < 0) throw new EOFException(name);
                            archive.write(buffer, 0, count);
                        }
                    }
                    left -= length;
                }
            } finally {
                if (source != null) source.close();
                original.delete();
            }
            archive.closeEntry();
        }
        archive.finish();
        archive.flush();
    }

    private static RandomAccessFile stored(Files game, String name, File file) throws IOException {
        try (InputStream input = game.open(name.substring("assets/".length())); OutputStream output = new FileOutputStream(file)) {
            copy(input, output, Long.MAX_VALUE);
        }
        return new RandomAccessFile(file, "r");
    }

    /** Copies that many bytes, or all with Long.MAX_VALUE. */
    static void copy(InputStream input, OutputStream output, long length) throws IOException {
        byte[] buffer = new byte[1 << 16];
        while (length > 0) {
            int count = input.read(buffer, 0, (int) Math.min(buffer.length, length));
            if (count < 0) {
                if (length < Long.MAX_VALUE >> 1) throw new EOFException();
                return;
            }
            output.write(buffer, 0, count);
            length -= count;
        }
    }
}
