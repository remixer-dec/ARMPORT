package com.armport.reference;

import java.io.*;
import java.util.Arrays;

/** One bounded retry window; a lost response never consumes the stream twice. */
public final class BackupStreamCursor {
    private final InputStream input;
    private byte[] previous = new byte[0];
    private long previousOffset = -1, nextOffset;
    private int previousRequest;
    public BackupStreamCursor(InputStream input) { this.input = input; }

    public synchronized byte[] read(long offset, int length) throws IOException {
        if (length < 1 || length > 256 * 1024 || offset < 0) throw new IOException("RANGE_INVALID");
        if (offset == previousOffset && length == previousRequest) return previous;
        if (offset != nextOffset) throw new IOException("OFFSET_INVALID");
        byte[] buffer = new byte[length];
        int count = input.read(buffer);
        if (count == -1) count = 0;
        else if (count == 0) throw new IOException("STREAM_NOT_PROGRESSING");
        previous = Arrays.copyOf(buffer, count);
        previousOffset = offset;
        previousRequest = length;
        nextOffset = Math.addExact(offset, count);
        return previous;
    }
}
