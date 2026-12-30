package id.my.pjm.toys.ageha;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Stateless, zero-dependency DEX locator for Discord's obfuscated Phoenix
 * launcher method on {@code Lcom/discord/phoenix_launch/PhoenixLaunch;}.
 *
 * <p>Mirrors {@code crates/patcher/src/dex.rs}: finds the unique method on
 * {@code PhoenixLaunch} whose prototype is {@code (Landroid/content/Context;)Z} or
 * {@code (Landroid/content/ContextWrapper;)Z} and whose bytecode loads {@code "phoenix"}.
 *
 * <p>Maps {@code STORED} DEX entries directly from the APK with {@link FileChannel#map}
 * to avoid allocating multi-megabyte heap copies on cold start, falling back to
 * {@link ZipFile} for {@code DEFLATED} entries or ZIP64 archives.
 */
final class DexLocator {
    private static final int DEX_MAGIC_PREFIX = 0x0A786564; // "dex\n" LE
    private static final int ZIP_SIG_LFH = 0x04034B50;
    private static final int ZIP_SIG_CD = 0x02014B50;
    private static final int ZIP_SIG_EOCD = 0x06054B50;
    private static final long MAX_CD_BYTES = 16L * 1024L * 1024L;

    private static final String LAUNCHER_CLASS = "Lcom/discord/phoenix_launch/PhoenixLaunch;";
    private static final String ANCHOR_STRING = "phoenix";
    private static final String TYPE_BOOL = "Z";
    private static final String TYPE_CONTEXT = "Landroid/content/Context;";
    private static final String TYPE_CONTEXT_WRAPPER = "Landroid/content/ContextWrapper;";

    private static final int OP_CONST_STRING = 0x1A;
    private static final int OP_CONST_STRING_JUMBO = 0x1B;

    private static final LauncherMethod NO_UNIQUE_MATCH = new LauncherMethod("", false);

    // Dalvik instruction width in 16-bit code units for every opcode 0x00..0xFF.
    private static final byte[] OPCODE_WIDTHS = {
        // 0x00..0x0F
        1, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 1, 1, 1, 1, 1,
        // 0x10..0x1F
        1, 1, 1, 2, 3, 2, 2, 3, 5, 2, 2, 3, 2, 1, 1, 2,
        // 0x20..0x2F
        2, 1, 2, 2, 3, 3, 3, 1, 1, 2, 3, 3, 3, 2, 2, 2,
        // 0x30..0x3F
        2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1,
        // 0x40..0x4F
        1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
        // 0x50..0x5F
        2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
        // 0x60..0x6F
        2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3,
        // 0x70..0x7F
        3, 3, 3, 1, 3, 3, 3, 3, 3, 1, 1, 1, 1, 1, 1, 1,
        // 0x80..0x8F
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        // 0x90..0x9F
        2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
        // 0xA0..0xAF
        2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
        // 0xB0..0xBF
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        // 0xC0..0xCF
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        // 0xD0..0xDF
        2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
        // 0xE0..0xEF
        2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        // 0xF0..0xFF
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 4, 4, 3, 3, 2, 2,
    };

    private DexLocator() {}

    static final class LauncherMethod {
        final String name;
        final boolean isContextWrapper;

        LauncherMethod(String name, boolean isContextWrapper) {
            this.name = name;
            this.isContextWrapper = isContextWrapper;
        }
    }

    private static final class DexEntry {
        final String name;
        final boolean canMap;
        final long size;
        final long localHeaderOff;

        DexEntry(String name, boolean canMap, long size, long localHeaderOff) {
            this.name = name;
            this.canMap = canMap;
            this.size = size;
            this.localHeaderOff = localHeaderOff;
        }
    }

    static LauncherMethod findLauncherMethod(String apkPath) throws IOException {
        try (RandomAccessFile raf = new RandomAccessFile(apkPath, "r");
                FileChannel ch = raf.getChannel()) {
            long fileSize = ch.size();
            List<DexEntry> entries = findDexEntries(ch, fileSize);
            ZipFile zip = null;
            try {
                if (entries == null) {
                    zip = new ZipFile(apkPath);
                    entries = listDexEntriesViaZip(zip);
                }
                entries.sort((a, b) -> {
                    int c = Integer.compare(a.name.length(), b.name.length());
                    return c != 0 ? c : a.name.compareTo(b.name);
                });

                ByteBuffer lfh = ByteBuffer.allocate(30).order(ByteOrder.LITTLE_ENDIAN);
                for (DexEntry entry : entries) {
                    ByteBuffer dex = entry.canMap ? mapStoredEntry(ch, fileSize, entry, lfh) : null;
                    if (dex == null) {
                        if (zip == null) zip = new ZipFile(apkPath);
                        ZipEntry ze = zip.getEntry(entry.name);
                        if (ze == null) continue;
                        dex = ByteBuffer.wrap(readZipEntry(zip, ze)).order(ByteOrder.LITTLE_ENDIAN);
                    }
                    LauncherMethod result = scanDex(dex);
                    if (result == null) continue;
                    return result == NO_UNIQUE_MATCH ? null : result;
                }
                return null;
            } finally {
                if (zip != null) zip.close();
            }
        }
    }

    private static List<DexEntry> findDexEntries(FileChannel ch, long fileSize) throws IOException {
        if (fileSize < 22L) return null;
        int tailLen = (int) Math.min(fileSize, 22L + 65535L);
        long tailStart = fileSize - tailLen;
        ByteBuffer tail = ByteBuffer.allocate(tailLen).order(ByteOrder.LITTLE_ENDIAN);
        readFully(ch, tail, tailStart);

        int eocd = -1;
        for (int i = tailLen - 22; i >= 0; i--) {
            if (tail.getInt(i) == ZIP_SIG_EOCD
                    && i + 22 + (tail.getShort(i + 20) & 0xFFFF) == tailLen) {
                eocd = i;
                break;
            }
        }
        if (eocd < 0) return null;

        int diskNum = tail.getShort(eocd + 4) & 0xFFFF;
        int cdDisk = tail.getShort(eocd + 6) & 0xFFFF;
        int diskEntries = tail.getShort(eocd + 8) & 0xFFFF;
        int totalEntries = tail.getShort(eocd + 10) & 0xFFFF;
        long cdSize = Integer.toUnsignedLong(tail.getInt(eocd + 12));
        long cdOffset = Integer.toUnsignedLong(tail.getInt(eocd + 16));
        if (diskNum != 0 || cdDisk != 0 || diskEntries != totalEntries
                || totalEntries == 0xFFFF || cdSize == 0xFFFFFFFFL || cdOffset == 0xFFFFFFFFL
                || cdSize > MAX_CD_BYTES || cdOffset + cdSize > fileSize) {
            return null;
        }

        ByteBuffer cd = ByteBuffer.allocate((int) cdSize).order(ByteOrder.LITTLE_ENDIAN);
        readFully(ch, cd, cdOffset);
        byte[] cdBytes = cd.array();
        List<DexEntry> entries = new ArrayList<>();
        int pos = 0;
        for (int i = 0; i < totalEntries; i++) {
            if (pos + 46 > cdBytes.length || cd.getInt(pos) != ZIP_SIG_CD) return null;
            int flags = cd.getShort(pos + 8) & 0xFFFF;
            int method = cd.getShort(pos + 10) & 0xFFFF;
            long compSize = Integer.toUnsignedLong(cd.getInt(pos + 20));
            long uncompSize = Integer.toUnsignedLong(cd.getInt(pos + 24));
            int nameLen = cd.getShort(pos + 28) & 0xFFFF;
            int extraLen = cd.getShort(pos + 30) & 0xFFFF;
            int commentLen = cd.getShort(pos + 32) & 0xFFFF;
            long localHeaderOff = Integer.toUnsignedLong(cd.getInt(pos + 42));
            int next = pos + 46 + nameLen + extraLen + commentLen;
            if (next > cdBytes.length) return null;
            if (isTopLevelDexName(cdBytes, pos + 46, nameLen)) {
                String name = new String(cdBytes, pos + 46, nameLen, StandardCharsets.UTF_8);
                boolean canMap = method == 0
                        && (flags & 1) == 0
                        && compSize == uncompSize
                        && uncompSize > 0
                        && uncompSize <= Integer.MAX_VALUE
                        && localHeaderOff != 0xFFFFFFFFL;
                entries.add(new DexEntry(name, canMap, uncompSize, localHeaderOff));
            }
            pos = next;
        }
        return entries;
    }

    private static List<DexEntry> listDexEntriesViaZip(ZipFile zip) {
        List<DexEntry> entries = new ArrayList<>();
        Enumeration<? extends ZipEntry> all = zip.entries();
        while (all.hasMoreElements()) {
            String name = all.nextElement().getName();
            if (name.startsWith("classes") && name.endsWith(".dex") && name.indexOf('/') < 0) {
                entries.add(new DexEntry(name, false, -1L, -1L));
            }
        }
        return entries;
    }

    private static ByteBuffer mapStoredEntry(
            FileChannel ch, long fileSize, DexEntry entry, ByteBuffer lfh) throws IOException {
        if (entry.localHeaderOff + 30L > fileSize) return null;
        lfh.clear();
        readFully(ch, lfh, entry.localHeaderOff);
        if (lfh.getInt(0) != ZIP_SIG_LFH) return null;
        int lfhNameLen = lfh.getShort(26) & 0xFFFF;
        int lfhExtraLen = lfh.getShort(28) & 0xFFFF;
        long dataOff = entry.localHeaderOff + 30L + lfhNameLen + lfhExtraLen;
        if (dataOff + entry.size > fileSize) return null;
        return ch.map(FileChannel.MapMode.READ_ONLY, dataOff, entry.size)
                .order(ByteOrder.LITTLE_ENDIAN);
    }

    private static void readFully(FileChannel ch, ByteBuffer dst, long offset) throws IOException {
        long pos = offset;
        while (dst.hasRemaining()) {
            int n = ch.read(dst, pos);
            if (n < 0) throw new EOFException("unexpected EOF at " + pos);
            pos += n;
        }
    }

    private static byte[] readZipEntry(ZipFile zip, ZipEntry entry) throws IOException {
        long size = entry.getSize();
        try (InputStream in = zip.getInputStream(entry)) {
            if (size >= 1L && size <= Integer.MAX_VALUE) {
                byte[] bytes = new byte[(int) size];
                new DataInputStream(in).readFully(bytes);
                return bytes;
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        }
    }

    private static boolean isTopLevelDexName(byte[] buf, int off, int len) {
        if (len < 11) return false;
        if (buf[off] != 'c' || buf[off + 1] != 'l' || buf[off + 2] != 'a'
                || buf[off + 3] != 's' || buf[off + 4] != 's' || buf[off + 5] != 'e'
                || buf[off + 6] != 's') {
            return false;
        }
        if (buf[off + len - 4] != '.' || buf[off + len - 3] != 'd'
                || buf[off + len - 2] != 'e' || buf[off + len - 1] != 'x') {
            return false;
        }
        for (int i = off + 7; i < off + len - 4; i++) {
            if (buf[i] == '/') return false;
        }
        return true;
    }

    /**
     * Returns {@code null} if {@code PhoenixLaunch} is not defined in {@code dex},
     * {@link #NO_UNIQUE_MATCH} if it is defined without a unique matching method,
     * or the unique matching {@link LauncherMethod}.
     */
    static LauncherMethod scanDex(ByteBuffer dex) {
        if (dex.limit() < 112 || dex.getInt(0) != DEX_MAGIC_PREFIX) return null;

        int strCount = dex.getInt(56);
        int strOff = dex.getInt(60);
        int typeCount = dex.getInt(64);
        int typeOff = dex.getInt(68);
        int protoOff = dex.getInt(76);
        int methOff = dex.getInt(92);
        int clsCount = dex.getInt(96);
        int clsOff = dex.getInt(100);

        int classStrIdx = findString(dex, strCount, strOff, LAUNCHER_CLASS);
        if (classStrIdx < 0) return null;
        int classTypeIdx = findType(dex, typeCount, typeOff, classStrIdx);
        if (classTypeIdx < 0) return null;

        int classDataOff = -1;
        for (int i = 0; i < clsCount; i++) {
            int base = clsOff + i * 32;
            if (dex.getInt(base) == classTypeIdx) {
                classDataOff = dex.getInt(base + 24);
                break;
            }
        }
        if (classDataOff <= 0) return null;

        int anchorStrIdx = findString(dex, strCount, strOff, ANCHOR_STRING);
        int boolTypeIdx = findTypeByName(dex, strCount, strOff, typeCount, typeOff, TYPE_BOOL);
        if (anchorStrIdx < 0 || boolTypeIdx < 0) return NO_UNIQUE_MATCH;

        int ctxTypeIdx = findTypeByName(dex, strCount, strOff, typeCount, typeOff, TYPE_CONTEXT);
        int ctxWrapperTypeIdx = findTypeByName(
                dex, strCount, strOff, typeCount, typeOff, TYPE_CONTEXT_WRAPPER);

        int[] cursor = {classDataOff};
        int staticFields = readUleb128(dex, cursor);
        int instanceFields = readUleb128(dex, cursor);
        int directMethods = readUleb128(dex, cursor);
        int virtualMethods = readUleb128(dex, cursor);

        int skipFields = (staticFields + instanceFields) * 2;
        for (int i = 0; i < skipFields; i++) {
            readUleb128(dex, cursor);
        }

        LauncherMethod found = null;
        for (int group = 0; group < 2; group++) {
            int count = group == 0 ? directMethods : virtualMethods;
            int methodIdx = 0;
            for (int i = 0; i < count; i++) {
                methodIdx += readUleb128(dex, cursor);
                readUleb128(dex, cursor); // access_flags
                int codeOff = readUleb128(dex, cursor);
                if (codeOff == 0) continue;

                int mOff = methOff + methodIdx * 8;
                int protoIdx = dex.getShort(mOff + 2) & 0xFFFF;
                int pOff = protoOff + protoIdx * 12;
                if (dex.getInt(pOff + 4) != boolTypeIdx) continue;

                int paramsOff = dex.getInt(pOff + 8);
                if (paramsOff == 0 || dex.getInt(paramsOff) != 1) continue;
                int paramTypeIdx = dex.getShort(paramsOff + 4) & 0xFFFF;
                boolean isWrapper;
                if (paramTypeIdx == ctxWrapperTypeIdx) {
                    isWrapper = true;
                } else if (paramTypeIdx == ctxTypeIdx) {
                    isWrapper = false;
                } else {
                    continue;
                }

                if (!loadsString(dex, codeOff, anchorStrIdx)) continue;

                String name = readStringAt(dex, strOff, dex.getInt(mOff + 4));
                if (found != null) return NO_UNIQUE_MATCH;
                found = new LauncherMethod(name, isWrapper);
            }
        }
        return found != null ? found : NO_UNIQUE_MATCH;
    }

    private static boolean loadsString(ByteBuffer dex, int codeOff, int targetStrIdx) {
        int insnsSize = dex.getInt(codeOff + 12);
        int insnsBase = codeOff + 16;
        if (insnsSize <= 0 || insnsBase + insnsSize * 2 > dex.limit()) return false;

        int pc = 0;
        while (pc < insnsSize) {
            int word = dex.getShort(insnsBase + pc * 2) & 0xFFFF;
            int op = word & 0xFF;
            if (op == 0 && word != 0) {
                int payloadWidth;
                if (word == 0x0100) {
                    if (pc + 2 > insnsSize) return false;
                    payloadWidth = 4 + (dex.getShort(insnsBase + (pc + 1) * 2) & 0xFFFF) * 2;
                } else if (word == 0x0200) {
                    if (pc + 2 > insnsSize) return false;
                    payloadWidth = 2 + (dex.getShort(insnsBase + (pc + 1) * 2) & 0xFFFF) * 4;
                } else if (word == 0x0300) {
                    if (pc + 4 > insnsSize) return false;
                    int elemWidth = dex.getShort(insnsBase + (pc + 1) * 2) & 0xFFFF;
                    int count = dex.getInt(insnsBase + (pc + 2) * 2);
                    payloadWidth = 4 + (int) (((long) elemWidth * count + 1L) / 2L);
                } else {
                    payloadWidth = 1;
                }
                if (payloadWidth <= 0) return false;
                pc += payloadWidth;
                continue;
            }

            if (op == OP_CONST_STRING && pc + 2 <= insnsSize) {
                int idx = dex.getShort(insnsBase + (pc + 1) * 2) & 0xFFFF;
                if (idx == targetStrIdx) return true;
            } else if (op == OP_CONST_STRING_JUMBO && pc + 3 <= insnsSize) {
                int idx = dex.getInt(insnsBase + (pc + 1) * 2);
                if (idx == targetStrIdx) return true;
            }
            pc += OPCODE_WIDTHS[op];
        }
        return false;
    }

    private static int findTypeByName(
            ByteBuffer dex, int strCount, int strOff, int typeCount, int typeOff, String descriptor) {
        int strIdx = findString(dex, strCount, strOff, descriptor);
        return strIdx < 0 ? -1 : findType(dex, typeCount, typeOff, strIdx);
    }

    private static int findString(ByteBuffer dex, int count, int tableOff, String target) {
        int lo = 0;
        int hi = count - 1;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            int cmp = readStringAt(dex, tableOff, mid).compareTo(target);
            if (cmp < 0) {
                lo = mid + 1;
            } else if (cmp > 0) {
                hi = mid - 1;
            } else {
                return mid;
            }
        }
        return -1;
    }

    private static int findType(ByteBuffer dex, int count, int tableOff, int descriptorIdx) {
        int lo = 0;
        int hi = count - 1;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            int cmp = Integer.compareUnsigned(dex.getInt(tableOff + mid * 4), descriptorIdx);
            if (cmp < 0) {
                lo = mid + 1;
            } else if (cmp > 0) {
                hi = mid - 1;
            } else {
                return mid;
            }
        }
        return -1;
    }

    private static String readStringAt(ByteBuffer dex, int strTableOff, int idx) {
        int pos = dex.getInt(strTableOff + idx * 4);
        int utf16Len = 0;
        int shift = 0;
        while (true) {
            int b = dex.get(pos++) & 0xFF;
            utf16Len |= (b & 0x7F) << shift;
            if ((b & 0x80) == 0) break;
            shift += 7;
        }
        char[] out = new char[utf16Len];
        int i = 0;
        while (i < utf16Len) {
            int a = dex.get(pos++) & 0xFF;
            if (a == 0) break;
            if (a < 0x80) {
                out[i++] = (char) a;
            } else if ((a & 0xE0) == 0xC0) {
                int b = dex.get(pos++) & 0xFF;
                out[i++] = (char) (((a & 0x1F) << 6) | (b & 0x3F));
            } else {
                int b = dex.get(pos++) & 0xFF;
                int c = dex.get(pos++) & 0xFF;
                out[i++] = (char) (((a & 0x0F) << 12) | ((b & 0x3F) << 6) | (c & 0x3F));
            }
        }
        return new String(out, 0, i);
    }

    private static int readUleb128(ByteBuffer dex, int[] cursor) {
        int result = 0;
        int shift = 0;
        int pos = cursor[0];
        while (true) {
            int b = dex.get(pos++) & 0xFF;
            result |= (b & 0x7F) << shift;
            if ((b & 0x80) == 0) break;
            shift += 7;
        }
        cursor[0] = pos;
        return result;
    }
}
