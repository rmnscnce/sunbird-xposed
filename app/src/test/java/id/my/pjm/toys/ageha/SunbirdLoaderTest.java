package id.my.pjm.toys.ageha;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeNotNull;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;
import org.junit.Test;

public class SunbirdLoaderTest {
    @Test
    public void iconAliasesRestoreMatchesSunbirdPatcher() {
        String input = "drawable ic_mana_puzzle_piece renamed_puzzle\r\n"
                + "drawable ic_mana_angle_brackets original_console\n"
                + "drawable ic_mana_embed renamed_embed\n";
        String expected = "drawable ic_mana_puzzle_piece renamed_puzzle\r\n"
                + "drawable ic_mana_angle_brackets original_console\n"
                + "drawable ic_mana_embed renamed_embed\n"
                + "drawable ic_mana_puzzle_piece_plus renamed_puzzle";
        assertEquals(expected, SunbirdModule.restoreIconAliases(input));
        assertEquals(expected, SunbirdModule.restoreIconAliases(expected));
    }

    @Test
    public void dexLocatorAndAliasesWorkOnRealDiscordApk() throws IOException {
        String apkPath = System.getProperty("sunbird.test.apk");
        assumeNotNull("pass -Dsunbird.test.apk=<path/to/base.apk> to run", apkPath);
        File file = new File(apkPath);
        assertTrue("test APK missing: " + apkPath, file.isFile());

        long t0 = System.nanoTime();
        DexLocator.LauncherMethod found = DexLocator.findLauncherMethod(file.getPath());
        double elapsedMs = (System.nanoTime() - t0) / 1_000_000.0;
        assertNotNull("PhoenixLaunch launcher method not found", found);
        String expectedName = System.getProperty("sunbird.test.expectedMethod");
        if (expectedName != null) assertEquals(expectedName, found.name);
        String expectedWrapper = System.getProperty("sunbird.test.expectedWrapper");
        if (expectedWrapper != null) assertEquals(Boolean.parseBoolean(expectedWrapper), found.isContextWrapper);
        System.out.printf(
                "DexLocator (STORED/mmap) found PhoenixLaunch.%s(%s) in %.2f ms%n",
                found.name,
                found.isContextWrapper ? "ContextWrapper" : "Context",
                elapsedMs);

        File deflatedApk = File.createTempFile("sunbird-deflated-", ".apk");
        deflatedApk.deleteOnExit();
        try (ZipFile zip = new ZipFile(file);
                ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(deflatedApk))) {
            Enumeration<? extends ZipEntry> all = zip.entries();
            while (all.hasMoreElements()) {
                ZipEntry ze = all.nextElement();
                String name = ze.getName();
                if (!name.startsWith("classes") || !name.endsWith(".dex") || name.indexOf('/') >= 0) {
                    continue;
                }
                ZipEntry outEntry = new ZipEntry(name);
                outEntry.setMethod(ZipEntry.DEFLATED);
                zos.putNextEntry(outEntry);
                try (InputStream in = zip.getInputStream(ze)) {
                    in.transferTo(zos);
                }
                zos.closeEntry();
            }

            ZipEntry aliasEntry = zip.getEntry("assets/phoenix_fat_client_aliases.txt");
            assertNotNull(aliasEntry);
            String raw;
            try (InputStream in = zip.getInputStream(aliasEntry)) {
                raw = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            }
            String patched = SunbirdModule.restoreIconAliases(raw);
            int added = countLines(patched) - countLines(raw.stripTrailing());
            System.out.printf("restoreIconAliases added %d fallback alias(es)%n", added);
            assertEquals("expected idempotency", patched, SunbirdModule.restoreIconAliases(patched));
        }

        long t1 = System.nanoTime();
        DexLocator.LauncherMethod deflatedFound = DexLocator.findLauncherMethod(deflatedApk.getPath());
        double deflatedMs = (System.nanoTime() - t1) / 1_000_000.0;
        assertNotNull(deflatedFound);
        assertEquals(found.name, deflatedFound.name);
        assertEquals(found.isContextWrapper, deflatedFound.isContextWrapper);
        System.out.printf("DexLocator (DEFLATED fallback) found %s in %.2f ms%n", deflatedFound.name, deflatedMs);
    }

    private static int countLines(String s) {
        if (s.isEmpty()) return 0;
        int count = 1;
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) == '\n') count++;
        }
        return count;
    }
}
