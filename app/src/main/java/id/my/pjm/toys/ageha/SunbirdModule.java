package id.my.pjm.toys.ageha;

import android.content.Context;
import android.content.ContextWrapper;
import android.content.pm.ApplicationInfo;
import android.content.res.AssetManager;
import android.system.Os;
import android.util.Log;
import io.github.libxposed.api.XposedInterface;
import io.github.libxposed.api.XposedModule;
import io.github.libxposed.api.XposedModuleInterface;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

public final class SunbirdModule extends XposedModule {
    private static final String TAG = "Ageha";
    private static final String TARGET_PACKAGE = "com.discord";
    private static final String PHOENIX_LAUNCH_CLASS = "com.discord.phoenix_launch.PhoenixLaunch";
    private static final String APP_LIBRARY_CLASS = "com.discord.nativeapp.leyline.bridge.AppLibrary";
    private static final String[] WASM_RUNTIME_CLASSES = {
        "com.discord.nativeapp.leyline.bridge.WasmRuntime",
        "com.discord.nativeapp.bridge.WasmRuntime",
    };
    private static final String ICON_ALIASES_ASSET = "phoenix_fat_client_aliases.txt";
    private static final String ALIAS_PREFIX = "drawable ic_mana_";

    private static final String[] ICON_FALLBACKS = {
        "angle_brackets", "embed",
        "emoji_smiling_face_with_smiling_eyes", "emoji_slightly_smiling_face",
        "image_file_up", "file_up",
        "image_spoiler", "spoiler",
        "panel_closed", "channel_list",
        "panel_open", "window_top",
        "paper_lock", "lock",
        "puzzle_piece_minus", "circle_minus",
        "puzzle_piece_plus", "puzzle_piece",
        "puzzle_piece_retry", "retry",
        "x_small", "x_small_bold",
    };

    private String processName;
    private final AtomicBoolean booted = new AtomicBoolean(false);

    @Override
    public void onModuleLoaded(XposedModuleInterface.ModuleLoadedParam param) {
        processName = param.getProcessName();
    }

    @Override
    public void onPackageReady(XposedModuleInterface.PackageReadyParam param) {
        if (!param.isFirstPackage()
                || !TARGET_PACKAGE.equals(param.getPackageName())
                || !TARGET_PACKAGE.equals(processName)) {
            return;
        }

        ClassLoader cl = param.getClassLoader();
        Class<?> phoenixLaunch = loadClassOrNull(cl, PHOENIX_LAUNCH_CLASS);
        if (phoenixLaunch == null) return;

        installLauncherHook(phoenixLaunch, param.getApplicationInfo().sourceDir);
        installIconAliasesHook();
        installNativeBootHook(cl, param.getApplicationInfo());
    }

    private void installLauncherHook(Class<?> phoenixLaunch, String apkPath) {
        DexLocator.LauncherMethod found;
        try {
            found = DexLocator.findLauncherMethod(apkPath);
        } catch (Throwable t) {
            log(Log.ERROR, TAG, "DEX scan failed for " + apkPath, t);
            return;
        }
        if (found == null) {
            log(Log.ERROR, TAG, "PhoenixLaunch launcher method not found uniquely in " + apkPath);
            return;
        }

        Class<?> paramType = found.isContextWrapper ? ContextWrapper.class : Context.class;
        try {
            Method method = phoenixLaunch.getDeclaredMethod(found.name, paramType);
            hook(method).intercept(chain -> Boolean.TRUE);
            log(Log.INFO, TAG, "hooked PhoenixLaunch." + found.name + "(" + paramType.getSimpleName() + ")");
        } catch (Throwable t) {
            log(Log.ERROR, TAG, "failed to hook PhoenixLaunch." + found.name, t);
        }
    }

    private void installIconAliasesHook() {
        try {
            Method open = AssetManager.class.getDeclaredMethod("open", String.class, int.class);
            AtomicReference<XposedInterface.HookHandle> handle = new AtomicReference<>();
            handle.set(hook(open).intercept(chain -> {
                if (!ICON_ALIASES_ASSET.equals(chain.getArg(0))) {
                    return chain.proceed();
                }
                String raw;
                try (InputStream in = (InputStream) chain.proceed()) {
                    raw = readUtf8(in);
                }
                XposedInterface.HookHandle h = handle.getAndSet(null);
                if (h != null) h.unhook();
                return new ByteArrayInputStream(restoreIconAliases(raw).getBytes(StandardCharsets.UTF_8));
            }));
        } catch (Throwable t) {
            log(Log.WARN, TAG, "failed to hook AssetManager.open for icon aliases", t);
        }
    }

    private void installNativeBootHook(ClassLoader cl, ApplicationInfo appInfo) {
        // Discord 358207+: AppLibrary.nativeLoaded(String) runs inside synchronized AppLibrary.a()
        // right after System.load(libapp.so) and before any guest code (WasmRuntime, AccessRuntime,
        // media) gets control.
        Class<?> appLibrary = loadClassOrNull(cl, APP_LIBRARY_CLASS);
        if (appLibrary != null) {
            try {
                Method nativeLoaded = appLibrary.getDeclaredMethod("nativeLoaded", String.class);
                AtomicReference<XposedInterface.HookHandle> handle = new AtomicReference<>();
                handle.set(hook(nativeLoaded).intercept(chain -> {
                    Object err = chain.proceed();
                    if (err == null) {
                        XposedInterface.HookHandle h = handle.getAndSet(null);
                        if (h != null) h.unhook();
                        bootSunbird(appInfo);
                    }
                    return err;
                }));
                log(Log.INFO, TAG, "armed native boot hook on AppLibrary.nativeLoaded");
                return;
            } catch (Throwable t) {
                log(Log.WARN, TAG, "AppLibrary.nativeLoaded hook failed, trying WasmRuntime", t);
            }
        }

        // Pre-358207 fallback: guest lives inside liblibdiscord_wasm_host.so loaded in WasmRuntime.<clinit>.
        Class<?> wasmRuntime = null;
        for (String name : WASM_RUNTIME_CLASSES) {
            wasmRuntime = loadClassOrNull(cl, name);
            if (wasmRuntime != null) break;
        }
        if (wasmRuntime == null) {
            log(Log.ERROR, TAG, "neither AppLibrary nor WasmRuntime found");
            return;
        }
        try {
            AtomicReference<XposedInterface.HookHandle> handle = new AtomicReference<>();
            handle.set(hookClassInitializer(wasmRuntime).intercept(chain -> {
                chain.proceed();
                XposedInterface.HookHandle h = handle.getAndSet(null);
                if (h != null) h.unhook();
                bootSunbird(appInfo);
                return null;
            }));
            log(Log.INFO, TAG, "armed native boot hook on " + wasmRuntime.getName() + ".<clinit>");
        } catch (Throwable t) {
            log(Log.ERROR, TAG, "failed to hook " + wasmRuntime.getName() + ".<clinit>", t);
        }
    }

    private void bootSunbird(ApplicationInfo appInfo) {
        if (!booted.compareAndSet(false, true)) return;
        try {
            Os.setenv("PHOENIX_HOME", new File(appInfo.dataDir, "files/phoenix").getPath(), false);
            System.loadLibrary("phoenix");
            log(Log.INFO, TAG, "loaded libphoenix.so");
        } catch (Throwable t) {
            log(Log.ERROR, TAG, "failed to load libphoenix.so", t);
        }
    }

    private static Class<?> loadClassOrNull(ClassLoader cl, String name) {
        try {
            return Class.forName(name, false, cl);
        } catch (ClassNotFoundException e) {
            return null;
        }
    }

    private static String readUtf8(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) {
            out.write(buf, 0, n);
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }

    static String restoreIconAliases(String source) {
        HashMap<String, String> aliases = new HashMap<>();
        int len = source.length();
        int start = 0;
        while (start <= len) {
            int nl = source.indexOf('\n', start);
            int lineEnd = nl < 0 ? len : nl;
            if (lineEnd > start && source.charAt(lineEnd - 1) == '\r') {
                lineEnd--;
            }
            if (source.startsWith(ALIAS_PREFIX, start)) {
                int restStart = start + ALIAS_PREFIX.length();
                int sp = source.indexOf(' ', restStart);
                if (sp > restStart && sp + 1 < lineEnd) {
                    aliases.put(source.substring(restStart, sp), source.substring(sp + 1, lineEnd));
                }
            }
            if (nl < 0) break;
            start = nl + 1;
        }

        StringBuilder extra = null;
        for (int i = 0; i < ICON_FALLBACKS.length; i += 2) {
            String name = ICON_FALLBACKS[i];
            if (aliases.containsKey(name)) continue;
            String target = aliases.get(ICON_FALLBACKS[i + 1]);
            if (target == null) continue;
            if (extra == null) {
                int end = len;
                while (end > 0 && Character.isWhitespace(source.charAt(end - 1))) {
                    end--;
                }
                extra = new StringBuilder(end + 256);
                extra.append(source, 0, end);
            }
            extra.append('\n').append(ALIAS_PREFIX).append(name).append(' ').append(target);
        }
        return extra != null ? extra.toString() : source;
    }
}
