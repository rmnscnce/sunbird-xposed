# Ageha

Xposed loader for [Sunbird](https://github.com/sunbird-tools/sunbird), a client mod for Discord that unlocks Phoenix as well as plugins support.

This project is unaffiliated with Sunbird. Please [report issues here](https://github.com/rmnscnce/sunbird-xposed/issues) instead of any of Sunbird's GitHub repositories.

## Requirements

- Android 9 (SDK level 28) or later running on 32-bit (`armeabi-v7a`) or 64-bit ARM (`arm64-v8a`)
- Xposed framework with support for libxposed 101+ API (this module has been personally tested on the [official LSPosed releases](https://github.com/LSPosed/LSPosed/releases))
- Unmodified installation of Discord Alpha (version 356.7 (356207) or later)

## Usage

- Install the APK
- Enable this module in your Xposed manager (e.g. the LSPosed manager)
- Force stop Discord to ensure it's running afresh

## Limitations

Features that require Discord to be repackaged are not supported:

- In-app updates for Sunbird (update this module instead)
- Patches related to app assets (icons)

Note that virtually **all** Sunbird plugins (for Android) are supported. [Report an issue here](https://github.com/rmnscnce/sunbird-xposed/issues) if there are any broken/unsupported plugins that would have otherwise worked on official Sunbird installations (patch + repackage).

---

## Building

To fetch prebuilt Sunbird libraries from [`assets.sunbird.tools`](https://assets.sunbird.tools/) and build the release APK of the module:

```sh
./gradlew fetchSunbird assembleRelease
```

Pass `-Psunbird.channel=prerelease` to bundle a prerelease build of Sunbird in the module. Alternatively, locally-sourced builds of `libphoenix.so` and `libshadowhook_nothing.so` can be stored in `app/src/main/jniLibs/{arm64-v8a,armeabi-v7a}/` to allow module APKs with custom builds of Sunbird to be packaged by omitting `fetchSunbird` from the command above.
