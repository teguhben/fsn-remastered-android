<p align="center">
  <img src="android/res/mipmap-xxxhdpi/ic_launcher.png" width="128" alt="FSN logo">
</p>

# Fate/stay night REMASTERED for Android (native port)

An Android app that runs **your own copy** of Fate/stay night REMASTERED (Nintendo Switch, base version) natively
on an arm64 phone or tablet. The Switch's operating system services, its audio, video and input are reimplemented on
Android, and the game renders with OpenGL ES. The game's own code runs directly on the phone's CPU: the Switch and
Android phones share the same CPU architecture (AArch64).

**No PC needed:** install the APK, pick your game file (`.nsp`) and your `prod.keys` on the phone, and play. The game
is read from your file as it is; nothing is extracted.

> [!IMPORTANT]
> **No game files are included, here or in the APK.** This repository and its releases hold no game code, assets,
> keys or firmware. The APK is only the engine: it reads the game from your own dump. You need your own legally
> dumped copy of the game (the base game) and your own `prod.keys`. How to dump them from your console is **not**
> covered here. Please do not ask for game files or keys.

Fate/stay night REMASTERED is © TYPE-MOON / Aniplex. This is an unofficial fan project, not affiliated with or
endorsed by TYPE-MOON, Aniplex, or Nintendo.

## Install

1. Copy your **Fate/stay night REMASTERED base** `.nsp` and your `prod.keys` to the phone (the Download folder is
   fine). Use the base game NSP, English version, title ID 010023301E41C000. Update NSPs are not recommended. Other regional versions are untested; you are welcome to try, but they may not work.
2. Install **FSN** from the [Releases](../../releases) page (allow installing apps from your browser or file manager
   when Android asks).
3. Open it and allow "All files access" (for its folder `Internal storage/Fate Stay Night REMASTERED`: settings,
   saves, logs).
4. **Game file → Choose**: pick your `.nsp`. **Keys → Choose**: pick your `prod.keys` (and `title.keys` too, if your
   dump needs it; you can select both). The app keeps the keys in its private storage; they are not uploaded or
   included in the APK.
5. Press **Play**. The first boot takes around 20 seconds while the game loads.

Keep the game file where it is: every start reads the game from it. Saves are kept in
`Internal storage/Fate Stay Night REMASTERED/user/save` and survive uninstall (they live in shared storage); the
Data tab can import and export them.

### Options

Themes, screen fit (Fit / Full / Original), resolution (720p, or 1080p for stronger phones), frame rate cap, FPS
counter, touch controls (show, size, opacity, and moving them), native touch, physical gamepad, and
**Shortcut → Choose a picture**: a home screen shortcut with a picture of your own (Android does not let an app
change its own icon in the app drawer, but the shortcut looks and works like one). Logs are always on; the Data tab
can send the log.

## Requirements

- An arm64 Android phone or tablet with **Android 10 or newer** and **OpenGL ES**, 6 GB of RAM (tested; 4 GB may
  work, but the game process is heavy and Android may kill it when it goes to the background).
- Storage: the game file plus saves and logs.
- Your own dump of **Fate/stay night REMASTERED** (title ID `010023301E41C000`) and your console's `prod.keys`.

## Status

Verified on **one device** so far:

| Device | SoC / GPU | Results |
|---|---|---|
| Poco M4 Pro (HyperOS, 6 GB) | Helio G96 / Mali-G57 | runs smoothly, boot ~23 s |

Other phones are untested. Reports are welcome (see [Reporting problems](#reporting-problems)).

What works: the full game, movies, sound, saving and loading, save import and export, touch controls (movable) and
game controllers.

Known limits: the base game is what was tested and is the recommended way to play. The update path is unstable —
update 1.4.2 is reported to black-screen after the splash screens — so updates are not recommended. The base game
is complete with all routes; you're not missing story content by skipping updates. Performance on other devices
is untested.

**Version:** 3.68 is the current public release. 3.66 was the first; earlier versions were private development builds.

## How it works

- **Native execution (the loader).** The APK reads `main` and `sdk` from your game file's ExeFS, maps and links them
  as the Switch's loader would, and runs them on the phone's CPU (`runtime/src/nce/`). The few instructions that
  cannot run on Android as they are get patched into small stubs: system calls (`svc`), the thread-pointer registers,
  and the system counter. Calls into Switch system libraries go to the runtime's implementations.
- **The game file, read in place.** The NSP is opened with your keys (`android/wonder/importer/nxgame.h`) and the
  game's files are decrypted on the fly as the game reads them (`runtime/src/game_image.cpp`).
- **The runtime** is the Switch runtime of
  [Super Mario Bros. Wonder Recomp](https://github.com/BelmanteGu/SuperMarioWonderRecomp) (SwitchGamesRecomp, MIT,
  by BelmanteGu / Projeto Belmante). It provides the kernel, the services, audio (AAudio), hardware video decoding
  (MediaCodec) and touch controls. This port adds the Fate/stay night REMASTERED game layer (`games/fsn`) and the
  native loader.
- This repository is based on
  [Brandon04Gonzalez/p5r-android](https://github.com/Brandon04Gonzalez/p5r-android) (the Persona 5 Royal Android
  port); the original P5R game layer is still in `games/p5r`. Unlike P5R, this game renders with OpenGL ES (EGL),
  not Vulkan/NVN.

## Building the APK

On Linux, with the Android SDK (platform 35, build-tools 35.0.0, NDK 28.2.13676358), a JDK 17+, CMake and Ninja:

```sh
android/build_fsn_apk.sh
```

The script builds the native libraries and packages the APK, signed with the Android debug key. See the script
itself for the exact steps.

## Reporting problems

Open an issue with your phone's model, SoC/GPU, Android version and RAM, what you did and what happened, and the
log (Data tab → Send log, or `adb logcat`). Never attach game files, keys, or screenshots of copyrighted content
beyond what the report needs.

This is a hobby project maintained in spare time. Issues are welcome, but there is no promise every issue can
be fixed — especially on devices the author doesn't own and can't test on.

## Credits and license

- This port: Teguh Benny Harmando ([teguhben](https://github.com/teguhben)) — the Fate/stay night REMASTERED game
  layer, launcher and testing.
- Original Android port this is based on:
  [Brandon04Gonzalez/p5r-android](https://github.com/Brandon04Gonzalez/p5r-android).
- Runtime: [SwitchGamesRecomp / Super Mario Bros. Wonder Recomp](https://github.com/BelmanteGu/SuperMarioWonderRecomp)
  by BelmanteGu (Projeto Belmante), MIT.
- Shader translation: Ryujinx's shader translator (Ryubing), MIT, built into the APK as a native library.
- Like the upstream project, this port was written with a lot of AI assistance, directed and tested by a human.

MIT License, see [LICENSE](LICENSE).
