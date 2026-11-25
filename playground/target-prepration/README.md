# target-prepration

A standalone tool that downloads the thesis target APKs from **Google Play** and **F-Droid** into `../../temp/target`. That folder is a symlink to `~/Workspace/Tempo/Thesis Targets`. Each file is named:

```
<packageName>-<versionName>-<versionCode>.apk
```

## Usage

```bash
./run.sh                          # fetch every link in targets.txt
./run.sh other_list.txt           # use another list
./run.sh targets.txt --only fdroid   # or --only play
./run.sh targets.txt --force      # re-download, replacing existing files
```

- `run.sh` creates its own `.venv` on first use, with Python 3.10 through `uv`. It then puts the newest SDK `build-tools` folder (`aapt`, `apksigner`) on `PATH`.
- **Re-runs are incremental.** If a `<pkg>-*.apk` already exists for a package, that package is skipped with no network call. After you edit `targets.txt`, only the new links are downloaded.
- `targets.txt` can contain any text. Every `play.google.com/store/apps/details?id=…` link and every `f-droid.org/packages/<pkg>/` link is extracted. The line above a link (for example the app name) becomes its label.
- The results go to `results/results.csv` and `results/results.md`, with one row per link. Each row has a status (`downloaded`, `exists` or `failed`), the version, the size, the ABIs and the reason for any failure. The script exits with code 1 if any link failed.

## How it works

| Source | Method |
|---|---|
| F-Droid | `https://f-droid.org/api/v1/packages/<pkg>` gives the suggested versionCode. The APK comes from `https://f-droid.org/repo/<pkg>_<vc>.apk` and keeps its original F-Droid signature. |
| Google Play | The bundled `downloader/` (gplay-apk-downloader, copied from `Thesis/helpers/downloader`) handles anonymous dispenser auth, then calls details, purchase and delivery. Auth is stored in `~/.gplay-auth.json`, and a 401 triggers a new login automatically. The downloaded split APKs are merged into one universal APK by `merge_splits.py` (see below). **Only the merged APK is kept**; the base and split APKs are deleted. |

After each download, the real package, versionName and versionCode are read with `aapt2 dump badging` (falling back to `aapt`) and used for the file name. Characters that are unsafe in file names (spaces, `/`, …) become `_`.

## Merging splits: `merge_splits.sh`

`merge_splits.py` is a wrapper around the bundled `downloader/`. It only imports or runs files from that folder and never changes them. `fetch_targets.py` uses it for every Play app, and you can also run it on your own split sets:

```bash
./merge_splits.sh path/to/split_dir                # base.apk + split_*.apk -> temp/target
./merge_splits.sh dir_of_split_dirs app.apks -o out/ --force
KS_PASS=… KEY_PASS=… ./merge_splits.sh app.xapk --keystore my.jks --alias key0
```

The steps for each split set (a folder with a base APK, a folder of such folders, or an `.apks`/`.xapk`/`.apkm`/`.zip` bundle):

1. `APKEditor.jar m -clean-meta -validate-modules` merges the APKs.
2. The asset-pack `fused.modules` patch runs, if the app has asset packs.
3. A check confirms the manifest no longer requires splits (`requiredSplitTypes`, `isSplitRequired`, `com.android.vending.splits.required`).
4. The package and versionCode must match the base APK.
5. `zipalign -p 4`, then `apksigner sign` (default `~/.android/debug.keystore`), then `apksigner verify`.

Inputs are never modified. Existing outputs are skipped unless you pass `--force`. Downloads through `run.sh` can use another key too: set `KEYSTORE`, `KS_PASS`, `KEY_PASS` and `KS_ALIAS` in the environment.

## Known limits

- Google Play allows only free apps, and only those compatible with the dispenser's device profile. Under heavy use the dispenser and Play return HTTP 429; wait a while and run again.
- Merged Play APKs carry the re-signed (debug) signature, not the developer's. The original splits are not kept.
- "Universal" means all the splits Play delivered for the dispenser's device profile: one ABI (arm64-v8a), one density and the profile's languages. Other ABIs and densities are not included.
- `apksigner` writes only the signature schemes the app's minSdk needs. For example, minSdk ≥ 28 gets v3 only, which is valid.
- Legacy `aapt` cannot read the merged Feeder APK (`com.nononsenseapps.feeder.play-2.25.0-4191.apk`): it reports a missing label resource. `aapt2` reads it, and the resource exists. Tools that use legacy `aapt`, such as `gaps run`, may fail on this one APK.

## Inventory report: `report_targets.py`

`./run.sh` regenerates the report in `temp/target/report/` after every run: `REPORT.md`, `apps.csv` and `apps.json`. To run it on its own:

```bash
.venv/bin/python report_targets.py                 # temp/target -> temp/target/report
.venv/bin/python report_targets.py -t other_dir --report-dir out/
```

For each APK it reports:

- **Identity:** label, package, version, source and store URL.
- **Size:** file, dex, native, res and assets sizes, plus the SHA-256.
- **SDK levels:** minSdk, targetSdk and compileSdk, each with its Android version.
- **Manifest:** component counts (exported ones counted separately), the Application class, the launcher activity, and the flags `allowBackup`, `usesCleartextTraffic`, `debuggable` and `networkSecurityConfig`.
- **Permissions:** dangerous and special-access permissions are flagged.
- **Code:** number of dex files, classes and method refs; an estimate of R8 obfuscation and class repackaging; Kotlin and Compose, with Jetpack versions; libraries detected from class prefixes.
- **Native code:** ABIs and `.so` libraries.
- **Resources:** locales and densities.
- **Signing:** signature schemes and the signer certificate.

It uses `aapt2`, `apksigner` and a small built-in dex reader. Nothing is decompiled.
