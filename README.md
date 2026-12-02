# hybrid-app-audit (`hybridaudit`)

Review a Cordova, Capacitor or Ionic app from its package file, without installing or running it.

A hybrid app is a web application inside a native shell. Its JavaScript can call native plugins (files, camera,
storage), so the settings that decide *which pages may run in that shell* matter more than in a browser. Those settings
sit in a handful of files inside the APK, IPA or Windows package. `hybridaudit` opens the package, reads them and writes a report.

- **Reads the package only.** Nothing is installed, run or sent anywhere. No device, emulator or Android/Apple tools
  are needed.
- **Android, iOS and Windows.** APK and IPA files, Windows packages (`.msix`, `.appx` and their bundles), bundles of
  APKs (`.xapk`, `.apks`), unpacked apps, and Cordova or Capacitor project folders.
- **Understands the compiled formats.** Android's binary XML (manifest, `config.xml`, network security
  configuration) and binary property lists are decoded by the tool itself.
- **Every finding names the file and the setting**, with why it matters and what to change.
- **Hands the web code on.** `--extract` copies the app's JavaScript out of the package, ready for
  [spa-endpoint-map](https://github.com/pxlsecurity/spa-endpoint-map) to list the API endpoints.
- **No dependencies.** Python 3.8 or newer, standard library only.

![Report for a deliberately weak Capacitor lab app: findings by severity, each with the file and setting](docs/report.png)

> Use the results only on apps you are authorised to test.

## Try it

```sh
git clone https://github.com/pxlsecurity/hybrid-app-audit && cd hybrid-app-audit
python3 -m hybridaudit scan examples/weak-app      # writes hybridaudit-out/report.html
```

```
hybrid-app-audit 1.0.0: weak-app
  Framework: Cordova
  Web code: www/ (3 files read, 0.0 MB)
  Plugins: 3
  findings: 2 high, 6 medium, 4 low, 2 info
  written: hybridaudit-out/report.html
```

## Install

```sh
pip install git+https://github.com/pxlsecurity/hybrid-app-audit     # gives the `hybridaudit` command
# or run from a clone without installing:
python3 -m hybridaudit --help
```

## Use

```sh
hybridaudit scan app.apk                    # reports in hybridaudit-out/
hybridaudit scan app.ipa -o review          # choose the folder
hybridaudit scan app.msixbundle             # Windows package or bundle
hybridaudit scan app.apk --print            # Markdown on the terminal as well
hybridaudit scan app.apk --extract          # also copy the web code to hybridaudit-out/www
hybridaudit scan ./my-cordova-project       # a project or an unpacked app works too
hybridaudit scan app.apk --no-files --json  # JSON only, nothing written
hybridaudit scan app.apk --fail-on high     # exit code 2 if a high finding exists (for pipelines)
```

Three files are written: `report.html`, `report.md` and `findings.json`.

To continue with the API surface of the app:

```sh
hybridaudit scan app.apk --extract
spamap scan hybridaudit-out/www
```

## What it checks

| ID | Severity | Finding | Read from |
|---|---|---|---|
| HYB-01 | High | Pages from other hosts can reach the native bridge | `allow-navigation` (Cordova), `server.allowNavigation` (Capacitor), content rules with Windows Runtime access (Windows) |
| HYB-02 | High | The app loads its pages from a server at start | `<content src>`, `server.url`, `StartPage` (Windows) |
| HYB-03 | Low | The network allowlist is open to every host | `<access origin="*">` |
| HYB-04 | Medium | WebView debugging is switched on | `InspectableWebview`, `webContentsDebuggingEnabled` |
| HYB-05 | High | The Android package is a debuggable build | `android:debuggable` |
| HYB-06 | Medium | Unencrypted traffic is allowed | `usesCleartextTraffic`, network security configuration, `server.cleartext`, `allowMixedContent`, `scheme`, App Transport Security |
| HYB-07 | Medium | Certificates installed by the user are trusted | network security configuration |
| HYB-08 | Medium | Pages run from `file://` addresses | `AndroidInsecureFileModeEnabled`, cordova-android before 10 |
| HYB-09 | Medium | The start page has no Content-Security-Policy | `index.html` |
| HYB-10 | Low | The Content-Security-Policy allows too much | `index.html` |
| HYB-11 | Medium | The start page loads script from other hosts | `index.html` |
| HYB-12 | High | Certificate checking is switched off in the app code | `setServerTrustMode('nocheck')` in the web code |
| HYB-13 | Medium | Values that look like secrets are shipped in the app | web code and JSON files (values are masked in the report) |
| HYB-14 | Low | Source maps are shipped in the app | `.map` files |
| HYB-15 | Low | Session values are kept in WebView storage | `localStorage` / `sessionStorage` keys in the web code |
| HYB-16 | Low | App data may be included in backups | `android:allowBackup` |
| HYB-17 | Medium | The iOS package is a development build | `get-task-allow` in the signing profile |
| HYB-18 | Low | The app may ask the system to open any address | `<allow-intent href="*">` |
| HYB-19 | Low | Bridge calls are logged in release builds | `loggingBehavior` |
| HYB-20 | Medium | The Windows package is a debug build | dependency on debug runtime libraries |
| INFO-01 | Info | Ways into the app from outside | deep links, address schemes, file types, app services |
| INFO-02 | Info | Plugins that deserve a look | plugin lists of both frameworks |
| INFO-03 | Info | Hosts named in the app | allowlists and plain-HTTP addresses |
| INFO-04 | Info | Capabilities the Windows package asks for | `AppxManifest.xml` |

Severities are a starting point. A debuggable build is expected if the client gave you a debug build on purpose; say
so in your report and move on.

## Windows packages

For a Windows package the tool reads `AppxManifest.xml`: the start page, the content rules that say which web pages
may call the Windows Runtime, the capabilities, and the address schemes, file types and app services that open the
app. A Cordova app packaged for Windows also gets the web code checks. On Windows the content rules in the manifest
are what is enforced, so the allowlist in `config.xml` is not reported there.

## Apps built with something else

React Native, Flutter, Xamarin/.NET MAUI, Unity, NativeScript and Electron apps are recognised and named. They do not run their
screens in a WebView, so the WebView checks do not apply: the tool checks the platform settings only, and reads a
React Native JavaScript bundle for secrets when it is plain JavaScript (a Hermes bytecode bundle is reported as not
read).

## Limits

- It reads files; it does not prove that a weakness can be used. A setting can be overridden in native code, and a
  pattern in JavaScript may be dead code. Confirm each finding in the running app before you report it.
- Native code is not read: Java, Kotlin, Swift, Objective-C and the native half of plugins.
- Android settings that point to a resource value (for example `android:allowBackup="@bool/..."`) are not resolved;
  the report says so.
- On Windows it cannot see what only exists on an installed machine: who may write to the install folder, and
  whether the app runs a local server that other programs can reach. Check those on a test machine.
- Android App Bundles (`.aab`) are not read. Scan the APK built from the bundle.
- iOS apps downloaded from the App Store are encrypted, but only the main program is; the files this tool reads are
  not. A decrypted copy is not needed.
- `capacitor.config.ts` in a project folder is not evaluated. Scan the built app, where the same settings are written
  out as JSON.
- Secret detection is by pattern and by name. Expect some false positives (public client keys) and review each one.
- Files larger than 24 MB are skipped and listed in the report.

## Tested on

| App | Built with | Result |
|---|---|---|
| Weak Capacitor lab app, Android (debug build) | Capacitor 6.2, Gradle | 2 high, 5 medium, 4 low: every planted weakness found |
| Weak Capacitor lab app, iOS (simulator build) | Capacitor 6.2, Xcode | 1 high, 5 medium, 3 low: every planted weakness found |
| Careful Capacitor lab app, Android (release build, resources shrunk) | Capacitor 6.2, Gradle | no findings, two plugin notes |
| Weak Cordova lab app, Android (debug build) | cordova-android 14.0.1 | 3 high, 5 medium, 5 low: every planted weakness found |
| Weak Cordova lab app, Windows (files written by cordova-windows 7.0.1, packed unsigned by the lab script) | cordova-windows 7.0.1 | 2 high, 1 medium, 2 low, including the content rule Cordova wrote into the manifest |

It was also run on four open-source Capacitor apps from F-Droid (1 MB to 25 MB). Each scan took under a second and
needed no changes to read the files; the findings were the expected kind (no Content-Security-Policy, backups
allowed, source maps, sample values that look like secrets).

Windows support was also run on two signed packages built by Microsoft's own packaging tools, to confirm that real
manifests and signatures are read.

The lab apps are in [`lab/`](lab): real Capacitor and Cordova projects with deliberately weak settings, and a careful
twin that must come back clean. `lab/build.sh` builds them with the normal tool chains.

```sh
lab/build.sh                                   # needs Node.js, JDK 17 and the Android SDK
lab/build.sh ios                               # also the iOS app (needs Xcode and CocoaPods)
lab/build.sh windows                           # only the Windows package (needs Node.js)
HYBRIDAUDIT_LAB=lab/out python3 -m unittest discover -s tests
```

## Tests

```sh
python3 -m unittest discover -s tests
```

The tests build small app packages in memory and need nothing installed. The lab tests are skipped unless
`HYBRIDAUDIT_LAB` points to the built lab apps.

## Related tools

- [spa-endpoint-map](https://github.com/pxlsecurity/spa-endpoint-map): list the API endpoints in the app's JavaScript.
- [authz-matrix](https://github.com/pxlsecurity/authz-matrix): test those endpoints for access-control gaps.

## Licence

MIT. Made by [PXLSec](https://pxlsec.com/), a penetration testing company.
