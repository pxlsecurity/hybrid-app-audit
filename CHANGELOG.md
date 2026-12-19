# Changelog

## Unreleased

- Every copy of `capacitor.config.json` and Cordova's `config.xml` is now checked, and inside a package the file the
  platform reads comes first (`assets/capacitor.config.json` and `res/xml/config.xml` on Android, the copies inside
  the `.app` folder on iOS). Before, a clean copy at the package root was read instead and the real settings were
  never checked. When there is more than one copy the report lists them. Reported by musehunt15.
- In a Capacitor project folder the web code is now read from the folder `webDir` names in
  `capacitor.config.json` (for example `web`, `out` or `dist/browser`), relative to the config file. Before, only
  `public`, `www`, `dist` and `build` were tried, so a project with another `webDir` was scanned without its web code
  and findings such as HYB-11 and HYB-12 were missed. A `webDir` that leads outside the scanned folder is not
  followed. When no web code is found the report now says plainly that HYB-09 to HYB-15 were not checked.
  Reported by musehunt15.
- A `webDir` such as `build` or `build/web` is read too, although `build` folders are otherwise skipped in project
  folders (Gradle output). Reported by musehunt15.
- Capacitor's `webDir` now comes before a `cordova.js` found elsewhere in the project. Before, a `www/cordova.js` left
  over from an older build moved the scan to that folder and the real web code was not read. The other folder is
  named under "Not checked". Plain Cordova projects still use the folder with `cordova.js`. Reported by musehunt15.
- A navigation or access rule with a wildcard in front of a public suffix (`*.com`, `*.co.uk`, `https://*.com/*`)
  now counts as any host (HYB-01, HYB-03) instead of being listed as INFO-03. `*.example.com` is still only listed.
  Reported by musehunt15.
- Inside an APK or IPA an app counts as Capacitor only when Capacitor's files are where the runtime loads them
  (`assets/capacitor.config.json`, `assets/native-bridge.js` and so on, or inside the `.app` folder). Before, a stray
  `capacitor.config.json`, `native-bridge.js` or `capacitor.plugins.json` anywhere in a Cordova package switched off
  the Cordova checks and the weak `config.xml` gave no findings. `webDir` is now used only in project folders. When
  the Cordova checks are skipped for a Capacitor app, "Not checked" names the file that showed it is Capacitor.
  Reported by musehunt15.
- Wildcards in front of shared hosting where anybody can get a subdomain (`*.r2.dev`, `*.fly.dev`, `*.onrender.com`,
  `*.deno.dev`, `*.railway.app`, `*.trycloudflare.com`, `*.ngrok-free.app` and the rest) now count as any host
  (HYB-01, HYB-03). The private section of the Public Suffix List (version 2026-12-17) ships in
  `hybridaudit/data/public_suffix_private.dat` under its own licence, MPL-2.0. Reported by musehunt15.

## 1.1.0

- Windows packages: `.msix` and `.appx` files, their bundles (`.msixbundle`, `.appxbundle`, `.msixupload`), unpacked
  packages and project folders with an `.appxmanifest`. The manifest is checked for a remote start page, content
  rules that give web pages Windows Runtime access, debug dependencies, capabilities, and the address schemes, file
  types and app services that open the app. New findings HYB-20 and INFO-04.
- Electron packages are recognised and named.
- The lab can build a Cordova Windows package (`lab/build.sh windows`).

## 1.0.0

First release.

- `scan`: reads an APK, an IPA, an unpacked app or a Cordova/Capacitor project folder and reports risky settings and
  patterns: open navigation and network allowlists, a start page loaded from a server, WebView debugging, debuggable
  and development builds, unencrypted traffic, trusted user certificates, `file://` pages, a missing or weak
  Content-Security-Policy, remote scripts, switched-off certificate checking, values that look like secrets, source
  maps, session values in WebView storage and backup settings. Lists deep links, notable plugins and hosts.
- Reads compiled Android XML (manifest, `config.xml`, network security configuration) and binary property lists
  itself; no Android or Apple tools are needed.
- `--extract` copies the app's web code out of the package for other tools, for example spa-endpoint-map.
- Writes HTML, Markdown and JSON. `--fail-on` gives an exit code for build pipelines.
