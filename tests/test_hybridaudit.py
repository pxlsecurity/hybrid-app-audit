import io
import json
import os
import plistlib
import shutil
import struct
import tempfile
import unittest
import zipfile

from hybridaudit import axml
from hybridaudit.checks import analyze
from hybridaudit.cli import extract, main
from hybridaudit.container import App, AppError
from hybridaudit.webscan import WebScan

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ANDROID = 'xmlns:android="http://schemas.android.com/apk/res/android"'


def build(folder, name, files):
    path = os.path.join(folder, name)
    with zipfile.ZipFile(path, "w") as archive:
        for entry, data in files.items():
            archive.writestr(entry, data)
    return path


def run(path):
    app = App(path)
    web = WebScan(app)
    report = analyze(app, web)
    return app, web, report, {f["id"]: f for f in report.findings()}


MANIFEST = ('<manifest %s package="test.app" android:versionName="1.2"><uses-sdk android:minSdkVersion="24" '
            'android:targetSdkVersion="35"/><application %%s>%%s</application></manifest>' % ANDROID)
CSP = "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'\">"
PAGE = "<html><head>%s</head><body><script src='cordova.js'></script><script src='app.js'></script></body></html>"
CORDOVA_JS = "var PLATFORM_VERSION_BUILD_LABEL = '%s';\nvar platform = { id: 'android' };"


class Temp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)


class BinaryXml(unittest.TestCase):
    def test_manifest_built_by_aapt2(self):
        with open(os.path.join(HERE, "data", "AndroidManifest.bin"), "rb") as handle:
            root = axml.load(handle.read())
        self.assertEqual(root.tag, "manifest")
        application = root.find("application")
        self.assertEqual(application.get("android:debuggable"), "true")
        self.assertEqual(application.get("android:usesCleartextTraffic"), "true")
        schemes = [d.get("android:scheme") for d in root.iter("data")]
        self.assertIn("parceldesk", schemes)

    def test_damaged_file_is_refused_not_crashed(self):
        with open(os.path.join(HERE, "data", "AndroidManifest.bin"), "rb") as handle:
            data = handle.read()
        for cut in (9, 40, len(data) // 2):
            try:
                axml.load(data[:cut])
            except axml.NotXml:
                pass
        with self.assertRaises(axml.NotXml):
            axml.load(b"\x03\x00\x08\x00" + struct.pack("<I", 8))

    def test_entities_are_refused(self):
        with self.assertRaises(axml.NotXml):
            axml.load(b'<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>')


class CordovaAndroid(Temp):
    def weak(self):
        config = ('<widget xmlns="http://www.w3.org/ns/widgets"><content src="https://app.remote.test/start"/>'
                  '<access origin="*"/><allow-navigation href="*://*/*"/><allow-navigation href="https://pay.partner.test/*"/>'
                  '<allow-intent href="*"/><preference name="InspectableWebview" value="true"/>'
                  '<preference name="scheme" value="http"/></widget>')
        nsc = ('<network-security-config><base-config cleartextTrafficPermitted="true"><trust-anchors>'
               '<certificates src="user"/></trust-anchors></base-config><debug-overrides><trust-anchors>'
               '<certificates src="user"/></trust-anchors></debug-overrides></network-security-config>')
        link = ('<intent-filter><action android:name="android.intent.action.VIEW"/>'
                '<data android:scheme="shop" android:host="open"/></intent-filter>')
        activity = ('<activity android:name=".Main">%s</activity><activity-alias android:name=".Winter">%s'
                    '</activity-alias>' % (link, link))
        return build(self.tmp, "weak.apk", {
            "AndroidManifest.xml": MANIFEST % ('android:debuggable="true" android:usesCleartextTraffic="true"', activity),
            "res/xml/config.xml": config, "res/xml/nsc.xml": nsc,
            "assets/www/index.html": PAGE % "<script src='http://cdn.remote.test/x.js'></script>",
            "assets/www/cordova.js": CORDOVA_JS % "9.1.0",
            "assets/www/cordova_plugins.js": 'module.exports.metadata = {"cordova-plugin-inappbrowser": "5.0.0", '
                                             '"cordova-plugin-device": "2.0.0"};',
            "assets/www/app.js": 'cordova.plugin.http.setServerTrustMode("nocheck");'
                                 'localStorage.setItem("access_token", t); var o = {clientSecret: "k9Zq41LmX07pRt52vB8n"};'
                                 'var u = "http://old.remote.test/api"; var w = "http://www.w3.org/2000/svg";'
                                 'var n = "http://www.vendor-namespace.test/schema";',
            "assets/www/app.js.map": '{"version":3,"sources":["a.ts"],"sourcesContent":["x"],"mappings":""}',
        })

    def test_weak_app(self):
        app, web, report, found = run(self.weak())
        self.assertEqual((app.platform, app.framework, app.web_root), ("android", "Cordova", "assets/www"))
        for fid in ("HYB-01", "HYB-02", "HYB-03", "HYB-04", "HYB-05", "HYB-06", "HYB-07", "HYB-08", "HYB-09", "HYB-11",
                    "HYB-12", "HYB-13", "HYB-14", "HYB-15", "HYB-16", "HYB-18", "INFO-01", "INFO-02", "INFO-03"):
            self.assertIn(fid, found, fid)
        self.assertEqual(len(found["HYB-01"]["items"]), 1)                 # the https partner host is not a finding
        self.assertTrue(any("pay.partner.test" in i for i in found["INFO-03"]["items"]))
        self.assertEqual(len(found["HYB-07"]["items"]), 1)                 # debug-overrides are not counted
        self.assertTrue(any("9.1.0" in i for i in found["HYB-08"]["items"]))
        self.assertTrue(any("old.remote.test" in i for i in found["INFO-03"]["items"]))
        self.assertFalse(any("w3.org" in i or "vendor-namespace" in i for i in found["INFO-03"]["items"]))
        self.assertEqual(len(found["INFO-02"]["items"]), 1)                # the device plugin is not worth a note
        self.assertEqual(len(found["INFO-01"]["items"]), 1)                # the icon alias repeats the same link
        self.assertIn("shop://open opens .Main (+1 more entry points)", found["INFO-01"]["items"][0])

    def test_secret_values_are_masked(self):
        _, _, _, found = run(self.weak())
        text = json.dumps(found["HYB-13"])
        self.assertNotIn("k9Zq41LmX07pRt52vB8n", text)
        self.assertIn("k9Zq41", text)

    def test_careful_app_has_no_findings(self):
        config = ('<widget xmlns="http://www.w3.org/ns/widgets"><content src="index.html"/>'
                  '<access origin="https://api.shop.test"/><allow-intent href="https://*/*"/></widget>')
        path = build(self.tmp, "careful.apk", {
            "AndroidManifest.xml": MANIFEST % ('android:allowBackup="false"', ""),
            "res/xml/config.xml": config,
            "assets/www/index.html": PAGE % CSP,
            "assets/www/cordova.js": CORDOVA_JS % "14.0.1",
            "assets/www/app.js": 'var messages = {password: "Your password must be at least twelve characters"};'
                                 'var api_key = "YOUR_API_KEY_GOES_HERE"; fetch("https://api.shop.test/v1");',
        })
        _, _, report, found = run(path)
        self.assertEqual(found, {})
        self.assertIn(("Framework", "Cordova (android platform 14.0.1)"), report.facts)


class Capacitor(Temp):
    CONFIG = {"appId": "test.cap", "server": {"url": "http://192.168.1.20:8100", "cleartext": True,
                                               "allowNavigation": ["*", "pay.partner.test"]},
              "loggingBehavior": "production",
              "android": {"allowMixedContent": True, "webContentsDebuggingEnabled": True},
              "ios": {"webContentsDebuggingEnabled": False},
              "plugins": {"CapacitorHttp": {"enabled": True}}}

    def test_android(self):
        path = build(self.tmp, "cap.apk", {
            "AndroidManifest.xml": MANIFEST % ('android:allowBackup="false"', ""),
            "assets/capacitor.config.json": json.dumps(self.CONFIG),
            "assets/capacitor.plugins.json": json.dumps([{"pkg": "@capacitor/filesystem", "classpath": "x"},
                                                         {"pkg": "@capgo/capacitor-updater", "classpath": "y"}]),
            "assets/native-bridge.js": "// bridge",
            "assets/public/index.html": "<html><head>%s</head></html>" % CSP.replace("'self'", "'self' 'unsafe-eval' *"),
        })
        app, _, _, found = run(path)
        self.assertEqual((app.framework, app.web_root), ("Capacitor", "assets/public"))
        for fid in ("HYB-01", "HYB-02", "HYB-04", "HYB-06", "HYB-10", "HYB-19", "INFO-02", "INFO-03"):
            self.assertIn(fid, found, fid)
        self.assertNotIn("HYB-09", found)
        self.assertEqual(len(found["HYB-10"]["items"]), 3)
        self.assertEqual(len(found["INFO-02"]["items"]), 3)

    def ipa(self, debugging, provision=True):
        config = dict(self.CONFIG, ios={"webContentsDebuggingEnabled": debugging})
        info = plistlib.dumps({"CFBundleIdentifier": "test.cap", "CFBundleShortVersionString": "3.1",
                               "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
                               "CFBundleURLTypes": [{"CFBundleURLSchemes": ["capshop"]}]}, fmt=plistlib.FMT_BINARY)
        files = {"Payload/Shop.app/Info.plist": info, "Payload/Shop.app/capacitor.config.json": json.dumps(config),
                 "Payload/Shop.app/public/index.html": "<html><head>%s</head></html>" % CSP,
                 "Payload/Shop.app/Frameworks/Other.framework/Info.plist": plistlib.dumps({"CFBundleIdentifier": "other"})}
        if provision:
            files["Payload/Shop.app/embedded.mobileprovision"] = b"\x30\x82junk" + plistlib.dumps(
                {"Entitlements": {"get-task-allow": True}, "ProvisionedDevices": ["a", "b"]}) + b"\x00junk"
        return build(self.tmp, "cap.ipa", files)

    def test_ios(self):
        app, _, report, found = run(self.ipa(True))
        self.assertEqual((app.platform, app.framework, app.web_root), ("ios", "Capacitor", "Payload/Shop.app/public"))
        for fid in ("HYB-01", "HYB-02", "HYB-04", "HYB-06", "HYB-17", "INFO-01"):
            self.assertIn(fid, found, fid)
        self.assertNotIn("HYB-16", found)
        self.assertFalse(any("allowMixedContent" in i for i in found["HYB-06"]["items"]))   # Android-only setting
        self.assertIn(("Bundle", "test.cap"), report.facts)

    def test_ios_settings_only_count_for_ios(self):
        _, _, _, found = run(self.ipa(False, provision=False))
        self.assertNotIn("HYB-04", found)
        self.assertNotIn("HYB-17", found)


class OtherInputs(Temp):
    def test_example_project_folder(self):
        app, _, _, found = run(os.path.join(ROOT, "examples", "weak-app"))
        self.assertEqual((app.kind, app.framework), ("folder", "Cordova"))
        for fid in ("HYB-01", "HYB-04", "HYB-08", "HYB-09", "HYB-11", "HYB-12", "HYB-13", "HYB-14", "HYB-15"):
            self.assertIn(fid, found, fid)

    def test_react_native_is_named_and_bundle_is_read(self):
        path = build(self.tmp, "rn.apk", {
            "AndroidManifest.xml": MANIFEST % ('android:allowBackup="false"', ""),
            "assets/index.android.bundle": 'var c = {apiSecret: "Zx81Lq0Tt7vBn42KkPw9"};',
            "lib/arm64-v8a/libreactnativejni.so": b"\x7fELF"})
        app, _, report, found = run(path)
        self.assertIsNone(app.framework)
        self.assertEqual(app.other_framework, "React Native")
        self.assertIn("HYB-13", found)
        self.assertNotIn("HYB-09", found)
        self.assertTrue(any("React Native" in note for note in report.not_checked))

    def test_hermes_bundle_is_reported_as_not_read(self):
        path = build(self.tmp, "rn.apk", {"AndroidManifest.xml": MANIFEST % ("", ""),
                                          "assets/index.android.bundle": b"\xc6\x1f\xbc\x03" + b"\x00" * 64})
        _, _, report, _ = run(path)
        self.assertTrue(any("Hermes" in note for note in report.not_checked))

    def test_bundle_of_apks(self):
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, "w") as archive:
            archive.writestr("AndroidManifest.xml", MANIFEST % ('android:debuggable="true"', ""))
        path = build(self.tmp, "app.xapk", {"base.apk": inner.getvalue(), "config.arm64.apk": b"PK", "manifest.json": "{}"})
        _, _, report, found = run(path)
        self.assertIn("HYB-05", found)
        self.assertTrue(any("base.apk" in note for note in report.not_checked))

    def test_app_bundle_and_junk_give_clear_errors(self):
        with self.assertRaises(AppError):
            App(build(self.tmp, "a.aab", {"base/manifest/AndroidManifest.xml": b"\x0a"}))
        junk = os.path.join(self.tmp, "junk.apk")
        with open(junk, "wb") as handle:
            handle.write(b"not a zip")
        with self.assertRaises(AppError):
            App(junk)
        with self.assertRaises(AppError):
            App(os.path.join(self.tmp, "missing.apk"))


APPX = ('<?xml version="1.0" encoding="utf-8"?><Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10" '
        'xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10" '
        'xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities">'
        '<Identity Name="Test.Shop" Publisher="CN=Test" Version="2.3.0.0"/>'
        '<Dependencies><TargetDeviceFamily Name="Windows.Universal" MinVersion="10.0.17763.0"/>%s</Dependencies>'
        '<Applications><Application Id="App" StartPage="%s"><uap:ApplicationContentUriRules>%s'
        '</uap:ApplicationContentUriRules><Extensions><uap:Extension Category="windows.protocol">'
        '<uap:Protocol Name="testshop"/></uap:Extension><uap:Extension Category="windows.fileTypeAssociation">'
        '<uap:FileTypeAssociation Name="order"><uap:SupportedFileTypes><uap:FileType>.shoporder</uap:FileType>'
        '</uap:SupportedFileTypes></uap:FileTypeAssociation></uap:Extension></Extensions></Application></Applications>'
        '<Capabilities><Capability Name="internetClient"/><Capability Name="privateNetworkClientServer"/>'
        '<rescap:Capability Name="broadFileSystemAccess"/><DeviceCapability Name="webcam"/></Capabilities></Package>')


class Windows(Temp):
    WEAK_RULES = ('<uap:Rule Match="https://*.shop.test/" Type="include" WindowsRuntimeAccess="all"/>'
                  '<uap:Rule Match="http://old.shop.test/" Type="include" WindowsRuntimeAccess="allowForWebOnly"/>'
                  '<uap:Rule Match="https://*/*" Type="include" WindowsRuntimeAccess="all"/>'
                  '<uap:Rule Match="https://help.shop.test/" Type="include" WindowsRuntimeAccess="none"/>'
                  '<uap:Rule Match="https://ads.shop.test/" Type="exclude"/>'
                  '<uap:Rule Match="ms-appx-web:///" Type="include" WindowsRuntimeAccess="all"/>')

    def package(self, name, manifest, extra=None):
        files = {"AppxManifest.xml": manifest, "www/index.html": PAGE % "", "www/cordova.js": CORDOVA_JS.replace(
                     "android", "windows") % "7.0.1",
                 "config.xml": '<widget xmlns="http://www.w3.org/ns/widgets"><allow-navigation href="*"/>'
                               '<preference name="InspectableWebview" value="true"/></widget>'}
        files.update(extra or {})
        return build(self.tmp, name, files)

    def test_weak_package(self):
        debug = '<PackageDependency Name="Microsoft.VCLibs.140.00.Debug" MinVersion="14.0.0.0" Publisher="CN=Microsoft"/>'
        app, _, report, found = run(self.package("weak.msix", APPX % (debug, "ms-appx-web:///www/index.html", self.WEAK_RULES)))
        self.assertEqual((app.platform, app.framework, app.web_root), ("windows", "Cordova", "www"))
        self.assertEqual(len(found["HYB-01"]["items"]), 2)                 # plain HTTP, and any host; not config.xml's "*"
        self.assertTrue(all("AppxManifest.xml" in i for i in found["HYB-01"]["items"]))
        self.assertNotIn("HYB-04", found)                                  # InspectableWebview is not a Windows setting
        self.assertIn("HYB-20", found)
        self.assertIn("HYB-09", found)
        info = " | ".join(found["INFO-03"]["items"])
        self.assertIn("*.shop.test", info)
        self.assertIn("help.shop.test", info)
        self.assertNotIn("ads.shop.test", info)
        entries = " | ".join(found["INFO-01"]["items"])
        self.assertIn("testshop://", entries)
        self.assertIn(".shoporder", entries)
        capabilities = " | ".join(found["INFO-04"]["items"])
        for name in ("privateNetworkClientServer", "broadFileSystemAccess", "webcam (device)"):
            self.assertIn(name, capabilities)
        self.assertNotIn("internetClient:", capabilities)
        self.assertIn(("Signature", "none (the package is not signed)"), report.facts)
        self.assertIn(("Framework", "Cordova (windows platform 7.0.1)"), report.facts)

    def test_remote_start_page_and_signed_package(self):
        path = self.package("remote.appx", APPX % ("", "http://app.shop.test/start", ""), {"AppxSignature.p7x": b"\x00"})
        _, _, report, found = run(path)
        self.assertIn("HYB-02", found)
        self.assertTrue(any("plain HTTP" in i for i in found["HYB-06"]["items"]))
        self.assertNotIn("HYB-20", found)
        self.assertIn(("Signature", "present"), report.facts)

    def test_bundle_picks_the_application_package(self):
        with open(self.package("inner.msix", APPX % ("", "ms-appx-web:///www/index.html", self.WEAK_RULES)), "rb") as handle:
            inner = handle.read()
        small = io.BytesIO()
        with zipfile.ZipFile(small, "w") as archive:
            archive.writestr("AppxManifest.xml", "<Package/>")
        bundle = build(self.tmp, "shop.msixbundle", {
            "AppxMetadata/AppxBundleManifest.xml": "<Bundle/>", "Shop_2.3.0.0_x64.msix": inner,
            "Shop_2.3.0.0_language-de.msix": small.getvalue() + b"\x00" * (len(inner) + 100)})
        with open(bundle, "rb") as handle:
            upload = build(self.tmp, "shop.msixupload", {"shop.msixbundle": handle.read(), "shop.appxsym": b"x"})
        for path in (bundle, upload):
            app, _, report, found = run(path)
            self.assertEqual(app.platform, "windows")
            self.assertIn("HYB-01", found)
            self.assertTrue(any("Shop_2.3.0.0_x64.msix" in note for note in report.not_checked))

    def test_electron_package_is_named(self):
        path = build(self.tmp, "desk.msix", {"AppxManifest.xml": (APPX % ("", "", "")).replace(' StartPage=""', ' Executable="app/Desk.exe"'),
                                             "app/resources/app.asar": b"\x04\x00\x00\x00"})
        app, _, report, found = run(path)
        self.assertEqual(app.other_framework, "Electron")
        self.assertIn("INFO-04", found)
        self.assertTrue(any("Electron" in note for note in report.not_checked))


class Extraction(Temp):
    def test_paths_stay_inside_the_output_folder(self):
        path = build(self.tmp, "evil.apk", {
            "AndroidManifest.xml": MANIFEST % ("", ""),
            "assets/www/cordova.js": CORDOVA_JS % "14.0.0", "assets/www/index.html": "<html></html>",
            "assets/www/../../../escaped.js": "x", "assets/www//abs.js": "x", "assets/www/sub/ok.js": "ok",
            "assets/www/image.png": b"\x89PNG"})
        out = os.path.join(self.tmp, "out", "www")
        extract(App(path), out)
        self.assertTrue(os.path.isfile(os.path.join(out, "sub", "ok.js")))
        self.assertFalse(os.path.exists(os.path.join(out, "image.png")))
        outside = [os.path.join(folder, name) for folder, _, names in os.walk(self.tmp) for name in names
                   if name == "escaped.js"]
        self.assertEqual(outside, [])

    def test_command_line(self):
        out = os.path.join(self.tmp, "o")
        code = main(["scan", os.path.join(ROOT, "examples", "weak-app"), "-o", out, "--extract", "--fail-on", "high"])
        self.assertEqual(code, 2)
        for name in ("report.html", "report.md", "findings.json"):
            self.assertTrue(os.path.getsize(os.path.join(out, name)) > 200)
        self.assertTrue(os.path.isfile(os.path.join(out, "www", "js", "app.js")))
        with open(os.path.join(out, "findings.json")) as handle:
            self.assertEqual(json.load(handle)["tool"], "hybrid-app-audit")
        self.assertEqual(main(["scan", os.path.join(ROOT, "examples", "weak-app"), "--no-files", "--fail-on", "critical"]), 0)


class DecoyConfig(Temp):
    """A clean config at the package root must not hide the weak one the platform really reads."""
    WEAK_CAP = {"appId": "test.cap", "server": {"url": "https://remote.example.test/app", "allowNavigation": ["*"]}}
    CLEAN_CAP = {"appId": "test.cap", "server": {"androidScheme": "https"}}
    WEAK_XML = ('<widget xmlns="http://www.w3.org/ns/widgets"><content src="https://remote.example.test/app"/>'
                '<allow-navigation href="*"/></widget>')
    CLEAN_XML = '<widget xmlns="http://www.w3.org/ns/widgets"><content src="index.html"/></widget>'

    def capacitor(self, platform_config, root_config=None):
        files = {"AndroidManifest.xml": MANIFEST % ('android:allowBackup="false"', ""),
                 "assets/capacitor.config.json": json.dumps(platform_config),
                 "assets/native-bridge.js": "// bridge",
                 "assets/public/index.html": "<html><head>%s</head></html>" % CSP}
        if root_config is not None:
            files["capacitor.config.json"] = json.dumps(root_config)
        return run(build(self.tmp, "decoy.apk", files))

    def cordova(self, platform_config, root_config=None, extra=None):
        files = {"AndroidManifest.xml": MANIFEST % ('android:allowBackup="false"', ""),
                 "res/xml/config.xml": platform_config,
                 "assets/www/index.html": PAGE % CSP,
                 "assets/www/cordova.js": CORDOVA_JS % "14.0.1"}
        if root_config is not None:
            files["config.xml"] = root_config
        files.update(extra or {})
        return run(build(self.tmp, "decoy.apk", files))

    def assert_weak(self, found, where):
        for fid in ("HYB-01", "HYB-02"):
            self.assertIn(fid, found, fid)
            self.assertTrue(all(i.startswith(where + ":") for i in found[fid]["items"]), found[fid]["items"])
            self.assertEqual(found[fid]["severity"], "high")

    def test_capacitor_root_decoy_does_not_hide_platform_config(self):
        app, _, report, found = self.capacitor(self.WEAK_CAP, self.CLEAN_CAP)
        self.assertEqual(app.capacitor_config_name, "assets/capacitor.config.json")
        self.assert_weak(found, "assets/capacitor.config.json")
        self.assertTrue(any(k == "Capacitor config" and "capacitor.config.json, assets/" not in v
                            and "2 copies" in v for k, v in report.facts))

    def test_capacitor_weak_platform_config_alone(self):
        _, _, _, found = self.capacitor(self.WEAK_CAP)
        self.assert_weak(found, "assets/capacitor.config.json")

    def test_capacitor_clean_in_both_places(self):
        _, _, _, found = self.capacitor(self.CLEAN_CAP, self.CLEAN_CAP)
        self.assertEqual(found, {})

    def test_capacitor_ipa_root_decoy(self):
        info = plistlib.dumps({"CFBundleIdentifier": "test.cap"}, fmt=plistlib.FMT_BINARY)
        path = build(self.tmp, "decoy.ipa", {
            "Payload/Shop.app/Info.plist": info,
            "Payload/Shop.app/capacitor.config.json": json.dumps(self.WEAK_CAP),
            "Payload/Shop.app/public/index.html": "<html><head>%s</head></html>" % CSP,
            "capacitor.config.json": json.dumps(self.CLEAN_CAP)})
        app, _, _, found = run(path)
        self.assertEqual(app.capacitor_config_name, "Payload/Shop.app/capacitor.config.json")
        self.assert_weak(found, "Payload/Shop.app/capacitor.config.json")

    def test_cordova_root_decoy_does_not_hide_platform_config(self):
        app, _, report, found = self.cordova(self.WEAK_XML, self.CLEAN_XML)
        self.assertEqual(app.cordova_config_name, "res/xml/config.xml")
        self.assert_weak(found, "res/xml/config.xml")
        self.assertTrue(any(k == "Cordova config" and "2 copies" in v for k, v in report.facts))

    def test_cordova_many_decoys_do_not_push_out_platform_config(self):
        decoys = {"d%02d/config.xml" % i: self.CLEAN_XML for i in range(30)}
        _, _, _, found = self.cordova(self.WEAK_XML, self.CLEAN_XML, decoys)
        self.assert_weak(found, "res/xml/config.xml")

    def test_cordova_weak_platform_config_alone(self):
        _, _, _, found = self.cordova(self.WEAK_XML)
        self.assert_weak(found, "res/xml/config.xml")

    def test_cordova_clean_in_both_places(self):
        _, _, _, found = self.cordova(self.CLEAN_XML, self.CLEAN_XML)
        self.assertEqual(found, {})

    def test_fail_on_high_exits_nonzero(self):
        files = {"AndroidManifest.xml": MANIFEST % ('android:allowBackup="false"', ""),
                 "assets/capacitor.config.json": json.dumps(self.WEAK_CAP),
                 "capacitor.config.json": json.dumps(self.CLEAN_CAP),
                 "assets/native-bridge.js": "// bridge",
                 "assets/public/index.html": "<html><head>%s</head></html>" % CSP}
        path = build(self.tmp, "decoy.apk", files)
        self.assertEqual(main(["scan", path, "--no-files", "--fail-on", "high"]), 2)

    def test_folder_still_prefers_root_config(self):
        folder = os.path.join(self.tmp, "project")
        os.makedirs(os.path.join(folder, "www"))
        with open(os.path.join(folder, "capacitor.config.json"), "w") as handle:
            json.dump(self.CLEAN_CAP, handle)
        os.makedirs(os.path.join(folder, "android", "assets"))
        with open(os.path.join(folder, "android", "assets", "capacitor.config.json"), "w") as handle:
            json.dump(self.WEAK_CAP, handle)
        with open(os.path.join(folder, "www", "index.html"), "w") as handle:
            handle.write("<html><head>%s</head></html>" % CSP)
        app, _, _, found = run(folder)
        self.assertEqual(app.capacitor_config_name, "capacitor.config.json")
        self.assertIn("HYB-02", found)                          # the generated copy is checked too


class WebDir(Temp):
    """A Capacitor project folder: the web code is wherever webDir in capacitor.config.json points."""
    WEAK_PAGE = ("<html><head>%s</head><body><script src=\"https://cdn.example.test/lib.js\"></script>"
                 "<script src=\"assets/app.js\"></script></body></html>" % CSP)
    WEAK_JS = "Capacitor.Plugins.Http.setServerTrustMode('nocheck', {});\n"
    CLEAN_PAGE = "<html><head>%s</head><body><script src=\"assets/app.js\"></script></body></html>" % CSP
    CLEAN_JS = "console.log('ready');\n"

    def project(self, web_dir, page=WEAK_PAGE, script=WEAK_JS, folder=None, config_dir=""):
        root = os.path.join(self.tmp, "project")
        config = {"appId": "test.cap", "appName": "Shop"}
        if web_dir is not None:
            config["webDir"] = web_dir
        files = {os.path.join(config_dir, "capacitor.config.json"): json.dumps(config)}
        if folder is not None:
            files[os.path.join(folder, "index.html")] = page
            files[os.path.join(folder, "assets", "app.js")] = script
        for name, data in files.items():
            full = os.path.join(root, name)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w") as handle:
                handle.write(data)
        return root

    def assert_web_findings(self, web_dir, folder):
        app, _, _, found = run(self.project(web_dir, folder=folder))
        self.assertEqual(app.web_root, os.path.normpath(folder).replace(os.sep, "/"))
        self.assertIn("HYB-12", found, web_dir)
        self.assertEqual(found["HYB-12"]["severity"], "high")
        self.assertIn("HYB-11", found, web_dir)
        self.assertTrue(any("cdn.example.test" in i for i in found["HYB-11"]["items"]))

    def test_usual_folders(self):
        for name in ("www", "dist"):
            with self.subTest(webDir=name):
                self.assert_web_findings(name, name)
                shutil.rmtree(os.path.join(self.tmp, "project"))

    def test_other_folders_named_by_webdir(self):
        for value, folder in (("web", "web"), ("out", "out"), ("app", "app"), ("dist/browser", "dist/browser"),
                              ("./web/", "web"), ("dist\\browser", "dist/browser")):
            with self.subTest(webDir=value):
                self.assert_web_findings(value, folder)
                shutil.rmtree(os.path.join(self.tmp, "project"))

    def test_fail_on_high_exits_nonzero(self):
        path = self.project("web", folder="web")
        self.assertEqual(main(["scan", path, "--no-files", "--fail-on", "high"]), 2)

    def test_webdir_beside_a_nested_config(self):
        app, _, _, found = run(self.project("web", folder="frontend/web", config_dir="frontend"))
        self.assertEqual(app.web_root, "frontend/web")
        self.assertIn("HYB-12", found)

    def test_clean_web_code(self):
        _, _, _, found = run(self.project("web", self.CLEAN_PAGE, self.CLEAN_JS, folder="web"))
        self.assertEqual(found, {})

    def test_webdir_outside_the_project_is_not_followed(self):
        for value in ("../outside", "web/../../outside", "/etc", "C:/outside"):
            with self.subTest(webDir=value):
                root = self.project(value, config_dir="inner")
                outside = os.path.join(self.tmp, "project", "outside") if value != "/etc" else None
                if outside:
                    os.makedirs(os.path.join(outside, "assets"))
                    with open(os.path.join(outside, "index.html"), "w") as handle:
                        handle.write(self.WEAK_PAGE)
                    with open(os.path.join(outside, "assets", "app.js"), "w") as handle:
                        handle.write(self.WEAK_JS)
                app = App(os.path.join(root, "inner"))
                self.assertIsNone(app.web_root)
                _, _, report, found = run(os.path.join(root, "inner"))
                self.assertNotIn("HYB-12", found)
                shutil.rmtree(os.path.join(self.tmp, "project"))

    def test_no_web_root_says_web_checks_were_not_done(self):
        _, _, report, found = run(self.project("web"))
        self.assertNotIn("HYB-12", found)
        self.assertTrue(any("HYB-09 to HYB-15" in n and "not read" in n for n in report.not_checked), report.not_checked)

    def test_webdir_in_a_folder_the_walk_skips(self):
        for value in ("build", "build/web"):
            with self.subTest(webDir=value):
                self.assert_web_findings(value, value)
                shutil.rmtree(os.path.join(self.tmp, "project"))

    def test_webdir_symlink_out_of_the_project_is_not_followed(self):
        outside = os.path.join(self.tmp, "elsewhere")
        os.makedirs(os.path.join(outside, "assets"))
        with open(os.path.join(outside, "index.html"), "w") as handle:
            handle.write(self.WEAK_PAGE)
        with open(os.path.join(outside, "assets", "app.js"), "w") as handle:
            handle.write(self.WEAK_JS)
        root = self.project("build")
        os.symlink(outside, os.path.join(root, "build"))
        app, _, _, found = run(root)
        self.assertIsNone(app.web_root)
        self.assertNotIn("HYB-12", found)

    def test_build_folder_is_still_skipped_without_webdir(self):
        root = self.project("web", folder="build")
        app, _, _, found = run(root)
        self.assertIsNone(app.web_root)
        self.assertNotIn("HYB-12", found)

    def test_missing_webdir_folder_falls_back_to_usual_folders(self):
        app, _, _, found = run(self.project("missing", folder="www"))
        self.assertEqual(app.web_root, "www")
        self.assertIn("HYB-12", found)


class WebDirPriority(Temp):
    """A cordova.js left over from an older build must not move the scan away from Capacitor's webDir."""
    WEAK_PAGE, WEAK_JS, CLEAN_PAGE, CLEAN_JS = WebDir.WEAK_PAGE, WebDir.WEAK_JS, WebDir.CLEAN_PAGE, WebDir.CLEAN_JS
    project = WebDir.project

    def add(self, root, files):
        for name, data in files.items():
            full = os.path.join(root, name)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w") as handle:
                handle.write(data)

    def leftover(self, folder):
        return {folder + "/index.html": self.CLEAN_PAGE, folder + "/cordova.js": CORDOVA_JS % "12.0.0",
                folder + "/assets/app.js": self.CLEAN_JS}

    def test_stray_www_cordova_js(self):
        root = self.project("web", folder="web")
        self.add(root, self.leftover("www"))
        app, _, report, found = run(root)
        self.assertEqual(app.web_root, "web")
        self.assertIn("HYB-12", found)
        self.assertIn("HYB-11", found)
        self.assertTrue(any(n.startswith("www/ also holds web code") for n in report.not_checked), report.not_checked)
        self.assertEqual(main(["scan", root, "--no-files", "--fail-on", "high"]), 2)

    def test_stray_cordova_js_in_a_subfolder(self):
        root = self.project("web", folder="web")
        self.add(root, self.leftover("legacy/www"))
        app, _, _, found = run(root)
        self.assertEqual(app.web_root, "web")
        self.assertIn("HYB-12", found)

    def test_clean_web_and_leftover_folder(self):
        root = self.project("web", self.CLEAN_PAGE, self.CLEAN_JS, folder="web")
        self.add(root, self.leftover("legacy/www"))
        _, _, _, found = run(root)
        self.assertEqual(found, {})

    def test_plain_cordova_project(self):
        root = os.path.join(self.tmp, "project")
        self.add(root, {"config.xml": '<widget xmlns="http://www.w3.org/ns/widgets"><content src="index.html"/></widget>',
                        "www/index.html": PAGE % CSP, "www/cordova.js": CORDOVA_JS % "12.0.0",
                        "www/app.js": self.WEAK_JS})
        app, _, _, found = run(root)
        self.assertEqual((app.framework, app.web_root), ("Cordova", "www"))
        self.assertIn("HYB-12", found)


class WildcardSuffix(Temp):
    """A wildcard in front of a public suffix ("*.com") matches any host, like "*"."""

    def capacitor(self, entry):
        files = {"AndroidManifest.xml": MANIFEST % ('android:allowBackup="false"', ""),
                 "assets/capacitor.config.json": json.dumps({"appId": "t.cap", "server": {"allowNavigation": [entry]}}),
                 "assets/native-bridge.js": "// bridge",
                 "assets/public/index.html": "<html><head>%s</head></html>" % CSP}
        return build(self.tmp, "nav.apk", files)

    def cordova(self, href):
        files = {"AndroidManifest.xml": MANIFEST % ('android:allowBackup="false"', ""),
                 "res/xml/config.xml": '<widget xmlns="http://www.w3.org/ns/widgets"><content src="index.html"/>'
                                       '<allow-navigation href="%s"/></widget>' % href,
                 "assets/www/index.html": PAGE % CSP, "assets/www/cordova.js": CORDOVA_JS % "14.0.1"}
        return build(self.tmp, "nav.apk", files)

    def test_wildcard_before_public_suffix_is_any_host(self):
        for path in (self.capacitor("*.com"), self.capacitor("*.co.uk"), self.cordova("https://*.com/*")):
            with self.subTest(path=path):
                _, _, _, found = run(path)
                self.assertIn("HYB-01", found)
                self.assertEqual(found["HYB-01"]["severity"], "high")
                self.assertNotIn("INFO-03", found)
                self.assertEqual(main(["scan", path, "--no-files", "--fail-on", "high"]), 2)

    def test_wildcard_before_shared_hosting_is_any_host(self):
        for entry in ("*.r2.dev", "*.fly.dev", "*.onrender.com", "*.deno.dev", "*.railway.app",
                      "*.trycloudflare.com", "*.ngrok-free.app"):
            with self.subTest(entry=entry):
                path = self.capacitor(entry)
                _, _, _, found = run(path)
                self.assertIn("HYB-01", found)
                self.assertEqual(found["HYB-01"]["severity"], "high")
                self.assertEqual(main(["scan", path, "--no-files", "--fail-on", "high"]), 2)

    def test_wildcard_before_a_registrable_domain_is_listed_only(self):
        for path in (self.capacitor("*.example.com"), self.capacitor("example.com"),
                     self.cordova("https://*.example.com/*")):
            with self.subTest(path=path):
                _, _, _, found = run(path)
                self.assertNotIn("HYB-01", found)
                self.assertEqual(set(found), {"INFO-03"})


class StrayCapacitorMarker(Temp):
    """A Capacitor file outside the places the runtime loads must not switch off the Cordova checks."""
    WEAK_XML = ('<widget xmlns="http://www.w3.org/ns/widgets"><content src="https://remote.example.test/app"/>'
                '<allow-navigation href="*://*/*"/><access origin="*"/></widget>')
    CLEAN_XML = '<widget xmlns="http://www.w3.org/ns/widgets"><content src="index.html"/></widget>'
    STRAYS = ({"assets/docs/capacitor.config.json": "{}"}, {"capacitor.config.json": "{}"},
              {"assets/www/vendor/native-bridge.js": "// bridge"}, {"assets/docs/capacitor.plugins.json": "[]"},
              {"assets/docs/capacitor.config.json": json.dumps({"webDir": "clean"}),
               "assets/docs/clean/index.html": "<html><head>%s</head></html>" % CSP})

    def cordova(self, config, stray):
        files = {"AndroidManifest.xml": MANIFEST % ('android:allowBackup="false"', ""),
                 "res/xml/config.xml": config,
                 "assets/www/index.html": PAGE % CSP,
                 "assets/www/cordova.js": CORDOVA_JS % "14.0.1"}
        files.update(stray)
        return build(self.tmp, "stray.apk", files)

    def test_stray_markers_keep_cordova_checks(self):
        for stray in self.STRAYS:
            with self.subTest(stray=sorted(stray)):
                path = self.cordova(self.WEAK_XML, stray)
                app, _, _, found = run(path)
                self.assertEqual((app.framework, app.web_root), ("Cordova", "assets/www"))
                for fid in ("HYB-01", "HYB-02", "HYB-03"):
                    self.assertIn(fid, found, fid)
                self.assertEqual(main(["scan", path, "--no-files", "--fail-on", "high"]), 2)

    def test_clean_cordova_with_stray_marker(self):
        _, _, _, found = run(self.cordova(self.CLEAN_XML, self.STRAYS[0]))
        self.assertEqual(found, {})

    def test_real_capacitor_apk_keeps_stock_config_xml_unchecked(self):
        stock = ('<widget xmlns="http://www.w3.org/ns/widgets"><access origin="*"/>'
                 '<allow-navigation href="*://*/*"/></widget>')
        path = build(self.tmp, "cap.apk", {
            "AndroidManifest.xml": MANIFEST % ('android:allowBackup="false"', ""),
            "assets/capacitor.config.json": json.dumps({"appId": "t.cap", "server": {"androidScheme": "https"}}),
            "assets/public/native-bridge.js": "// bridge",
            "assets/public/cordova.js": CORDOVA_JS % "7.0.0",
            "assets/public/index.html": "<html><head>%s</head></html>" % CSP,
            "res/xml/config.xml": stock})
        app, _, report, found = run(path)
        self.assertEqual(app.framework, "Capacitor")
        self.assertEqual(found, {})
        self.assertTrue(any("res/xml/config.xml was not checked" in n and "assets/capacitor.config.json" in n
                            for n in report.not_checked), report.not_checked)


@unittest.skipUnless(os.environ.get("HYBRIDAUDIT_LAB"), "set HYBRIDAUDIT_LAB to the folder with the built lab apps")
class Lab(unittest.TestCase):
    def path(self, name):
        return os.path.join(os.environ["HYBRIDAUDIT_LAB"], name)

    def test_weak_capacitor_apk(self):
        app, _, _, found = run(self.path("capacitor-weak.apk"))
        self.assertEqual(app.framework, "Capacitor")
        for fid in ("HYB-01", "HYB-04", "HYB-05", "HYB-06", "HYB-09", "HYB-11", "HYB-13", "HYB-14", "HYB-15", "HYB-19",
                    "INFO-02"):
            self.assertIn(fid, found, fid)

    def test_weak_capacitor_ipa(self):
        if not os.path.isfile(self.path("capacitor-weak.ipa")):
            self.skipTest("the iOS lab app was not built (lab/build.sh ios)")
        app, _, _, found = run(self.path("capacitor-weak.ipa"))
        self.assertEqual((app.platform, app.framework), ("ios", "Capacitor"))
        for fid in ("HYB-01", "HYB-04", "HYB-06", "HYB-09", "HYB-11", "HYB-13", "HYB-14", "HYB-15", "HYB-19", "INFO-02"):
            self.assertIn(fid, found, fid)
        self.assertNotIn("HYB-05", found)

    def test_weak_cordova_windows_package(self):
        if not os.path.isfile(self.path("cordova-weak.appx")):
            self.skipTest("the Windows lab package was not built (lab/build.sh windows)")
        app, _, _, found = run(self.path("cordova-weak.appx"))
        self.assertEqual((app.platform, app.framework), ("windows", "Cordova"))
        for fid in ("HYB-01", "HYB-10", "HYB-12", "HYB-13", "HYB-15", "INFO-02"):
            self.assertIn(fid, found, fid)
        self.assertEqual(len(found["HYB-01"]["items"]), 1)
        self.assertIn("Windows Runtime access", found["HYB-01"]["items"][0])

    def test_careful_capacitor_apk(self):
        _, _, _, found = run(self.path("capacitor-careful.apk"))
        self.assertEqual([f for f in found if not f.startswith("INFO")], [])

    def test_weak_cordova_apk(self):
        app, _, _, found = run(self.path("cordova-weak.apk"))
        self.assertEqual(app.framework, "Cordova")
        for fid in ("HYB-01", "HYB-03", "HYB-04", "HYB-05", "HYB-06", "HYB-07", "HYB-08", "HYB-10", "HYB-12", "HYB-13",
                    "HYB-15", "HYB-18", "INFO-01", "INFO-02"):
            self.assertIn(fid, found, fid)
        self.assertEqual(len(found["HYB-01"]["items"]), 2)


if __name__ == "__main__":
    unittest.main()
