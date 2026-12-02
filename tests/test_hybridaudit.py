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
