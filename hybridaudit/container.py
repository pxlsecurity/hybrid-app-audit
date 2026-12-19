"""Open an APK, an IPA or a folder and find the files that matter. Nothing is executed and nothing is written."""

import io
import json
import os
import plistlib
import posixpath
import re
import zipfile

from . import axml

MAX_READ = 32 * 1024 * 1024          # largest single file read into memory
MAX_FILES = 60000
MAX_NESTED = 400 * 1024 * 1024
SKIP_DIRS = {"node_modules", ".git", ".gradle", "build", "Pods", "DerivedData", "__pycache__"}


class AppError(Exception):
    pass


class _Zip:
    def __init__(self, source):
        try:
            self.zf = zipfile.ZipFile(source)
        except (zipfile.BadZipFile, OSError) as error:
            raise AppError("cannot open the archive: %s" % error)
        self.sizes = {}
        for info in self.zf.infolist()[:MAX_FILES]:
            if not info.is_dir():
                self.sizes[info.filename] = info.file_size

    def read(self, name, limit=MAX_READ):
        try:
            with self.zf.open(name) as handle:
                return handle.read(limit)
        except (KeyError, zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError, EOFError):
            return b""


class _Dir:
    def __init__(self, root):
        self.root, self.sizes = root, {}
        for folder, dirs, files in os.walk(root, followlinks=False):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(folder, d))]
            for name in files:
                full = os.path.join(folder, name)
                if os.path.islink(full) or not os.path.isfile(full):
                    continue
                self.sizes[os.path.relpath(full, root).replace(os.sep, "/")] = os.path.getsize(full)
                if len(self.sizes) >= MAX_FILES:
                    return

    def include(self, rel):
        """Read a folder the walk skipped (for example build/), because a config names it as the web code folder.
        Only a real folder inside the root is read; symbolic links are not followed."""
        folder = self.root
        for part in rel.split("/"):
            folder = os.path.join(folder, part)
            if os.path.islink(folder) or not os.path.isdir(folder):
                return False
        root = os.path.realpath(self.root)
        if not os.path.realpath(folder).startswith(root + os.sep):
            return False
        for current, dirs, files in os.walk(folder, followlinks=False):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(current, d))]
            for name in files:
                full = os.path.join(current, name)
                if len(self.sizes) >= MAX_FILES:
                    return True
                if os.path.islink(full) or not os.path.isfile(full):
                    continue
                self.sizes[os.path.relpath(full, self.root).replace(os.sep, "/")] = os.path.getsize(full)
        return True

    def read(self, name, limit=MAX_READ):
        try:
            with open(os.path.join(self.root, *name.split("/")), "rb") as handle:
                return handle.read(limit)
        except OSError:
            return b""


def _plist(data):
    if not data or b"<!ENTITY" in data[:65536].upper():
        return None
    try:
        value = plistlib.loads(data)
    except Exception:
        return None
    return value if isinstance(value, dict) else None


OTHER_FRAMEWORKS = [
    ("React Native", re.compile(r"(^|/)(index\.android\.bundle|main\.jsbundle|libreactnativejni\.so|libhermes\.so)$")),
    ("Flutter", re.compile(r"(^|/)(libflutter\.so|Flutter\.framework/Flutter|flutter_assets/AssetManifest\.(json|bin))$")),
    ("Xamarin or .NET MAUI", re.compile(r"(^|/)(libmonodroid\.so|libxamarin-app\.so|libmonosgen-2\.0\.so|Xamarin\.iOS\.dll)$")),
    ("Unity", re.compile(r"(^|/)(libunity\.so|UnityFramework\.framework/UnityFramework)$")),
    ("NativeScript", re.compile(r"(^|/)(libNativeScript\.so|NativeScript\.framework/NativeScript)$")),
    ("Electron", re.compile(r"(^|/)resources/app\.asar$")),
]


def _web_dir(base, value):
    """The folder a Capacitor webDir value points at, relative to the config's folder, or None when it is missing,
    absolute, or leaves the scanned package or folder."""
    if not isinstance(value, str):
        return None
    value = value.strip().replace("\\", "/")
    if not value or value.startswith("/") or re.match(r"^[A-Za-z]:", value) or "\0" in value:
        return None
    if ".." in value.split("/"):
        return None
    path = posixpath.normpath(posixpath.join(base, value) if base else value)
    if path == ".":
        return ""
    if path.startswith("../") or path == ".." or path.startswith("/"):
        return None
    return path


class App:
    """What was found in the package. Every attribute is None or empty when the thing is absent."""

    def __init__(self, path):
        self.path = path
        self.notes = []
        if os.path.isdir(path):
            self.store, self.kind = _Dir(path), "folder"
        elif os.path.isfile(path):
            self.store, self.kind = _Zip(path), "archive"
            self._nested()
        else:
            raise AppError("no such file or folder: %s" % path)
        self.names = sorted(self.store.sizes)
        if not self.names:
            raise AppError("nothing readable in %s" % path)
        self._locate()

    def _nested(self):
        """Bundles hold the real package inside: .xapk/.apks (Android), .msixbundle/.appxbundle/.msixupload (Windows)."""
        for _ in range(3):
            names = self.store.sizes
            if "AndroidManifest.xml" in names or "AppxManifest.xml" in names or any(n.startswith("Payload/") for n in names):
                return
            if "base/manifest/AndroidManifest.xml" in names:
                raise AppError("this is an Android App Bundle (.aab). Build or download the APK and scan that.")
            flat = [n for n in names if "/" not in n]
            apks = sorted((n for n in flat if n.lower().endswith(".apk")), key=lambda n: (n.lower() != "base.apk", -names[n]))
            outer = [n for n in flat if n.lower().endswith((".msixbundle", ".appxbundle"))]
            # in a Windows bundle the application package is the big one; the others carry languages and scales
            inner = sorted((n for n in flat if n.lower().endswith((".msix", ".appx"))),
                           key=lambda n: (bool(re.search(r"(language|scale)-", n, re.I)), "x64" not in n.lower(), -names[n]))
            pick = (apks or outer or inner or [None])[0]
            if not pick or names[pick] > MAX_NESTED:
                return
            self.notes.append("The file is a bundle of packages. Read: %s." % pick)
            self.store = _Zip(io.BytesIO(self.store.read(pick, MAX_NESTED)))

    def read(self, name, limit=MAX_READ):
        return self.store.read(name, limit)

    def text(self, name, limit=MAX_READ):
        return self.read(name, limit).decode("utf-8", "replace")

    def size(self, name):
        return self.store.sizes.get(name, 0)

    def _shortest(self, pattern):
        hits = [n for n in self.names if re.search(pattern, n)]
        return min(hits, key=lambda n: (n.count("/"), len(n))) if hits else None

    def _canonical(self, filename):
        """Where the platform itself reads a config file inside a built package. In a project folder there is none:
        the root copy is the source the platform copies are generated from, so the shortest path is used."""
        if self.kind != "archive":
            return []
        paths = []
        if self.app_dir:
            paths.append(posixpath.join(self.app_dir, filename))         # iOS: inside the .app bundle
        if self.manifest_name == "AndroidManifest.xml":
            paths.append("res/xml/config.xml" if filename == "config.xml" else "assets/" + filename)
        return [p for p in paths if p in self.store.sizes]

    @staticmethod
    def _canonical_first(names, canonical):
        return [n for n in canonical if n in names] + [n for n in names if n not in canonical]

    def _capacitor_marker(self):
        """The file that shows this is a Capacitor app, or None."""
        if self.kind == "folder" or self.platform not in ("android", "ios"):
            if self.capacitor_config_name:
                return self.capacitor_config_name
            return self._shortest(r"(^|/)native-bridge\.js$") or self._shortest(r"(^|/)capacitor\.plugins\.json$")
        configs = {name for name, _ in self.capacitor_configs}
        if self.platform == "android":
            places = ["assets/capacitor.config.json", "assets/capacitor.plugins.json", "assets/native-bridge.js",
                      "assets/public/native-bridge.js"]
        else:
            base = self.app_dir + "/"
            places = [base + "capacitor.config.json", base + "capacitor.plugins.json", base + "native-bridge.js",
                      base + "public/native-bridge.js", base + "Frameworks/Capacitor.framework/native-bridge.js"]
        for name in places:
            if name in self.store.sizes and (not name.endswith("capacitor.config.json") or name in configs):
                return name
        return None

    def _xml(self, name):
        try:
            return axml.load(self.read(name))
        except axml.NotXml:
            return None

    def _locate(self):
        names = self.names
        # iOS application folder
        self.app_dir = ""
        plist_name = self._shortest(r"^Payload/[^/]+\.app/Info\.plist$") or self._shortest(r"(^|/)[^/]+\.app/Info\.plist$")
        if not plist_name and "Info.plist" in names and "AndroidManifest.xml" not in names:
            plist_name = "Info.plist"
        self.plist = _plist(self.read(plist_name)) if plist_name else None
        if self.plist is not None and "CFBundleIdentifier" not in self.plist:
            self.plist = None
        self.plist_name = plist_name if self.plist else None
        if self.plist_name:
            self.app_dir = posixpath.dirname(self.plist_name)
        self.provision = None
        if self.plist_name:
            raw = self.read(posixpath.join(self.app_dir, "embedded.mobileprovision"), 2 * 1024 * 1024)
            start, end = raw.find(b"<?xml"), raw.find(b"</plist>")
            if 0 <= start < end:
                self.provision = _plist(raw[start:end + 8])

        # Android
        self.manifest_name = "AndroidManifest.xml" if "AndroidManifest.xml" in names else self._shortest(
            r"(^|/)src/main/AndroidManifest\.xml$")
        self.manifest = self._xml(self.manifest_name) if self.manifest_name else None
        if self.manifest is not None and self.manifest.tag != "manifest":
            self.manifest = None
        if self.manifest_name and self.manifest is None:
            self.notes.append("AndroidManifest.xml could not be read; Android settings were not checked.")

        # Windows (MSIX, APPX, or a project that holds an .appxmanifest)
        self.appx_name = "AppxManifest.xml" if "AppxManifest.xml" in names else (
            self._shortest(r"(^|/)package\.windows10\.appxmanifest$") or self._shortest(r"\.appxmanifest$"))
        self.appx = None
        if self.appx_name and self.size(self.appx_name) < 4 * 1024 * 1024:
            self.appx = self._xml(self.appx_name)
            if self.appx is not None and self.appx.tag != "Package":
                self.appx = None
        self.signed = "AppxSignature.p7x" in names

        self.platform = "windows" if self.appx_name == "AppxManifest.xml" and self.appx is not None else \
            "android" if self.manifest is not None and not self.plist_name else \
            "ios" if self.plist_name and self.manifest is None else "project" if self.kind == "folder" else "unknown"

        # XML resources: Cordova's config.xml and the network security configuration. Every copy of config.xml is
        # kept: a package can carry decoys, and the one the platform reads comes first (see _canonical_first).
        self.network_configs = []
        candidates = [n for n in names if re.search(r"(^|/)config\.xml$", n)]
        candidates.sort(key=lambda n: (n.count("/"), len(n)))
        canonical = self._canonical("config.xml")
        candidates = self._canonical_first(candidates, canonical)
        res_xml = [n for n in names if re.search(r"(^|/)res/xml[^/]*/[^/]+\.xml$", n) or re.match(r"res/[^/]+\.xml$", n)]
        widgets = []
        for name in candidates[:20] + [n for n in res_xml if n not in candidates][:400]:
            if self.size(name) > 2 * 1024 * 1024:
                continue
            root = self._xml(name)
            if root is None:
                continue
            if root.tag == "widget":
                widgets.append((name, root))
            elif root.tag == "network-security-config":
                self.network_configs.append((name, root))
        self.cordova_configs = widgets
        self.cordova_config, self.cordova_config_name = (widgets[0][1], widgets[0][0]) if widgets else (None, None)

        # Capacitor: every copy of capacitor.config.json is read, the one the platform loads first.
        self.capacitor_configs = []
        found = [n for n in names if re.search(r"(^|/)capacitor\.config\.json$", n)]
        found.sort(key=lambda n: (n.count("/"), len(n)))
        found = self._canonical_first(found, self._canonical("capacitor.config.json"))
        for name in found[:20]:
            try:
                value = json.loads(self.text(name, 4 * 1024 * 1024))
            except ValueError:
                self.notes.append("%s is not valid JSON; Capacitor settings in it were not checked." % name)
                continue
            if isinstance(value, dict):
                self.capacitor_configs.append((name, value))
        if len(found) > 20:
            self.notes.append("Only 20 of %d copies of capacitor.config.json were checked." % len(found))
        self.capacitor_config, self.capacitor_config_name = (self.capacitor_configs[0][1], self.capacitor_configs[0][0]) \
            if self.capacitor_configs else (None, None)
        if not found and self._shortest(r"(^|/)capacitor\.config\.(ts|js|mjs)$"):
            self.notes.append("capacitor.config is a script here, not JSON. Scan the built app (APK or IPA), where "
                              "the settings are written out as capacitor.config.json.")

        # Where the web code lives
        cordova_js = self._shortest(r"(^|/)(www|public)/cordova\.js$") or self._shortest(r"(^|/)cordova\.js$")
        self.web_root = web_dir_config = None
        # In a project folder Capacitor's webDir names the folder with the built web code. It is read from every config
        # copy, relative to that copy's folder, and never followed outside the scanned folder. Built packages carry
        # the web code in fixed places, so webDir is not used there.
        for config_name, config in (self.capacitor_configs if self.kind == "folder" else []):
            root = _web_dir(posixpath.dirname(config_name), config.get("webDir"))
            if root is None:
                continue
            # the folder walk skips build/ and similar folders; read one when webDir names it explicitly
            if self.kind == "folder" and root and SKIP_DIRS & set(root.split("/")) and self.store.include(root):
                names = self.names = sorted(self.store.sizes)
            prefix = (root + "/") if root else ""
            if posixpath.join(root, "index.html") in names or any(n.startswith(prefix) for n in names):
                self.web_root, web_dir_config = root, config_name
                break
        # webDir comes first: a cordova.js left over from an older Cordova build must not move the scan elsewhere.
        if cordova_js:
            cordova_root = posixpath.dirname(cordova_js)
            if self.web_root is None:
                self.web_root = cordova_root
            elif cordova_root != self.web_root and not cordova_root.startswith(self.web_root + "/" if self.web_root else ""):
                self.notes.append("%s/ also holds web code (it has cordova.js) but was not read: webDir in %s points "
                                  "to %s/." % (cordova_root or ".", web_dir_config, self.web_root or "."))
        if self.web_root is None and self.capacitor_config_name:
            base = posixpath.dirname(self.capacitor_config_name)
            for folder in ("public", "www", "dist", "build"):
                root = posixpath.join(base, folder) if base else folder
                if posixpath.join(root, "index.html") in names:
                    self.web_root = root
                    break
        if self.web_root is None:
            index = self._shortest(r"(^|/)(www|public)/index\.html$") or self._shortest(r"^assets/([^/]+/)?index\.html$") \
                or (self._shortest(r"^" + re.escape(self.app_dir) + r"/([^/]+/)?index\.html$") if self.app_dir else None)
            if index:
                self.web_root = posixpath.dirname(index)
        prefix = (self.web_root + "/") if self.web_root else None
        self.web_files = list(names) if self.web_root == "" else [n for n in names if prefix and n.startswith(prefix)]

        # Which framework. Inside a package only files where the Capacitor runtime loads them count: a stray
        # capacitor.config.json or native-bridge.js elsewhere must not turn a Cordova app into a Capacitor one (and so
        # switch off the Cordova checks). A project folder has no such locations, so any copy counts there.
        self.capacitor_marker = self._capacitor_marker()
        if self.capacitor_marker:
            self.framework = "Capacitor"
        elif cordova_js or self.cordova_config is not None:
            self.framework = "Cordova"
        else:
            self.framework = None
        self.other_framework = None
        if self.framework is None:
            for label, pattern in OTHER_FRAMEWORKS:
                if any(pattern.search(n) for n in names):
                    self.other_framework = label
                    break
        # A React Native bundle is JavaScript too: read it for secrets, even though the WebView checks do not apply.
        if self.framework is None and self.other_framework == "React Native":
            bundle = self._shortest(r"(^|/)(index\.android\.bundle|main\.jsbundle)$")
            if bundle:
                if self.read(bundle, 4) == b"\xc6\x1f\xbc\x03":
                    self.notes.append("The JavaScript bundle (%s) is compiled Hermes bytecode and was not read." % bundle)
                else:
                    self.web_files = [bundle]
