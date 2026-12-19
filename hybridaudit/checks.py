"""Turn what was read into findings. Every finding names the file and the setting it came from."""

import os
import re

SEVERITIES = ["critical", "high", "medium", "low", "info"]

CATALOG = {
    "HYB-01": ("high", "Pages from other hosts can reach the native bridge",
               "The app lets its WebView navigate to hosts it does not control, or to pages loaded over plain HTTP. "
               "A page loaded there runs inside the app and can call every installed plugin: files, camera, storage, "
               "the device itself. One injected link or a network attacker is enough.",
               "List only the hosts the app must open inside its own WebView, with https. Open everything else in "
               "the system browser."),
    "HYB-02": ("high", "The app loads its pages from a server at start",
               "The start page comes from the network instead of the files in the package. This is the development "
               "(live reload) setup. Whoever controls that address, or the network path to it, controls the whole app "
               "and its plugins.",
               "Ship the web files inside the package and remove the server address from the release configuration."),
    "HYB-03": ("low", "The network allowlist is open to every host",
               "The app declares that its web code may talk to any server. A script injection is then free to send "
               "data anywhere.",
               "Name the hosts the app talks to, and add a Content-Security-Policy with the same list."),
    "HYB-04": ("medium", "WebView debugging is switched on in this build",
               "Anyone with the device and a cable (or another debugging route) can open the app's pages in browser "
               "developer tools, read storage and tokens, and run script inside the app.",
               "Leave the debugging setting off in release builds; both frameworks switch it on by themselves in "
               "debug builds."),
    "HYB-05": ("high", "The Android package is a debuggable build",
               "A debuggable app lets anyone with the device attach a debugger and run code as the app, which opens "
               "its private files.",
               "Publish a release build. Check the build type in the pipeline that produced this file."),
    "HYB-06": ("medium", "Unencrypted traffic is allowed",
               "The app is allowed to load pages or call servers over plain HTTP. Anyone on the same network can read "
               "and change that traffic, and for a WebView that means changing the code the app runs.",
               "Use https everywhere and remove the exception. If one old host needs HTTP, limit the exception to "
               "that host."),
    "HYB-07": ("medium", "Certificates installed by the user are trusted",
               "The network security configuration trusts certificate authorities the device user (or device "
               "management, or malware with the right access) has installed. Traffic can then be read by a proxy "
               "without any warning.",
               "Trust only system authorities in release builds. Keep user certificates inside <debug-overrides>."),
    "HYB-08": ("medium", "Pages run from file:// addresses",
               "Pages served from file:// share one origin with every local file. A script injection can read other "
               "local files, and the browser protections that depend on a real origin do not apply.",
               "Use the framework's default https://localhost scheme (cordova-android 10 or newer; remove "
               "AndroidInsecureFileModeEnabled)."),
    "HYB-09": ("medium", "The start page has no Content-Security-Policy",
               "In a hybrid app a script injection is worse than in a browser: the injected script can call native "
               "plugins. Without a policy nothing limits where script may come from or where data may go.",
               "Add a Content-Security-Policy meta tag to index.html that allows script only from the app itself and "
               "connections only to the hosts the app uses."),
    "HYB-10": ("low", "The Content-Security-Policy allows too much",
               "The policy exists but permits inline script, eval or any host, so it would not stop an injected "
               "script.",
               "Remove 'unsafe-inline' and 'unsafe-eval' from script sources and replace wildcards with the real "
               "hosts."),
    "HYB-11": ("medium", "The start page loads script from other hosts",
               "Script fetched from another server at run time runs with the same access to plugins as the app's own "
               "code. If that server or the connection is tampered with, so is the app.",
               "Ship the script inside the package."),
    "HYB-12": ("high", "Certificate checking is switched off in the app code",
               "The native HTTP plugin is told to accept any certificate. Anyone on the network path can read and "
               "change the app's traffic.",
               "Remove the 'nocheck' mode. Use the default checking, or pinning if the threat model asks for it."),
    "HYB-13": ("medium", "Values that look like secrets are shipped in the app",
               "Everything in the package can be read by anyone who downloads the app. A real server-side secret in "
               "here must be treated as public.",
               "Check each value. Keys meant for clients (and restricted to this app) are fine; anything else should "
               "be revoked and moved to the server."),
    "HYB-14": ("low", "Source maps are shipped in the app",
               "Source maps give back the original, readable source code with comments and file names.",
               "Leave .map files out of release builds."),
    "HYB-15": ("low", "Session values are kept in WebView storage",
               "Tokens kept in localStorage sit in plain files in the app's data folder and are readable by any "
               "script that runs in the WebView.",
               "Keep long-lived tokens in the platform's secure storage (Keychain or Keystore) through a plugin."),
    "HYB-16": ("low", "App data may be included in backups",
               "The app does not opt out of backups. Depending on the Android version, its private files (which "
               "include WebView storage) can be copied off the device.",
               "Set android:allowBackup=\"false\", or define backup rules that leave out session data."),
    "HYB-17": ("medium", "The iOS package is a development build",
               "The signing profile allows a debugger to attach (get-task-allow). That is normal for development "
               "builds and should not be the build that is tested as the release or handed to users.",
               "Test and ship the distribution build."),
    "HYB-18": ("low", "The app may ask the system to open any address",
               "Any link, including custom schemes of other apps, can be handed to the system from web code.",
               "List the schemes the app really needs (https, tel, mailto)."),
    "HYB-19": ("low", "Bridge calls are logged in release builds",
               "Capacitor is set to log in production. Plugin calls and their arguments, which can include personal "
               "data and tokens, go to the device log.",
               "Set loggingBehavior to 'debug' or 'none'."),
    "HYB-20": ("medium", "The Windows package is a debug build",
               "The package depends on debug versions of the runtime libraries. Debug builds keep checks and logging "
               "that release builds drop, and are not what users receive.",
               "Test and ship the release build."),
    "INFO-04": ("info", "Capabilities the Windows package asks for",
                "Capabilities that widen what the app, and any script running in it, can reach on the machine.",
                "Confirm each one is needed."),
    "INFO-01": ("info", "Ways into the app from outside",
                "Custom address schemes and web links that open the app. In a hybrid app the address usually reaches "
                "JavaScript, so each one is input to test.",
                "Check how each one is handled: which page it opens and whether any part of it is written into the "
                "page."),
    "INFO-02": ("info", "Plugins that deserve a look",
                "These installed plugins give web code a capability that matters for security.",
                "Check how the app uses each one."),
    "INFO-03": ("info", "Hosts named in the app",
                "Hosts the configuration lets the WebView open, and hosts addressed over plain HTTP in the web code.",
                "Confirm each host belongs to the application and is in scope."),
}

PLUGIN_NOTES = [
    (r"inappbrowser|@capacitor/browser|^(CAP)?BrowserPlugin$", "opens pages in a second WebView; check which addresses can reach it and "
                                         "whether script is injected into them"),
    (r"cordova-plugin-file$|@capacitor/filesystem|^(CAP)?FilesystemPlugin$", "file access from JavaScript; check which paths web code can read or write"),
    (r"file-transfer", "deprecated plugin; check upload and download targets"),
    (r"advanced-http|@capacitor-community/http", "native HTTP outside the WebView; check the certificate mode and "
                                                 "note that these requests skip the page's CSP and CORS"),
    (r"code-push|hot-code-push|capacitor-updater|live-updates|cordova-plugin-ionic$",
     "the web code can be replaced after installation; check where updates come from and how they are verified"),
    (r"sqlite", "local database; check whether it is encrypted and where the key comes from"),
    (r"customurlscheme|deeplinks|branch|@capacitor/app$", "links from outside reach JavaScript; test each handler"),
    (r"fingerprint|biometric|touch-id|faceid", "biometric check; make sure the result unlocks a stored secret and is not "
                                               "just a true/false answer to JavaScript"),
    (r"cordova-plugin-whitelist", "only needed by old cordova-android (before 10); the platform is likely out of date"),
    (r"webview-debug|cordova-plugin-console", "debugging aid left in the build"),
    (r"background-fetch|background-mode", "code keeps running in the background; check what it sends"),
    (r"clipboard", "clipboard access from JavaScript"),
]


def _bool(value):
    return str(value).strip().lower() in ("true", "1", "yes")


# Public suffixes: names under which anyone can register a domain. A wildcard directly in front of one ("*.com",
# "*.co.uk") matches hosts owned by anybody. Not the full Public Suffix List; any "*.<single label>" counts as well.
PUBLIC_SUFFIXES = frozenset("""
com net org edu gov mil int info biz name pro mobi asia tel travel jobs museum aero coop cat post xxx
io dev app co ai me tv cc ws xyz online site website store shop tech cloud live life world today news blog page
link click top club fun space digital email agency network systems solutions services company global one
host web art design studio media social team zone center group plus run wiki
co.uk org.uk me.uk ltd.uk plc.uk net.uk ac.uk gov.uk nhs.uk sch.uk
com.au net.au org.au edu.au gov.au id.au asn.au
co.nz net.nz org.nz govt.nz ac.nz
co.za org.za gov.za ac.za net.za web.za
co.jp ne.jp or.jp ac.jp go.jp ad.jp ed.jp gr.jp lg.jp
com.br net.br org.br gov.br edu.br
com.cn net.cn org.cn gov.cn edu.cn ac.cn
com.hk net.hk org.hk gov.hk edu.hk
com.tw net.tw org.tw gov.tw edu.tw idv.tw
com.sg net.sg org.sg gov.sg edu.sg
com.my net.my org.my gov.my edu.my
co.in net.in org.in gov.in ac.in edu.in firm.in gen.in ind.in
co.kr ne.kr or.kr go.kr ac.kr re.kr
co.id or.id ac.id go.id web.id
com.mx net.mx org.mx gob.mx edu.mx
com.ar net.ar org.ar gob.ar edu.ar
com.tr net.tr org.tr gov.tr edu.tr
com.ua net.ua org.ua gov.ua edu.ua
com.pl net.pl org.pl
co.il org.il ac.il gov.il
com.sa net.sa org.sa gov.sa edu.sa
com.eg com.ng com.pk com.ph com.vn com.co com.pe com.ve com.ec com.uy com.bo com.py com.gt com.do
co.th in.th ac.th go.th co.ke co.tz co.ug co.zw co.at or.at co.hu
github.io gitlab.io netlify.app vercel.app herokuapp.com pages.dev workers.dev web.app firebaseapp.com
appspot.com azurewebsites.net cloudfront.net amazonaws.com s3.amazonaws.com blogspot.com
""".split())


def _load_private_suffixes():
    """The PRIVATE DOMAINS section of the Public Suffix List: shared hosting where anybody can get a subdomain
    (r2.dev, fly.dev, onrender.com ...). Returns the rules, the wildcard rules, the exceptions and every domain that
    has such a rule beneath it (railway.app, above up.railway.app)."""
    rules, wild, exceptions, parents = set(), set(), set(), set()
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "public_suffix_private.dat")
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except OSError:
        lines = []
    for line in lines:
        line = line.strip().lower()
        if not line or line.startswith("//"):
            continue
        if line.startswith("!"):
            exceptions.add(line[1:])
            continue
        if line.startswith("*."):
            line = line[2:]
            wild.add(line)
        else:
            rules.add(line)
        labels = line.split(".")
        for i in range(1, len(labels) - 1):
            parents.add(".".join(labels[i:]))
    return frozenset(rules), frozenset(wild), frozenset(exceptions), frozenset(parents)


PRIVATE_SUFFIXES, PRIVATE_WILDCARDS, PRIVATE_EXCEPTIONS, PRIVATE_PARENTS = _load_private_suffixes()


def _public_suffix(name):
    """True when anybody can register or be given a host directly under name."""
    if "." not in name or name in PUBLIC_SUFFIXES or name in PRIVATE_SUFFIXES:
        return True
    if name in PRIVATE_EXCEPTIONS:
        return False
    if name.split(".", 1)[1] in PRIVATE_WILDCARDS:
        return True
    # Cordova and Capacitor wildcards cover several labels, so *.railway.app also matches *.up.railway.app
    return name in PRIVATE_PARENTS


def _any_host(pattern):
    value = pattern.strip()
    if value in ("*", "*://*", "*://*/*"):
        return True
    host = re.sub(r"^[a-z*]+://", "", value, flags=re.I).split("/", 1)[0]
    host = re.sub(r":(\d+|\*)$", "", host.rsplit("@", 1)[-1]).lower().rstrip(".")
    if host in ("*", "*.*"):
        return True
    if host.startswith("*."):
        rest = host[2:]
        # a wildcard in front of a public suffix, or of a single label (a top-level domain), matches anybody's host
        return "*" in rest or _public_suffix(rest)
    return False


def _version_tuple(text):
    return tuple(int(n) for n in re.findall(r"\d+", text or "")[:3])


class Report:
    def __init__(self):
        self.items, self.facts, self.not_checked = {}, [], []

    def add(self, fid, where, detail):
        entry = "%s: %s" % (where, detail) if where else detail
        bucket = self.items.setdefault(fid, [])
        if entry not in bucket:
            bucket.append(entry)

    def findings(self):
        out = []
        for fid, items in self.items.items():
            severity, title, why, fix = CATALOG[fid]
            out.append({"id": fid, "severity": severity, "title": title, "why": why, "fix": fix, "items": items})
        return sorted(out, key=lambda f: (SEVERITIES.index(f["severity"]), f["id"]))


def _cordova(app, web, report):
    # Capacitor ships a stock config.xml for Cordova plugins; its allowlist entries are not enforced there.
    if not app.cordova_configs:
        return
    if app.framework == "Capacitor":
        report.not_checked.append("The allowlist in %s was not checked: %s shows this is a Capacitor app, where "
                                  "Cordova's config.xml is not enforced." % (app.cordova_configs[0][0], app.capacitor_marker))
        return
    # Every copy is checked: a package may carry a clean decoy beside the file the platform really reads.
    for where, root in app.cordova_configs:
        _cordova_config(app, root, where, report)
    version = _version_tuple(web.cordova_version)
    platform = web.cordova_platform or (app.platform if app.platform in ("android", "ios", "windows") else "")
    if version and platform == "android" and version < (10,):
        report.add("HYB-08", "cordova.js", "cordova-android %s serves the app from file:// (10.0 and newer use "
                                           "https://localhost)" % web.cordova_version)


def _cordova_config(app, root, where, report):
    if app.platform == "windows":
        # Windows enforces the content rules in AppxManifest.xml, which Cordova writes from config.xml and where it
        # drops entries Windows does not accept. The manifest is checked instead.
        for element in root.iter("content"):
            src = element.get("src", "")
            if re.match(r"https?://", src, re.I):
                report.add("HYB-02", where, '<content src="%s">' % src)
        return
    allowed = []
    for element in root.iter("allow-navigation"):
        href = element.get("href", "")
        if _any_host(href):
            report.add("HYB-01", where, '<allow-navigation href="%s"> lets the WebView open any host' % href)
        elif href.lower().startswith("http://"):
            report.add("HYB-01", where, '<allow-navigation href="%s"> gives a plain-HTTP page the bridge' % href)
        elif re.match(r"(https?|\*)://", href, re.I):
            allowed.append(href)
    for element in root.iter("access"):
        if _any_host(element.get("origin", "")):
            report.add("HYB-03", where, '<access origin="%s">' % element.get("origin"))
    for element in root.iter("allow-intent"):
        if element.get("href", "").strip() in ("*", "*:*", "*://*", "*://*/*"):
            report.add("HYB-18", where, '<allow-intent href="%s">' % element.get("href"))
    for element in root.iter("content"):
        src = element.get("src", "")
        if re.match(r"https?://", src, re.I) and not re.match(r"https?://(localhost|127\.0\.0\.1)([:/]|$)", src, re.I):
            report.add("HYB-02", where, '<content src="%s">' % src)
            if src.lower().startswith("http://"):
                report.add("HYB-06", where, "start page is loaded over plain HTTP (%s)" % src)
    prefs = {}
    for element in root.iter("preference"):
        prefs[element.get("name", "").lower()] = element.get("value", "")
    if _bool(prefs.get("androidinsecurefilemodeenabled", "")) and app.platform not in ("ios", "windows"):
        report.add("HYB-08", where, 'preference AndroidInsecureFileModeEnabled is "true"')
    if _bool(prefs.get("inspectablewebview", "")):
        report.add("HYB-04", where, 'preference InspectableWebview is "true"')
    if prefs.get("scheme", "").lower() == "http" and app.platform not in ("ios", "windows"):
        report.add("HYB-06", where, 'preference scheme is "http": the app\'s own pages are served as http://%s'
                   % (prefs.get("hostname") or "localhost"))
    for href in allowed:
        report.add("INFO-03", where, "WebView may open %s" % href)


def _capacitor(app, report):
    # Every copy is checked: a package may carry a clean decoy beside the file the platform really reads.
    for where, config in app.capacitor_configs:
        _capacitor_config(app, config, where, report)


def _capacitor_config(app, config, where, report):
    server = config.get("server") if isinstance(config.get("server"), dict) else {}
    sides = [("android", config.get("android"))] if app.platform == "android" else \
        [("ios", config.get("ios"))] if app.platform == "ios" else [("android", config.get("android")), ("ios", config.get("ios"))]
    sides = [(name, value if isinstance(value, dict) else {}) for name, value in sides]
    url = server.get("url")
    if isinstance(url, str) and url:
        report.add("HYB-02", where, 'server.url is "%s"' % url)
        if url.lower().startswith("http://"):
            report.add("HYB-06", where, "start page is loaded over plain HTTP (%s)" % url)
    if server.get("cleartext") is True:
        report.add("HYB-06", where, "server.cleartext is true")
    if str(server.get("androidScheme", "")).lower() == "http" and app.platform != "ios":
        report.add("HYB-06", where, 'server.androidScheme is "http": the app\'s own pages are served over http://')
    for entry in server.get("allowNavigation") or []:
        if not isinstance(entry, str):
            continue
        if _any_host(entry):
            report.add("HYB-01", where, 'server.allowNavigation contains "%s" (any host)' % entry)
        else:
            report.add("INFO-03", where, "WebView may open %s" % entry)
    logging = config.get("loggingBehavior")
    for name, side in sides:
        if side.get("webContentsDebuggingEnabled") is True:
            report.add("HYB-04", where, "%s.webContentsDebuggingEnabled is true" % name)
        if name == "android" and side.get("allowMixedContent") is True:
            report.add("HYB-06", where, "android.allowMixedContent is true")
        if (side.get("loggingBehavior") or logging) == "production":
            report.add("HYB-19", where, 'loggingBehavior is "production"')
    plugins = config.get("plugins") if isinstance(config.get("plugins"), dict) else {}
    for name in ("CapacitorHttp", "CapacitorCookies"):
        if isinstance(plugins.get(name), dict) and plugins[name].get("enabled") is True:
            report.add("INFO-02", where, "%s is enabled: requests made by web code go through native code and skip "
                                         "the WebView's CORS rules" % name)


def _android(app, report):
    manifest, where = app.manifest, app.manifest_name
    if manifest is None:
        return
    application = manifest.find("application")
    sdk = manifest.find("uses-sdk")
    target = sdk.get("android:targetSdkVersion", "") if sdk is not None else ""
    report.facts.append(("Package", manifest.get("package", "?")))
    if manifest.get("android:versionName"):
        report.facts.append(("Version", manifest.get("android:versionName")))
    if sdk is not None and (sdk.get("android:minSdkVersion") or target):
        report.facts.append(("Android SDK", "minimum %s, target %s" % (sdk.get("android:minSdkVersion", "?"), target or "?")))
    if application is None:
        return
    if _bool(application.get("android:debuggable", "")):
        report.add("HYB-05", where, 'android:debuggable="true"')
    cleartext = application.get("android:usesCleartextTraffic", "")
    if _bool(cleartext):
        report.add("HYB-06", where, 'android:usesCleartextTraffic="true"')
    backup = application.get("android:allowBackup")
    if backup is None:
        report.add("HYB-16", where, "android:allowBackup is not set (the default is to allow)")
    elif _bool(backup):
        report.add("HYB-16", where, 'android:allowBackup="true"')
    elif backup.startswith("@"):
        report.not_checked.append("android:allowBackup points to a resource value that was not resolved.")
    for name, root in app.network_configs:
        for section in list(root):
            if section.tag == "debug-overrides":
                continue
            label = "<%s>" % section.tag
            if section.tag == "domain-config":
                domains = [d.text.strip() for d in section.iter("domain") if d.text]
                label = "<domain-config> for %s" % (", ".join(domains[:4]) or "?")
            if _bool(section.get("cleartextTrafficPermitted", "")) and section.tag == "base-config":
                report.add("HYB-06", name, "%s cleartextTrafficPermitted=\"true\"" % label)
            elif _bool(section.get("cleartextTrafficPermitted", "")):
                report.add("INFO-03", name, "plain HTTP is allowed: %s" % label)
            for cert in section.iter("certificates"):
                if cert.get("src") == "user":
                    report.add("HYB-07", name, "%s trusts user-installed certificates" % label)
    links = {}
    for kind in ("activity", "activity-alias"):
        for component in application.iter(kind):
            for flt in component.iter("intent-filter"):
                actions = {a.get("android:name", "") for a in flt.iter("action")}
                if "android.intent.action.VIEW" not in actions:
                    continue
                datas = list(flt.iter("data"))
                schemes = sorted({d.get("android:scheme") for d in datas if d.get("android:scheme")})
                hosts = sorted({d.get("android:host") for d in datas if d.get("android:host")})
                for scheme in schemes:
                    target_ = "%s://%s" % (scheme, hosts[0] if hosts else "") + (" (+%d hosts)" % (len(hosts) - 1) if len(hosts) > 1 else "")
                    links.setdefault(target_, []).append(component.get("android:name", "?"))
    for target_, components in links.items():      # icon aliases repeat the same links: one line per link
        more = " (+%d more entry points)" % (len(components) - 1) if len(components) > 1 else ""
        report.add("INFO-01", where, "%s opens %s%s" % (target_, components[0], more))


def _ios(app, report):
    plist = app.plist
    if plist is None:
        return
    where = app.plist_name
    report.facts.append(("Bundle", str(plist.get("CFBundleIdentifier", "?"))))
    if plist.get("CFBundleShortVersionString"):
        report.facts.append(("Version", str(plist.get("CFBundleShortVersionString"))))
    if plist.get("MinimumOSVersion"):
        report.facts.append(("Minimum iOS", str(plist.get("MinimumOSVersion"))))
    ats = plist.get("NSAppTransportSecurity") if isinstance(plist.get("NSAppTransportSecurity"), dict) else {}
    if ats.get("NSAllowsArbitraryLoads") is True:
        report.add("HYB-06", where, "NSAppTransportSecurity: NSAllowsArbitraryLoads is true")
    if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
        report.add("HYB-06", where, "NSAppTransportSecurity: NSAllowsArbitraryLoadsInWebContent is true")
    domains = ats.get("NSExceptionDomains") if isinstance(ats.get("NSExceptionDomains"), dict) else {}
    for domain, rules in domains.items():
        if isinstance(rules, dict) and rules.get("NSExceptionAllowsInsecureHTTPLoads") is True and domain != "localhost":
            report.add("INFO-03", where, "plain HTTP is allowed for %s" % domain)
    for entry in plist.get("CFBundleURLTypes") or []:
        for scheme in (entry.get("CFBundleURLSchemes") or []) if isinstance(entry, dict) else []:
            report.add("INFO-01", where, "%s:// opens the app" % scheme)
    for domain in plist.get("WKAppBoundDomains") or []:
        report.add("INFO-03", where, "app-bound domain %s" % domain)
    if app.provision is not None:
        entitlements = app.provision.get("Entitlements") if isinstance(app.provision.get("Entitlements"), dict) else {}
        if entitlements.get("get-task-allow") is True:
            report.add("HYB-17", "embedded.mobileprovision", "get-task-allow is true")
        if app.provision.get("ProvisionedDevices"):
            report.facts.append(("Signing", "development or ad hoc profile (%d devices)" % len(app.provision["ProvisionedDevices"])))


WINDOWS_CAPABILITIES = {
    "runFullTrust": "runs outside the app sandbox with the user's full rights",
    "broadFileSystemAccess": "can read and write every file the user can",
    "allowElevation": "may ask to run as administrator",
    "unvirtualizedResources": "writes to the real registry and file system, not a private copy",
    "packageManagement": "can install and remove other packages",
    "privateNetworkClientServer": "can connect to, and accept connections from, the local network",
    "internetClientServer": "can accept incoming connections from the internet",
    "enterpriseAuthentication": "can use the signed-in Windows domain credentials",
    "sharedUserCertificates": "can use the user's certificates and smart cards",
    "documentsLibrary": "can read the user's Documents folder",
    "removableStorage": "can read removable drives",
    "inputInjectionBrokered": "can send keyboard and mouse input to other apps",
    "appDiagnostics": "can read diagnostic information about other apps",
}


def _windows(app, report):
    root = app.appx
    if root is None:
        return
    where = app.appx_name
    identity = root.find("Identity")
    if identity is not None:
        report.facts.append(("Package", identity.get("Name", "?")))
        report.facts.append(("Version", identity.get("Version", "?")))
        if identity.get("Publisher"):
            report.facts.append(("Publisher", identity.get("Publisher")))
    family = root.find("Dependencies/TargetDeviceFamily")
    if family is not None:
        report.facts.append(("Windows", "%s, minimum %s" % (family.get("Name", "?"), family.get("MinVersion", "?"))))
    if app.platform == "windows" and app.kind == "archive":
        report.facts.append(("Signature", "present" if app.signed else "none (the package is not signed)"))
    for dependency in root.iter("PackageDependency"):
        if re.search(r"\.Debug(\.|$)", dependency.get("Name", ""), re.I):
            report.add("HYB-20", where, "depends on %s" % dependency.get("Name"))
    for application in root.iter("Application"):
        start = application.get("StartPage", "")
        if start:
            report.facts.append(("Start page", start))
            if re.match(r"https?://", start, re.I):
                report.add("HYB-02", where, 'StartPage="%s"' % start)
                if start.lower().startswith("http://"):
                    report.add("HYB-06", where, "start page is loaded over plain HTTP (%s)" % start)
        for rule in application.iter("Rule"):
            match, access = rule.get("Match", ""), rule.get("WindowsRuntimeAccess", "none")
            if rule.get("Type", "include") != "include" or match.lower().startswith("ms-appx"):
                continue
            if access.lower() == "none":
                report.add("INFO-03", where, "WebView may open %s" % match)
            elif match.lower().startswith("http://"):
                report.add("HYB-01", where, 'content rule "%s" gives a plain-HTTP page Windows Runtime access (%s)' % (match, access))
            elif _any_host(match):
                report.add("HYB-01", where, 'content rule "%s" gives pages on any host Windows Runtime access (%s)' % (match, access))
            else:
                report.add("INFO-03", where, "pages on %s may call the Windows Runtime (%s)" % (match, access))
    for element in root.iter():
        if element.tag in ("Capability", "DeviceCapability"):
            name = element.get("Name", "")
            if name in WINDOWS_CAPABILITIES:
                report.add("INFO-04", where, "%s: %s" % (name, WINDOWS_CAPABILITIES[name]))
            elif element.tag == "DeviceCapability" and name:
                report.add("INFO-04", where, "%s (device)" % name)
        elif element.tag == "Protocol" and element.get("Name"):
            report.add("INFO-01", where, "%s:// opens the app" % element.get("Name"))
        elif element.tag == "FileType" and element.text:
            report.add("INFO-01", where, "files ending %s open the app" % element.text.strip())
        elif element.tag == "AppService" and element.get("Name"):
            report.add("INFO-01", where, "app service %s can be called by other apps" % element.get("Name"))
        elif element.tag == "ExecutionAlias" and element.get("Alias"):
            report.add("INFO-01", where, "command %s starts the app" % element.get("Alias"))


def _web(app, web, report):
    page = web.page
    if page is not None:
        where = web.page_name
        if not page.csp:
            report.add("HYB-09", where, "no <meta http-equiv=\"Content-Security-Policy\">")
        for policy in page.csp:
            directives = {}
            for part in policy.split(";"):
                words = part.split()
                if words:
                    directives[words[0].lower()] = [w.lower() for w in words[1:]]
            script = directives.get("script-src", directives.get("default-src"))
            if script is None:
                report.add("HYB-10", where, "the policy has no script-src or default-src")
                continue
            for word, meaning in (("'unsafe-inline'", "inline script"), ("'unsafe-eval'", "eval")):
                if word in script:
                    report.add("HYB-10", where, "script sources allow %s (%s)" % (meaning, word))
            wide = [w for w in script if w in ("*", "http:", "https:", "http://*", "https://*")]
            if wide:
                report.add("HYB-10", where, "script may load from any host (%s)" % " ".join(wide))
            connect = directives.get("connect-src", directives.get("default-src", []))
            if "*" in connect:
                report.add("HYB-10", where, "connections may go to any host (connect-src *)")
        for src in page.scripts:
            if re.match(r"(https?:)?//", src, re.I):
                report.add("HYB-11", where, "<script src=\"%s\">" % src)
                if src.lower().startswith("http://"):
                    report.add("HYB-06", where, "script is loaded over plain HTTP (%s)" % src)
    elif app.framework and app.web_root is None:
        report.not_checked.append(
            "The web code was not found, so it was not read: the web code checks (HYB-09 to HYB-15) were not done. "
            + ("Set webDir in capacitor.config.json, or build the web code first. " if app.kind == "folder" else "")
            + "Scanning the built app (APK or IPA) reads the web code shipped inside it.")
    elif app.framework:
        report.not_checked.append("No start page (index.html) was found, so the Content-Security-Policy was not checked.")
    for name in web.nocheck:
        report.add("HYB-12", name, "setServerTrustMode('nocheck')")
    for label, value, name in web.secrets:
        report.add("HYB-13", name, "%s: %s" % (label, value))
    if web.maps:
        with_source = sum(1 for _, full in web.maps if full)
        report.add("HYB-14", web.root or ".", "%d source map file(s), %d with the full original source (for example %s)"
                   % (len(web.maps), with_source, web.maps[0][0]))
    for key, name in sorted(web.storage_keys.items()):
        report.add("HYB-15", name, 'localStorage or sessionStorage key "%s"' % key)
    for host, name in sorted(web.http_hosts.items())[:40]:
        report.add("INFO-03", name, "http://%s appears in the web code" % host)
    for plugin in sorted(web.plugins):
        for pattern, note in PLUGIN_NOTES:
            if re.search(pattern, plugin, re.I):
                version = web.plugins[plugin]
                report.add("INFO-02", plugin + (" " + version if version else ""), note)
                break


def analyze(app, web):
    report = Report()
    if app.framework:
        version = web.cordova_version if app.framework == "Cordova" else None
        report.facts.append(("Framework", app.framework + (" (%s platform %s)" % (web.cordova_platform or "?", version) if version else "")))
    elif app.other_framework:
        report.facts.append(("Framework", app.other_framework + " (not a WebView app)"))
    _android(app, report)
    _ios(app, report)
    _windows(app, report)
    _cordova(app, web, report)
    _capacitor(app, report)
    _web(app, web, report)
    if app.web_root is not None:
        report.facts.append(("Web code", "%s/ (%d files read, %.1f MB)" % (app.web_root or ".", web.files_read, web.bytes_read / 1048576)))
    if web.plugins:
        report.facts.append(("Plugins", str(len(web.plugins))))
    for label, copies in (("Capacitor config", app.capacitor_configs),
                          ("Cordova config", app.cordova_configs if app.framework != "Capacitor" else [])):
        if len(copies) > 1:
            report.facts.append((label, "%d copies, all checked: %s" % (len(copies), ", ".join(n for n, _ in copies))))
    report.not_checked += list(app.notes)
    if app.framework is None:
        report.not_checked.append(
            ("This app is built with %s, which does not run its screens in a WebView. Only the platform settings%s were "
             "checked." % (app.other_framework, " and the JavaScript bundle" if app.web_files else ""))
            if app.other_framework else
            "No Cordova or Capacitor files were found. Only the platform settings were checked.")
    if web.skipped:
        report.not_checked.append("Files too large to read: %s." % ", ".join(web.skipped[:8]))
    report.not_checked += [
        "Native code (Java, Kotlin, Swift, Objective-C, C#, C++ and plugin code) was not read.",
        "Nothing was run: how the app behaves on a device, and what its servers accept, still needs testing.",
        "A finding here is a setting or a pattern in a file. Confirm it in the running app before reporting it.",
    ]
    return report
