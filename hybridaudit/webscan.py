"""Read the web code shipped inside the app: start page, scripts, source maps, plugin lists."""

import json
import posixpath
import re
from html.parser import HTMLParser

TEXT_LIMIT = 24 * 1024 * 1024
TOTAL_LIMIT = 300 * 1024 * 1024
MAX_ITEMS = 40

SECRETS = [
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Stripe secret key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{10,}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[0-9A-Za-z_]{20,}\b")),
    ("JSON Web Token", re.compile(r"\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,}\b")),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----")),
    ("SendGrid key", re.compile(r"\bSG\.[\w-]{16,}\.[\w-]{16,}\b")),
    ("Mapbox secret token", re.compile(r"\bsk\.eyJ[\w-]{20,}\.[\w-]{10,}\b")),
]
_NAMED = re.compile(r"[\"']?\b(\w*(?:secret|passw(?:or)?d|api_?key|client_?secret|private_?key|access_?token|auth_?token)\w*)"
                    r"[\"']?\s*[:=]\s*[\"']([^\"'\s\\<>{}]{12,160})[\"']", re.I)
_PLACEHOLDER = re.compile(r"x{4,}|\*{3,}|example|changeme|placeholder|your[_-]|^\$|undefined|required|invalid|"
                          r"password|^https?:|^[a-z]+([._-][a-z]+)+$", re.I)
_NOCHECK = re.compile(r"setServerTrustMode\s*\(\s*[\"']nocheck[\"']")
_STORAGE = re.compile(r"(?:local|session)Storage\.setItem\(\s*[\"']([^\"']{0,60}(?:token|jwt|passw|secret|session|credential)"
                      r"[^\"']{0,40})[\"']", re.I)
_HTTP = re.compile(r"[\"'`]http://([A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,})(?::\d+)?[/\"'`?]")
_HTTP_NOISE = re.compile(r"(^|\.)(w3\.org|xmlsoft\.org|apache\.org|mozilla\.org|example\.(com|org|net)|localhost|"
                         r"schemas\.[a-z.]+|purl\.org|ns\.adobe\.com|xml\.org|ietf\.org|whatwg\.org|json-schema\.org|"
                         r"opensource\.org|creativecommons\.org|github\.com|momentjs\.com|jquery\.com|reactjs\.org|"
                         r"fb\.me|angular\.io|angularjs\.org|ionicframework\.com|cordova\.io|npmjs\.(com|org)|"
                         r"stackoverflow\.com|unicode\.org|iana\.org|openid\.net|xmlns\.com|sizzlejs\.com|"
                         r"tempuri\.org|gnu\.org|json\.org|facebook\.com|goo\.gl|bit\.ly|feross\.org|mths\.be|"
                         r"dojotoolkit\.org|underscorejs\.org|lodash\.com|videojs\.com|inkscape\.org|sodipodi\.[a-z.]+)$", re.I)
_CORDOVA_VERSION = re.compile(r"PLATFORM_VERSION_BUILD_LABEL\s*=\s*[\"']([0-9][\w.\-]*)[\"']")
_CORDOVA_PLATFORM = re.compile(r"\bid\s*:\s*[\"'](android|ios|windows|browser|electron)[\"']")
_METADATA = re.compile(r"module\.exports\.metadata\s*=\s*(?://[^\n]*\n\s*)?(\{.*?\})\s*;?", re.S)


def mask(value):
    return value if len(value) <= 12 else "%s...%s (%d characters)" % (value[:6], value[-4:], len(value))


class _Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.csp, self.scripts, self.inline = [], [], 0
        self._in_script = False

    def handle_starttag(self, tag, attrs):
        attrs = {k.lower(): (v or "") for k, v in attrs}
        if tag == "meta" and attrs.get("http-equiv", "").lower() == "content-security-policy":
            self.csp.append(attrs.get("content", ""))
        elif tag == "script":
            if attrs.get("src"):
                self.scripts.append(attrs["src"].strip())
            else:
                self._in_script = True

    def handle_data(self, data):
        if self._in_script and data.strip():
            self.inline += 1
            self._in_script = False

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False


def _looks_secret(name, value):
    if _PLACEHOLDER.search(value):
        return False
    digits, letters = sum(c.isdigit() for c in value), sum(c.isalpha() for c in value)
    if digits and letters and len(value) >= 12:
        return True
    return len(value) >= 24 and value.lower() != value and value.upper() != value


class WebScan:
    def __init__(self, app):
        self.root = app.web_root
        self.page = self.page_name = None
        self.secrets, self.nocheck, self.storage_keys = [], [], {}
        self.http_hosts, self.maps = {}, []
        self.cordova_version = self.cordova_platform = None
        self.plugins = {}                      # name -> version (or "")
        self.files_read = self.bytes_read = 0
        self.skipped = []
        seen_secret = set()
        index = posixpath.join(self.root, "index.html") if self.root else None
        if self.root == "":
            index = "index.html"
        if index and index in app.store.sizes:
            parser = _Page()
            try:
                parser.feed(app.text(index, 4 * 1024 * 1024))
                self.page, self.page_name = parser, index
            except Exception:
                self.skipped.append(index + " (could not be parsed)")

        # Capacitor keeps its plugin list beside the web folder, not in it.
        for name in app.names:
            if name.endswith("capacitor.plugins.json") and name not in app.web_files and app.size(name) < 1048576:
                self._capacitor_plugins(app.text(name))
        for _, config in app.capacitor_configs:
            for cls in config.get("packageClassList") or []:
                if isinstance(cls, str):
                    self.plugins.setdefault(cls, "")

        for name in app.web_files:
            lower = name.lower()
            short = name
            if lower.endswith(".map"):
                size = app.size(name)
                head = app.read(name, 200000) if size else b""
                if b'"sources"' in head or b'"mappings"' in head:
                    self.maps.append((short, b'"sourcesContent"' in app.read(name, min(size, TEXT_LIMIT))))
                continue
            if not lower.endswith((".js", ".mjs", ".html", ".htm", ".json", ".bundle", ".jsbundle", ".xml", ".txt", ".env")) \
                    and posixpath.basename(lower) not in (".env",):
                continue
            size = app.size(name)
            if size > TEXT_LIMIT or self.bytes_read + size > TOTAL_LIMIT:
                self.skipped.append("%s (%d MB)" % (short, size // 1048576))
                continue
            text = app.text(name)
            self.files_read += 1
            self.bytes_read += size
            base = posixpath.basename(lower)
            if base == "cordova.js":
                found = _CORDOVA_VERSION.search(text)
                self.cordova_version = found.group(1) if found else None
                found = _CORDOVA_PLATFORM.search(text)
                self.cordova_platform = found.group(1) if found else None
                continue
            if base == "cordova_plugins.js":
                self._cordova_plugins(text)
                continue
            if base == "capacitor.plugins.json":
                self._capacitor_plugins(text)
                continue
            for label, pattern in SECRETS:
                for found in pattern.finditer(text):
                    key = (label, found.group(0))
                    if key not in seen_secret and len(self.secrets) < MAX_ITEMS:
                        seen_secret.add(key)
                        self.secrets.append((label, mask(found.group(0)), short))
            for found in _NAMED.finditer(text):
                name_, value = found.group(1), found.group(2)
                key = ("named", value)
                if key not in seen_secret and _looks_secret(name_, value) and len(self.secrets) < MAX_ITEMS:
                    seen_secret.add(key)
                    self.secrets.append(("%s" % name_, mask(value), short))
            if _NOCHECK.search(text):
                self.nocheck.append(short)
            for found in _STORAGE.finditer(text):
                self.storage_keys.setdefault(found.group(1), short)
            if lower.endswith((".js", ".mjs", ".bundle", ".jsbundle", ".html")):
                for found in _HTTP.finditer(text):
                    host = found.group(1).lower()
                    # "www." hosts in bundled code are nearly always links and XML namespaces, not servers called
                    if not host.startswith("www.") and not _HTTP_NOISE.search(host):
                        self.http_hosts.setdefault(host, short)

    def _cordova_plugins(self, text):
        found = _METADATA.search(text)
        if found:
            try:
                value = json.loads(found.group(1))
                if isinstance(value, dict):
                    self.plugins.update({str(k): str(v) for k, v in value.items()})
                    return
            except ValueError:
                pass
            for name, version in re.findall(r"[\"']([\w@./-]+)[\"']\s*:\s*[\"']([\w.\-+]+)[\"']", found.group(1)):
                self.plugins[name] = version
        for name in re.findall(r"[\"']pluginId[\"']\s*:\s*[\"']([\w@./-]+)[\"']", text):
            self.plugins.setdefault(name, "")

    def _capacitor_plugins(self, text):
        try:
            value = json.loads(text)
        except ValueError:
            return
        for item in value if isinstance(value, list) else []:
            if isinstance(item, dict) and item.get("pkg"):
                self.plugins.setdefault(str(item["pkg"]), "")
