"""Read Android XML files: the compiled (binary) form found inside an APK, and plain text.

Both come back as the same thing: an ``xml.etree.ElementTree.Element`` whose tags have no namespace and whose
Android attributes are named ``android:name``, ``android:exported`` and so on.
"""

import struct
import xml.etree.ElementTree as ET

ANDROID_NS = "http://schemas.android.com/apk/res/android"
MAX_ELEMENTS = 200000

# Attribute names by resource ID, for files whose attribute names were stripped by a shrinker.
ATTR_IDS = {
    0x01010001: "label", 0x01010003: "name", 0x01010006: "permission", 0x0101000f: "debuggable",
    0x01010010: "exported", 0x01010027: "scheme", 0x01010028: "host", 0x01010029: "port", 0x0101002a: "path",
    0x0101002b: "pathPrefix", 0x0101002c: "pathPattern", 0x0101020c: "minSdkVersion", 0x0101021b: "versionCode",
    0x0101021c: "versionName", 0x01010270: "targetSdkVersion", 0x01010280: "allowBackup",
    0x010104ec: "usesCleartextTraffic", 0x010104ee: "autoVerify", 0x01010527: "networkSecurityConfig",
}


class NotXml(ValueError):
    pass


def _pool(data, pos):
    _, hsize, size, count, _, flags, sstart, _ = struct.unpack_from("<HHIIIIII", data, pos)
    if count * 4 > size:
        raise NotXml("string pool is damaged")
    utf8 = flags & 0x100
    offsets = struct.unpack_from("<%dI" % count, data, pos + hsize)
    base, out = pos + sstart, []
    for offset in offsets:
        p = base + offset
        try:
            if utf8:
                p += 2 if data[p] & 0x80 else 1                     # length in characters: not needed
                n = data[p]
                p += 1
                if n & 0x80:
                    n = ((n & 0x7F) << 8) | data[p]
                    p += 1
                out.append(data[p:p + n].decode("utf-8", "replace"))
            else:
                n, = struct.unpack_from("<H", data, p)
                p += 2
                if n & 0x8000:
                    low, = struct.unpack_from("<H", data, p)
                    n = ((n & 0x7FFF) << 16) | low
                    p += 2
                out.append(data[p:p + 2 * n].decode("utf-16-le", "replace"))
        except (IndexError, struct.error):
            out.append("")
    return out


def _value(strings, raw, kind, data):
    if kind == 0x03:
        return strings[data] if data < len(strings) else ""
    if kind == 0x12:
        return "true" if data else "false"
    if kind == 0x10:
        return str(data - (1 << 32) if data & 0x80000000 else data)
    if kind == 0x11:
        return "0x%x" % data
    if kind in (0x01, 0x02):
        return "@0x%08x" % data
    if raw != 0xFFFFFFFF and raw < len(strings):
        return strings[raw]
    return "0x%08x" % data


def parse_binary(data):
    if len(data) < 8 or data[:2] != b"\x03\x00":
        raise NotXml("not a compiled Android XML file")
    strings, resmap, prefixes, stack, root, seen = [], [], {}, [], None, 0
    pos = struct.unpack_from("<H", data, 2)[0]
    while pos + 8 <= len(data):
        ctype, hsize, size = struct.unpack_from("<HHI", data, pos)
        if size < 8 or pos + size > len(data):
            break
        if ctype == 0x0001:
            strings = _pool(data, pos)
        elif ctype == 0x0180:
            resmap = list(struct.unpack_from("<%dI" % ((size - hsize) // 4), data, pos + hsize))
        elif ctype == 0x0100 and size >= 24:
            prefix, uri = struct.unpack_from("<II", data, pos + 16)
            if uri < len(strings) and prefix < len(strings):
                prefixes[strings[uri]] = strings[prefix]
        elif ctype == 0x0102 and size >= 36:
            seen += 1
            if seen > MAX_ELEMENTS:
                raise NotXml("too many elements")
            _, name, astart, asize, acount = struct.unpack_from("<IIHHH", data, pos + 16)
            attrs, p = {}, pos + 16 + astart
            for _ in range(acount):
                if p + 20 > pos + size:
                    break
                ns, aname, raw, _, _, kind, value = struct.unpack_from("<IIIHBBI", data, p)
                p += max(asize, 20)
                key = strings[aname] if aname < len(strings) else ""
                if not key and aname < len(resmap):
                    key = ATTR_IDS.get(resmap[aname], "attr_%08x" % resmap[aname])
                uri = strings[ns] if ns != 0xFFFFFFFF and ns < len(strings) else ""
                if uri == ANDROID_NS or (not uri and aname < len(resmap) and resmap[aname] in ATTR_IDS
                                         and aname < len(strings) and not strings[aname]):
                    key = "android:" + key
                elif uri and prefixes.get(uri):
                    key = prefixes[uri] + ":" + key
                attrs[key] = _value(strings, raw, kind, value)
            element = ET.Element(strings[name] if name < len(strings) else "?", attrs)
            if stack:
                stack[-1].append(element)
            elif root is None:
                root = element
            stack.append(element)
        elif ctype == 0x0103 and stack:
            stack.pop()
        pos += size
    if root is None:
        raise NotXml("no elements found")
    return root


def _local(name):
    return name.rsplit("}", 1)[-1]


def parse_text(data):
    head = data[:4096].lower()
    if b"<!doctype" in head or b"<!entity" in data.lower():
        raise NotXml("XML with a document type or entity declarations is not read")
    try:
        root = ET.fromstring(data)
    except ET.ParseError as error:
        raise NotXml(str(error))
    for element in root.iter():
        element.tag = _local(element.tag) if isinstance(element.tag, str) else "?"
        fixed = {}
        for key, value in element.attrib.items():
            if key.startswith("{" + ANDROID_NS + "}"):
                fixed["android:" + _local(key)] = value
            else:
                fixed[_local(key)] = value
        element.attrib.clear()
        element.attrib.update(fixed)
    return root


def load(data):
    """Binary or text Android XML -> Element. Raises NotXml."""
    if data[:2] == b"\x03\x00":
        try:
            return parse_binary(data)
        except (struct.error, IndexError) as error:
            raise NotXml("damaged compiled XML: %s" % error)
    return parse_text(data)
