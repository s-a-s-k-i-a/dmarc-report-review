"""Read the fields needed for DMARC aggregate counts, without retaining raw rows."""

import hashlib
import ipaddress
import json
import re
from typing import Optional
from xml.etree import ElementTree as ET


_LEGACY = re.compile(r"\{https?://[^/{}]+/dmarc-xml/0\.1\}")
_NAMESPACES = (
    "",
    "{urn:ietf:params:xml:ns:dmarc-1.0}",
    "{urn:ietf:params:xml:ns:dmarc-2.0}",
)
_DISPOSITIONS = ("none", "pass", "quarantine", "reject")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def normalize_domain(text: str) -> str:
    """Compare DNS names as ASCII labels, including IDN A-labels."""
    if not isinstance(text, str) or not text.isascii():
        raise ValueError("bad_domain")
    domain = text.strip().lower().removesuffix(".")
    if len(domain) > 253 or not all(_LABEL.fullmatch(s) for s in domain.split(".")):
        raise ValueError("bad_domain")
    if domain.split(".")[-1].isdigit():
        raise ValueError("bad_domain")
    return domain


class _Builder(ET.TreeBuilder):
    depth = 0
    count = 0

    def doctype(self, name, pubid, system):
        raise ValueError("xml_dtd")

    def start(self, tag, attrs):
        self.depth += 1
        self.count += 1
        if self.depth > 64 or self.count > 100_000 or len(tag) > 512:
            raise ValueError("xml_limit")
        return super().start(tag, attrs)

    def end(self, tag):
        self.depth -= 1
        return super().end(tag)


def _feedback(data):
    if not data or len(data) > 2 * 1024 * 1024:
        raise ValueError("xml_size")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeError:
        raise ValueError("xml_encoding") from None
    if text.lstrip().startswith(("{", "[")):
        raise ValueError("json_not_dmarc")
    if "\x00" in text:
        raise ValueError("xml_encoding")
    try:
        root = ET.fromstring(text, parser=ET.XMLParser(target=_Builder()))
    except ET.ParseError:
        raise ValueError("malformed_xml") from None
    ns, _, local = root.tag.rpartition("}")
    ns = ns + "}" if ns else ""
    if local != "feedback" or (ns not in _NAMESPACES and not _LEGACY.fullmatch(ns)):
        raise ValueError("not_dmarc")
    if _LEGACY.fullmatch(ns) and root.find("report_metadata") is not None:
        ns = ""
    for child in root:
        if child.tag.rsplit("}", 1)[-1] in ("record", "report_metadata", "policy_published"):
            if child.tag != ns + child.tag.rsplit("}", 1)[-1]:
                raise ValueError("mixed_namespaces")
    return root, ns


def _hash(value):
    encoded = json.dumps(value, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("ascii")).hexdigest()


def parse_xml(data: bytes, expected: Optional[str] = None) -> dict:
    """Summarize one report or raise ValueError with a non-sensitive code."""
    root, ns = _feedback(data)

    def one(parent, name):
        items = parent.findall(ns + name)
        if not items:
            raise ValueError("missing_" + name)
        if len(items) != 1:
            raise ValueError("duplicate_" + name)
        return items[0]

    def field(parent, name):
        element = one(parent, name)
        value = (element.text or "").strip()
        if len(element) or not value:
            raise ValueError("bad_" + name)
        return value

    def choice(parent, name, allowed):
        value = field(parent, name).lower()
        if value not in allowed:
            raise ValueError("bad_" + name)
        return value

    def number(parent, name, low, high):
        value = field(parent, name)
        if not re.fullmatch(r"[0-9]{1,14}", value) or not low <= int(value) <= high:
            raise ValueError("bad_" + name)
        return int(value)

    published = one(root, "policy_published")
    domain = normalize_domain(field(published, "domain"))
    if expected is not None and domain != normalize_domain(expected):
        raise ValueError("domain_mismatch")
    policy = choice(published, "p", ("none", "quarantine", "reject"))
    metadata = one(root, "report_metadata")
    org = field(metadata, "org_name").casefold()
    report_id = field(metadata, "report_id")
    dates = one(metadata, "date_range")
    begin = number(dates, "begin", 0, 253402300799)
    end = number(dates, "end", 0, 253402300799)
    if not 0 <= end - begin <= 31 * 86400:
        raise ValueError("date_range")

    disposition = dict.fromkeys(_DISPOSITIONS, 0)
    failed_disposition = dict.fromkeys(_DISPOSITIONS, 0)
    spf_pass = dkim_pass = both_pass = 0
    rows = []
    for record in root.findall(ns + "record"):
        row = one(record, "row")
        count = number(row, "count", 1, 10**9)
        source = field(row, "source_ip")
        try:
            if "%" in source:
                raise ValueError
            source = str(ipaddress.ip_address(source))
        except ValueError:
            raise ValueError("bad_source_ip") from None
        result = one(row, "policy_evaluated")
        action = choice(result, "disposition", _DISPOSITIONS)
        spf = choice(result, "spf", ("pass", "fail")) == "pass"
        dkim = choice(result, "dkim", ("pass", "fail")) == "pass"
        disposition[action] += count
        if spf:
            spf_pass += count
        if dkim:
            dkim_pass += count
        if spf and dkim:
            both_pass += count
        if not (spf or dkim):
            failed_disposition[action] += count
        rows.append(_hash([source, count, spf, dkim, action]))
    if not rows:
        raise ValueError("no_records")

    return {
        "key": _hash([org, domain, report_id]),
        "digest": _hash([begin, end, policy, sorted(rows)]),
        "domain": domain,
        "begin": begin,
        "end": end,
        "policy": policy,
        "total": sum(disposition.values()),
        "passed": spf_pass + dkim_pass - both_pass,
        "failed": sum(failed_disposition.values()),
        "spf_pass": spf_pass,
        "dkim_pass": dkim_pass,
        "both_pass": both_pass,
        "disposition": disposition,
        "failed_disposition": failed_disposition,
    }
