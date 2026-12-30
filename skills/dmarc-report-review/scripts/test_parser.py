"""Synthetic aggregate reports, no live inputs or network."""
import gzip
import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path

from parser import LIMIT, review


def row(n, spf, dkim, action):
    return f"""<record><row><source_ip>2001:db8::1</source_ip><count>{n}</count>
    <policy_evaluated><disposition>{action}</disposition>
    <dkim>{dkim}</dkim><spf>{spf}</spf></policy_evaluated></row>
    <identifiers><header_from>example.test</header_from></identifiers>
    <auth_results><spf><domain>other.test</domain><result>pass</result></spf></auth_results>
    </record>"""


ROWS = [row(8, "pass", "fail", "none"), row(3, "fail", "fail", "quarantine")]


def xml(rid="sample-001", rows=ROWS, ns="", org="Example Receiver"):
    return f"""<feedback {ns}><report_metadata><org_name>{org}</org_name>
    <report_id>{rid}</report_id><date_range><begin>1704067200</begin>
    <end>1704153599</end></date_range></report_metadata>
    <policy_published><domain>EXAMPLE.test</domain><p>none</p></policy_published>
    {''.join(rows)}</feedback>""".encode()


def archive(*items):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as z:
        for i, item in enumerate(items):
            z.writestr(f"{i}.XML", item)
    return data.getvalue()


class Review(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = self.root / "private state"
        self.first = self.write("one.xml", xml())

    def write(self, name, data):
        file = self.root / name
        file.write_bytes(data)
        return file

    def error(self, data, code, name="bad.xml"):
        result = review([self.first, self.write(name, data)], state=self.state)
        self.assertEqual(result, {"ok": False, "errors": [{"input": 2, "error": code}]})
        self.assertFalse(self.state.exists())

    def test_alignment(self):
        d = review([self.first], "example.TEST.")["domains"]["example.test"]
        self.assertEqual((d["total"], d["passed"], d["failed"], d["pass_percent"]), (11, 8, 3, 72.73))
        self.assertEqual(d["failed_disposition"]["quarantine"], 3)
        self.assertEqual(d["intervals"], [("2024-01-01T00:00:00Z", "2024-01-01T23:59:59Z")])
        self.assertEqual(list(self.root.iterdir()), [self.first])

    def test_v2_overlap_and_disposition(self):
        rows = [row(5, "pass", "pass", "pass"), row(4, "fail", "pass", "pass"),
                row(3, "fail", "fail", "none"), row(2, "fail", "fail", "reject")]
        doc = xml(rows=rows, ns='xmlns="urn:ietf:params:xml:ns:dmarc-2.0"')
        d = review([self.write("v2", doc)])["domains"]["example.test"]
        self.assertEqual((d["spf_pass"], d["dkim_pass"], d["both_pass"], d["passed"]), (5, 9, 5, 9))
        self.assertEqual(d["disposition"], {"pass": 9, "none": 3, "quarantine": 0, "reject": 2})
        self.assertEqual(sum(d["failed_disposition"].values()), 5)

    def test_dedup_zip_gzip(self):
        z = self.write("one.zip", archive(xml(), xml("sample-002")))
        g = self.write("two.gz", gzip.compress(xml(rows=ROWS[::-1])))
        r = review([self.first, z, g])
        self.assertEqual((r["added"], r["duplicates"], r["domains"]["example.test"]["total"]), (2, 2, 22))

    def test_conflict(self):
        self.error(xml(rows=ROWS[:1]), "conflicting_report_id")
        self.error(xml().replace(b"1704153599", b"1704153600"), "conflicting_report_id")

    def test_reporter_scope(self):
        b = self.write("two", xml(org="Other Receiver"))
        self.assertEqual(review([self.first, b])["added"], 2)

    def test_persistent_rollback(self):
        review([self.first], state=self.state)
        other = self.write("two", xml("sample-002"))
        changed = self.write("three", xml(rows=ROWS[:1]))
        self.assertFalse(review([other, changed], state=self.state)["ok"])
        r = review([self.first], state=self.state)
        self.assertEqual((r["added"], r["duplicates"], r["domains"]["example.test"]["total"]), (0, 1, 11))
        payload = next(self.state.iterdir()).read_bytes().lower()
        for private in (b"example receiver", b"sample-001", b"2001:db8", b"<record>", b"other.test"):
            self.assertNotIn(private, payload)

    def test_domain_scope(self):
        self.assertEqual(review([self.first], "other.test")["errors"][0]["error"], "domain_mismatch")
        other = self.write("two", xml().replace(b"EXAMPLE.test", b"other.test"))
        self.assertEqual(review([self.first, other], state=self.state)["added"], 2)
        r = review([self.first], "example.test", self.state)
        self.assertEqual(list(r["domains"]), ["example.test"])

    def test_dtd_and_invalid_xml(self):
        self.error(b'<!DOCTYPE feedback [<!ENTITY x "a">]>' + xml(), "xml_dtd")
        self.error(b"<feedback>", "malformed_xml")
        self.error(xml().decode().encode("utf-16"), "xml_encoding")

    def test_wrong_report_type(self):
        self.error(gzip.compress(b'{"policies":[]}'), "json_not_dmarc", "tls.json.gz")
        self.error(b"<other/>", "not_dmarc")

    def test_zip_cap(self):
        self.error(archive(b"x" * (LIMIT + 1)), "zip_limit")
        self.error(archive(*([xml()] * 17)), "zip_limit")

    def test_archive_errors(self):
        self.error(archive(xml(), b"<invalid/>"), "not_dmarc")
        self.error(gzip.compress(b"x" * (LIMIT + 1)), "size_limit")
        self.error(b"PK", "corrupt_or_unsupported_archive")
        self.error(gzip.compress(xml())[:-4], "corrupt_or_unsupported_archive", "bad.gz")

    def test_bad_rows(self):
        self.error(xml(rows=[]), "no_records")
        self.error(xml().replace(b"<count>8", b"<count>0"), "bad_count")
        self.error(xml().replace(b"<count>8", b"<count>1</count><count>8"), "duplicate_count")
        self.error(xml().replace(b"<spf>fail</spf>", b""), "missing_spf")
        self.error(xml().replace(b"quarantine", b"unknown"), "bad_disposition")

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_private_state(self):
        self.state.mkdir()
        self.state.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "state_not_private"):
            review([self.first], state=self.state)
        self.assertFalse(list(self.state.iterdir()))


if __name__ == "__main__":
    unittest.main()
