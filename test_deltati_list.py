"""Offline tests of the DeltaTI list, against a fake DeltaTI on this computer: python3 -m unittest"""
import base64
import contextlib
import datetime as dt
import http.client
import http.server
import io
import json
import os
import re
import tempfile
import threading
import unittest
import unittest.mock
import urllib.parse

import collect
import deltati_list

TOKEN = "dti_taxii_" + "not-a-real-token-" * 3
CLEAR, GREEN = deltati_list.TLP_CLEAR, "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"
NOW = dt.datetime.now(dt.timezone.utc).replace(second=0, microsecond=0)


def ago(**time):
    return (NOW - dt.timedelta(**time)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def minute(**time):
    return (NOW - dt.timedelta(**time)).strftime("%Y-%m-%dT%H:%MZ")


def entry(cve_id, published, added, source="CVEProject", marking=CLEAR):
    """A row as DeltaTI's TAXII feed serves it, private parts included."""
    return {"type": "vulnerability", "spec_version": "2.1", "id": "vulnerability--x", "name": cve_id,
            "object_marking_refs": [marking], "created": published, "modified": added, "x_deltati_added": added,
            "description": "SECRET-TEXT", "labels": ["critical", "SECRET-TEXT"], "x_deltati_source": source,
            "x_deltati_severity": "critical", "x_deltati_scoring": {"reasons": ["SECRET-TEXT"]}}


class FakeDeltaTI(http.server.BaseHTTPRequestHandler):
    """The parts of DeltaTI's TAXII feed that the job uses: token, added_after, limit and next."""

    def do_GET(self):
        server, url = self.server, urllib.parse.urlsplit(self.path)
        query = dict(urllib.parse.parse_qsl(url.query))
        server.calls.append(query)
        if server.answers:
            status, headers, body = server.answers.pop(0)
        elif self.headers["Authorization"] != f"Bearer {TOKEN}":
            status, headers, body = 401, {}, b'{"title": "SECRET-TEXT"}'
        elif url.path != deltati_list.VULNERABILITIES:
            status, headers, body = 404, {}, b"SECRET-TEXT"
        else:
            rows = [r for r in server.rows if r["x_deltati_added"] > query["added_after"]]
            start = int(base64.b64decode(query["next"])) if "next" in query else 0
            stop = start + min(int(query["limit"]), server.page_size)
            page = {"more": stop < len(rows), "objects": rows[start:stop]}
            if page["more"]:
                page["next"] = base64.b64encode(str(stop).encode()).decode()
            status, headers, body = 200, {}, json.dumps(page).encode()
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class Job(unittest.TestCase):
    def setUp(self):
        server = self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeDeltaTI)
        server.rows, server.answers, server.calls, server.page_size = [], [], [], 1000
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = os.path.join(folder.name, "deltati.json")
        for patch in (unittest.mock.patch.object(deltati_list, "connect", lambda: http.client.HTTPConnection(
                "127.0.0.1", server.server_port, timeout=5)), unittest.mock.patch("time.sleep")):
            patch.start()
            self.addCleanup(patch.stop)

    def run_job(self, token=TOKEN):
        """(exit code, everything printed)"""
        out = io.StringIO()
        with unittest.mock.patch.dict(os.environ, {"DELTATI_TAXII_TOKEN": token}), \
                unittest.mock.patch("sys.argv", ["deltati_list.py", self.path]), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = deltati_list.main()
        return code, out.getvalue()

    def text(self):
        with open(self.path) as f:
            return f.read()

    def ids(self):
        return [row["id"] for row in json.loads(self.text())["cves"]]

    def test_only_ids_and_dates_get_out(self):
        self.server.rows = [entry("CVE-2026-1000", ago(days=2), ago(days=1))]
        code, printed = self.run_job()
        self.assertEqual((code, printed), (0, "The list was written\n"))
        self.assertRegex(self.text(), re.compile(
            r'\{"updated": "[-\dT:]+Z", "cves": \[\n'
            r'  \{"id": "CVE-\d{4}-\d+", "published": "[-\dT:]+Z", "added": "[-\dT:]+Z"\}\n\]\}\n\Z'))
        self.assertEqual(json.loads(self.text())["cves"],
                         [{"id": "CVE-2026-1000", "published": minute(days=2), "added": minute(days=1)}])

    def test_what_stays_private(self):
        fresh = ago(days=2), ago(days=1)
        rows = [
            entry("CVE-2026-1000", *fresh),
            entry("CVE-2026-1001", *fresh, source="MISP"),
            entry("CVE-2026-1002", *fresh, marking=GREEN),
            entry("CVE-2026-1003 SECRET-TEXT", *fresh),
            entry("CVE-2026-1004\n", *fresh),
            entry("CVE-2026-\u0661\u0662\u0663\u0664", *fresh),
            entry("CVE-2026-1005", "SECRET-TEXT", fresh[1]),
            {**entry("CVE-2026-1006", *fresh), "type": "indicator"},
            {**entry("CVE-2026-1007", *fresh), "object_marking_refs": None},
            {**entry("CVE-2026-1008", *fresh), "name": ["CVE-2026-1008"]},
            "SECRET-TEXT", None,
        ]
        self.server.answers = [(200, {}, json.dumps({"more": False, "objects": rows}).encode())]
        self.assertEqual(self.run_job()[0], 0)
        self.assertEqual(self.ids(), ["CVE-2026-1000"])
        self.assertNotIn("SECRET", self.text())

    def test_earliest_dates_and_old_cves(self):
        self.server.rows = [
            entry("CVE-2026-1000", ago(days=2), ago(days=2)),
            entry("CVE-2026-1000", ago(days=1), ago(hours=3), source="NVD"),
            entry("CVE-2021-44228", ago(days=1800), ago(hours=3), source="NVD"),  # only edited lately
        ]
        self.run_job()
        self.assertEqual(json.loads(self.text())["cves"],
                         [{"id": "CVE-2026-1000", "published": minute(days=2), "added": minute(days=2)}])

    def test_reads_every_page(self):
        self.server.page_size = 3
        self.server.rows = [entry(f"CVE-2026-{n}", ago(days=2), ago(days=1)) for n in range(1000, 1010)]
        self.run_job()
        self.assertEqual((len(self.ids()), len(self.server.calls)), (10, 4))

    def test_failures_keep_the_last_list_and_print_nothing_private(self):
        good = [entry("CVE-2026-1000", ago(days=2), ago(days=1))]
        self.server.rows = good
        self.run_job()
        before = self.text()
        endless = (200, {}, b'{"more": true, "next": "SECRET-TEXT", "objects": []}')
        cases = {
            "revoked token": ("dti_taxii_" + "x" * 43, [], good),
            "wrong kind of token": ("dti_fw_" + "x" * 43, [], good),
            "a password": ("SECRET-TEXT", [], good),
            "server down": (TOKEN, [(503, {}, b"SECRET-TEXT")] * 3, good),
            "sign-in page": (TOKEN, [(200, {}, b"<html>SECRET-TEXT")], good),
            "unexpected shape": (TOKEN, [(200, {}, b'["SECRET-TEXT"]')], good),
            "objects of another type": (TOKEN, [(200, {}, b'{"objects": 7}')], good),
            "endless pages": (TOKEN, [endless] * deltati_list.MAX_PAGES, good),
            "nothing new": (TOKEN, [], []),
        }
        for name, (token, answers, rows) in cases.items():
            with self.subTest(name):
                self.server.answers, self.server.rows = list(answers), rows
                code, printed = self.run_job(token)
                self.assertEqual((code, self.text()), (1, before))
                self.assertRegex(printed, r"\A::error::[^\n]+\n\Z")
                self.assertNotIn("SECRET", printed)
                self.assertNotIn(token, printed)

    def test_unexpected_error_shows_only_its_type(self):
        with unittest.mock.patch.object(deltati_list, "read_feed", side_effect=ValueError("SECRET-TEXT")):
            self.assertEqual(self.run_job(), (1, "::error::Unexpected ValueError\n"))

    def test_redirect_is_not_followed(self):
        self.server.answers = [(302, {"Location": "https://example.com/"}, b"")]
        self.assertEqual(self.run_job(), (1, "::error::DeltaTI answered HTTP 302\n"))
        self.assertEqual(len(self.server.calls), 1)

    def test_short_outage_is_retried(self):
        self.server.rows = [entry("CVE-2026-1000", ago(days=2), ago(days=1))]
        self.server.answers = [(502, {}, b"")]
        self.assertEqual(self.run_job()[0], 0)

    def test_without_the_secret_nothing_happens(self):
        code, printed = self.run_job("")
        self.assertEqual((code, os.path.exists(self.path), self.server.calls), (0, False, []))
        self.assertIn("not set yet", printed)


class Collector(unittest.TestCase):
    """The collector reads the list that the job writes."""

    def read(self, page, until=NOW):
        radar = collect.Radar(NOW - dt.timedelta(hours=12), until, None)
        with unittest.mock.patch.object(collect, "fetch_json", return_value=page):
            return radar.deltati(), radar.health[0]

    def page(self):
        rows = deltati_list.public_rows([entry("CVE-2026-1000", ago(hours=5), ago(hours=4)),
                                         entry("CVE-2026-2000", ago(hours=5), ago(hours=4))],
                                        NOW - deltati_list.WINDOW, NOW)
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "deltati.json")
            deltati_list.write_list(path, rows, NOW)
            with open(path) as f:
                return json.load(f)

    def test_health(self):
        self.assertTrue(self.read(self.page())[1].startswith("OK   DeltaTI list: 2 CVEs"))
        self.assertTrue(self.read(self.page(), NOW + dt.timedelta(hours=31))[1].startswith("OLD  DeltaTI"))
        self.assertEqual(self.read({"updated": None, "cves": []}), ([], "WARN DeltaTI list: not filled yet"))

    def test_report(self):
        cve = {"id": "CVE-2026-1000", "score": 9.8, "points": 9.8, "product": "p", "title": "t", "why": [],
               "cna": "c", "published": "", "links": [], "exploited": False}
        found = {repo: [] for repo, *_ in collect.SIGNALS + collect.READING}
        found |= {"cves": [cve], "kev": [], "exploit_db": [], "ghsa": [], "incidents": [],
                  "malicious": ({}, []), "deltati": self.read(self.page())[0]}
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(out), \
                unittest.mock.patch.dict(os.environ, {"RADAR_OUT": folder}):
            collect.report(found, 40, NOW - dt.timedelta(hours=12), NOW)
        since = f"in DeltaTI since {minute(hours=4)}"
        self.assertRegex(out.getvalue(), rf"- CVE-2026-1000 \| 9\.8 .*\| {since}")
        self.assertIn(f"the list above lacks: 1\n- CVE-2026-2000 | published {minute(hours=5)} | {since}", out.getvalue())
        self.assertEqual(cve["points"], 9.8)  # DeltaTI is not a second origin, so it adds no weight


if __name__ == "__main__":
    unittest.main()
