"""Offline tests: python3 -m unittest"""
import datetime as dt
import os
import subprocess
import tempfile
import unittest
import unittest.mock

import collect


def record(text="", cna="VulnCheck", links=(), metrics=(), adp=(), state="PUBLISHED"):
    return {"cveMetadata": {"cveId": "CVE-2026-1000", "state": state, "assignerShortName": cna},
            "containers": {"cna": {"descriptions": [{"lang": "en", "value": text}], "metrics": list(metrics),
                                   "references": [{"url": u} for u in links]}, "adp": list(adp)}}


class Cves(unittest.TestCase):
    def test_exploited_wording(self):
        for text in ("as exploited in the wild in December 2026", "may have been exploited in a targeted attack"):
            self.assertTrue(collect.parse_cve(record(text))["exploited"], text)
        for text in ("If you suspect that the flaw was exploited, rotate the key", "can be exploited remotely"):
            self.assertFalse(collect.parse_cve(record(text))["exploited"], text)

    def test_cisa_flag_marks_exploited(self):
        flag = {"metrics": [{"other": {"content": {"options": [{"Exploitation": "active"}]}}}]}
        self.assertTrue(collect.parse_cve(record(adp=[flag]))["exploited"])

    def test_cvss2_counts_only_when_alone(self):
        old, new = {"cvssV2_0": {"baseScore": 10}}, {"cvssV3_1": {"baseScore": 7.3}}
        self.assertEqual(collect.parse_cve(record(metrics=[old, new]))["score"], 7.3)
        self.assertEqual(collect.parse_cve(record(metrics=[old]))["score"], 10)

    def test_cna_page_is_not_a_second_origin(self):
        links = ["https://www.vulncheck.com/advisories/x", "https://github.com/webmin/webmin/commit/1"]
        self.assertEqual(collect.parse_cve(record(links=links))["others"], ["github.com/webmin"])

    def test_rejected_record(self):
        self.assertIsNone(collect.parse_cve(record(state="REJECTED")))


class Window(unittest.TestCase):
    def test_overlap_cap_and_bad_input(self):
        since, _, warnings = collect.window("2026-12-21T06:30Z", "2026-12-21T16:00Z")
        self.assertEqual((since.hour, since.minute, warnings), (4, 30, []))
        since, until, warnings = collect.window("2026-11-01T00:00Z", "2026-12-21T00:00Z")
        self.assertEqual((until - since, len(warnings)), (collect.MAX_WINDOW, 1))
        self.assertEqual(len(collect.window("garbage", None)[2]), 1)


class History(unittest.TestCase):
    """Files count from the day they reach the main branch, and old files never count as new."""

    def repository(self, parent):
        folder = os.path.join(parent, "repo")
        subprocess.run(["git", "init", "-q", "-b", "main", folder], check=True)
        for option in ("allowFilter", "allowAnySHA1InWant"):  # as on GitHub
            subprocess.run(["git", "config", "uploadpack." + option, "true"], cwd=folder, check=True)
        return folder

    def commit(self, folder, name, date):
        env = {**os.environ, "GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date}
        if name:
            with open(os.path.join(folder, name), "w") as f:
                f.write(name)
        for args in (["add", "."], ["commit", "-qm", "x"]) if name else (["merge", "-q", "--no-ff", "-m", "x", "side"],):
            subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", *args],
                           cwd=folder, env=env, check=True)

    def files(self, folder, since, until):
        with tempfile.TemporaryDirectory() as tmp:
            return collect.added_files("repo", "", r"\.txt$", collect.when(since), collect.when(until), tmp,
                                       base="file://" + os.path.dirname(folder) + "/")

    def test_history_longer_than_first_listing(self):
        with tempfile.TemporaryDirectory() as parent, unittest.mock.patch.object(collect, "HISTORY", 1):
            folder = self.repository(parent)
            for day in range(1, 9):
                self.commit(folder, f"{day}.txt", f"2026-12-0{day}T00:00:00Z")
            self.assertEqual(self.files(folder, "2026-12-02T12:00Z", "2026-12-07T12:00Z")[0],
                             [f"{day}.txt" for day in range(3, 8)])

    def test_added_files(self):
        with tempfile.TemporaryDirectory() as parent:
            folder = self.repository(parent)
            self.commit(folder, "old.txt", "2026-12-01T00:00:00Z")
            subprocess.run(["git", "checkout", "-q", "-b", "side"], cwd=folder, check=True)
            self.commit(folder, "late.txt", "2026-12-02T00:00:00Z")
            subprocess.run(["git", "checkout", "-q", "main"], cwd=folder, check=True)
            self.commit(folder, "new.txt", "2026-12-20T00:00:00Z")
            self.commit(folder, None, "2026-12-21T00:00:00Z")
            found, newest = self.files(folder, "2026-12-19T00:00Z", "2026-12-22T00:00Z")
            self.assertEqual(found, ["late.txt", "new.txt"])
            self.assertTrue(newest.startswith("2026-12-21"))
            self.assertEqual(self.files(folder, "2026-12-20T12:00Z", "2026-12-22T00:00Z")[0], ["late.txt"])
            self.assertEqual(self.files(folder, "2027-01-10T00:00Z", "2027-01-11T00:00Z")[0], [])


if __name__ == "__main__":
    unittest.main()
