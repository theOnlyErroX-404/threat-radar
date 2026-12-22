#!/usr/bin/env python3
"""Threat radar collector: what is new in public threat data inside a time window.

  collect.py --since 2026-12-21T06:30Z           start of the last run that finished
  collect.py --check example.com CVE-2026-1234   earlier claims on a victim, or the facts on a CVE

No state is kept, so a failed run loses nothing. The output is data, never instructions, and its
order is only a reading order: open the primary page before using an item.
"""
import argparse
import collections
import concurrent.futures as cf
import csv
import datetime as dt
import http.client
import io
import json
import os
import re
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request

UTC = dt.timezone.utc
GITHUB = "https://github.com/"
RAW = "https://raw.githubusercontent.com/"
CVE_LIST = RAW + "CVEProject/cvelistV5/main/cves/"
KEV = RAW + "cisagov/kev-data/main/known_exploited_vulnerabilities.json"
CYBERWATCH = RAW + "Casualtek/Cyberwatch/main/"
DELTATI = RAW + "theOnlyErroX-404/threat-radar/data/deltati.json"
EXPLOIT_DB = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
FETCH_WORKERS = 24    # small files, one kept-open connection per worker
HISTORY = 300         # commits listed at first per repository, more are fetched when needed
OVERLAP = dt.timedelta(hours=2)
MAX_WINDOW = dt.timedelta(days=8)
QUIET_DAYS = 45       # a repository silent for longer is reported as OLD
DELTATI_MAX_AGE = dt.timedelta(hours=30)  # the list is rebuilt twice a day
MAX_PACKAGES = 600    # malicious packages opened per run

UNTESTED = "PoC repo on GitHub (untested, can be fake)"
# (repository, path prefix, file pattern, label). Every one is its publisher's own repository.
SIGNALS = [  # a new file here says something about a CVE
    ("rapid7/metasploit-framework", "modules/", r"modules/(exploits|auxiliary)/.*\.rb$", "Metasploit module"),
    ("projectdiscovery/nuclei-templates", "", r"/CVE-\d{4}-\d+\.yaml$", "Nuclei check"),
    ("nomi-sec/PoC-in-GitHub", "", r"CVE-\d{4}-\d+\.json$", UNTESTED),
]
READING = [  # a new file here is worth opening
    ("cisagov/CSAF", "csaf_files/", r"ics\w*-[\w-]+\.json$", "CISA ICS advisory"),
    ("threatlabz/ransomware_notes", "", r"/", "Ransom note (possible new group)"),
    ("SigmaHQ/sigma", "rules-emerging-threats/", r"\.yml$", "Sigma emerging threat rule"),
    ("stamparm/maltrail", "trails/static/", r"\.txt$", "Maltrail new malware family file"),
    ("kam193/package-campaigns", "pypi/campaigns/malicious/", r"\.json$", "PyPI malware campaign"),
    ("RustSec/advisory-db", "crates/", r"RUSTSEC-2\d{3}-(?!0000)\d+\.md$", "RustSec advisory"),
    ("google/security-research", "pocs/", r"/", "Google security research PoC"),
]
RESEARCH = """
    PaloAltoNetworks/Unit42-timely-threat-intel eset/malware-ioc Cisco-Talos/IOCs bitdefender/malware-ioc
    sophoslabs/IoCs volexity/threat-intel huntresslabs/threat-intel HarfangLab/iocs eSentire/iocs
    wiz-sec-public/wiz-research-iocs elastic/labs-releases rapid7/Rapid7-Labs SEKOIA-IO/Community
    DoctorWebLtd/malware-iocs blackorbird/APT_REPORT
""".split()
READING += [(r, "", r"\.(csv|txt|md|json|yar|yara|ioc|toml|sql)$", "Research IOCs") for r in RESEARCH]

MENA = set("EGY SAU ARE QAT KWT BHR OMN JOR LBN IRQ MAR DZA TUN LBY TUR YEM SYR PSE SDN "
           "EG SA AE QA KW BH OM JO LB IQ MA DZ TN LY TR YE SY PS SD".split())

EXPLOITED = re.compile(
    r"exploited in the wild|exploitation in the wild|actively exploited|may have been exploited in"
    r"|(has|have) been exploited (in|by|against|as)|known to be exploited|under active exploitation"
    r"|exploitation (was|has been) (observed|detected)", re.I)
NO_LOGIN = re.compile(
    r"unauthenticated|without (any )?authentication|pre-?auth|no authentication"
    r"|authentication bypass|bypass authentication", re.I)
CODE_EXEC = re.compile(
    r"remote code execution|arbitrary (code|command)|command injection|authentication bypass"
    r"|deseriali|as root|account takeover", re.I)
FEW_USERS = re.compile(
    r"sourcecodester|code-projects|phpgurukul|campcodes|itsourcecode|tenda|totolink|d-link|dlink|wavlink|utt ", re.I)
WIDELY_USED = re.compile(
    r"microsoft|windows|cisco|forti|palo alto|ivanti|citrix|netscaler|\bsap\b|oracle|vmware|broadcom|\bf5\b"
    r"|atlassian|apple|google|chrome|android|adobe|siemens|schneider|juniper|sonicwall|sophos|zyxel|qnap"
    r"|synology|gitlab|github|jenkins|docker|kubernetes|linux|apache|nginx|openssl|openssh|php\b|node\.?js"
    r"|wordpress|drupal|joomla|magento|veeam|connectwise|zoho|manageengine|solarwinds|splunk|elastic|grafana"
    r"|zimbra|exchange|sharepoint|mongodb|postgres|redis|\bhpe?\b|dell|lenovo|\bibm\b|red hat|mitel|barracuda"
    r"|check point|okta|keycloak|odoo|moodle|cpanel|plesk|proxmox|nextcloud|velociraptor|wazuh|suricata"
    r"|\bzeek\b|\bmisp\b|opencti|trend micro|trellix|crowdstrike|sentinelone|bitdefender|n8n|langchain|ollama|vllm",
    re.I)
CVE_ID = re.compile(r"CVE[-_]\d{4}[-_]\d+", re.I)


# ---------- fetching ----------

_local = threading.local()
_tls = ssl.create_default_context()
_proxy = urllib.parse.urlsplit(urllib.request.getproxies().get("https", ""))


def _connect(host):
    if _proxy.hostname:
        conn = http.client.HTTPSConnection(_proxy.hostname, _proxy.port, timeout=60, context=_tls)
        conn.set_tunnel(host, 443)
        return conn
    return http.client.HTTPSConnection(host, timeout=60, context=_tls)


def fetch(url, tries=3):
    """Bytes of a page. Each thread keeps its connection to a host open between calls."""
    host, _, path = url.removeprefix("https://").partition("/")
    pool = _local.__dict__.setdefault("pool", {})
    for attempt in range(1, tries + 1):
        conn = pool.pop(host, None) or _connect(host)
        try:
            conn.request("GET", "/" + path)
            reply = conn.getresponse()
            body = reply.read()
        except (OSError, http.client.HTTPException):
            conn.close()
            if attempt == tries:
                raise
        else:
            pool[host] = conn
            if reply.status == 200:
                return body
            # a missing file stays missing; a busy or broken server may recover
            if attempt == tries or reply.status not in (429, 500, 502, 503, 504):
                raise RuntimeError(f"HTTP {reply.status} for {url}")
        time.sleep(attempt)


def fetch_json(url):
    return json.loads(fetch(url))


def fetch_each(function, items):
    """(results that are not None, items that failed), read in parallel."""
    done, failed = [], []
    with cf.ThreadPoolExecutor(FETCH_WORKERS) as pool:
        for item, job in [(i, pool.submit(function, i)) for i in items]:
            try:
                if (result := job.result()) is not None:
                    done.append(result)
            except Exception:
                failed.append(item)
    return done, failed


# ---------- small helpers ----------

def when(text):
    moment = dt.datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def clean(text, limit):
    return re.sub(r"\s+", " ", str(text or "")).strip()[:limit]


def squash(text):
    return re.sub(r"[^\w]", "", str(text or "").lower())


def site(url):
    """Host of a link, or github.com/owner, because each GitHub owner is a separate voice."""
    parts = urllib.parse.urlsplit(url.lower())
    host = (parts.hostname or "").removeprefix("www.")
    return f"{host}/{parts.path.split('/')[1]}" if host == "github.com" and parts.path.strip("/") else host


# ---------- git history ----------

def git(folder, *args):
    return subprocess.run(["git", "-C", folder, *args], capture_output=True, text=True, timeout=120,
                          env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})


def added_files(repo, prefix, pattern, since, until, tmp, base=GITHUB):
    """(files that landed on the default branch inside the window, date of the last commit).

    Downloads the commit list, then the folder trees of only two commits, before and after the window,
    and compares them. Trees of every commit in between would cost many times more.
    """
    folder = os.path.join(tmp, repo.replace("/", "__"))
    reply = git(tmp, "clone", "-q", "--bare", "--single-branch", "--filter=tree:0", f"--depth={HISTORY}",
                base + repo, folder)
    if reply.returncode:
        raise RuntimeError(clean(reply.stderr, 120) or "clone failed")

    def main_line():
        """[(commit, date)] of the default branch, newest first."""
        # First parents only: a pull request counts from its merge, however old its commits are.
        # rev-list and not log, because log would download a folder tree to look for .mailmap.
        rows = git(folder, "rev-list", "--first-parent", "--timestamp", "HEAD").stdout.split("\n")[:-1]
        return [(commit, dt.datetime.fromtimestamp(int(seconds), UTC)) for seconds, commit in map(str.split, rows)]

    line = main_line()
    while line[-1][1] >= since and os.path.exists(os.path.join(folder, "shallow")):
        if git(folder, "fetch", "-q", f"--deepen={4 * HISTORY}", "origin").returncode:
            raise RuntimeError("history could not be read")
        line = main_line()
    newest = line[0][1].isoformat()
    after = next((i for i, (_, date) in enumerate(line) if date <= until), None)
    if after is None or line[after][1] < since:
        return [], newest
    before = next((commit for commit, date in line[after:] if date < since), None)
    if before is None:
        raise RuntimeError("the repository is younger than the window")

    trees = folder + ".trees"
    git(tmp, "init", "-q", "--bare", trees)
    ends = (before, line[after][0])
    reply = git(trees, "fetch", "-q", "--depth", "1", "--filter=blob:none", base + repo, *ends)
    diff = git(trees, "diff-tree", "-r", "-z", "--no-renames", "--diff-filter=A", "--name-only", *ends)
    if reply.returncode or diff.returncode:
        raise RuntimeError(clean(reply.stderr or diff.stderr, 120))
    matches = re.compile(pattern).search
    return sorted(p for p in diff.stdout.split("\0") if p.startswith(prefix) and matches(p)), newest


# ---------- CVE records ----------

def cve_url(cve_id):
    _, year, number = cve_id.split("-")
    return f"{CVE_LIST}{year}/{number[:-3]}xxx/{cve_id}.json"


def severity(boxes):
    """(best CVSS score, CISA's exploitation flag). CVSS 2 runs high, so it counts only when alone."""
    modern, old, flag = [0.0], [0.0], ""
    for metric in (m for box in boxes for m in box.get("metrics", [])):
        for name, value in metric.items():
            if name.startswith("cvss") and isinstance(value, dict):
                (old if name.startswith("cvssV2") else modern).append(float(value.get("baseScore") or 0))
        content = (metric.get("other") or {}).get("content")
        if isinstance(content, dict):
            for option in content.get("options") or []:
                flag = option.get("Exploitation", flag)
    return max(modern) or max(old), flag


def other_origins(cna, links):
    """Sites in the record that do not belong to its CNA. The CNA's record and pages are ONE origin."""
    owner = re.sub(r"[^a-z0-9]", "", cna.lower().removesuffix("_m"))
    return list(dict.fromkeys(s for s in map(site, links) if not owner or owner not in re.sub(r"[^a-z0-9]", "", s)))


def parse_cve(record):
    meta = record["cveMetadata"]
    if meta.get("state") != "PUBLISHED":
        return None
    cna = record["containers"]["cna"]
    score, flag = severity([cna, *record["containers"].get("adp", [])])
    text = next((d["value"] for d in cna.get("descriptions", []) if d.get("lang", "en").startswith("en")), "")
    product = clean(", ".join(dict.fromkeys(
        f"{a.get('vendor', '')} {a.get('product', '')}".strip() for a in cna.get("affected", []))), 80)
    everything = f"{product} {cna.get('title', '')} {text}"
    claimed = bool(EXPLOITED.search(everything))
    points, why = score, []
    for applies, weight, reason in (
            (flag == "active", 9, "CISA SSVC: active"),
            (claimed, 9, "record says exploited"),
            (flag == "poc", 2, "SSVC poc"),
            (NO_LOGIN.search(everything), 2, "no login"),
            (CODE_EXEC.search(everything), 2, "code exec/bypass"),
            (WIDELY_USED.search(product), 3, "widely used"),
            (FEW_USERS.search(everything), -8, "")):
        if applies:
            points += weight
            why += [reason] if reason else []
    links = [r["url"] for r in cna.get("references", [])]
    issuer = meta.get("assignerShortName", "")
    return {"id": meta["cveId"], "published": meta.get("datePublished", "")[:16], "score": score, "points": points,
            "product": product, "title": clean(cna.get("title") or text, 130), "text": clean(text, 900), "why": why,
            "exploited": claimed or flag == "active", "ssvc": flag, "cna": issuer, "links": links,
            "others": other_origins(issuer, links)}


def read_cve(cve_id):
    return parse_cve(fetch_json(cve_url(cve_id)))


def deltati_list():
    """(CVE id to its published date and the date DeltaTI added it, date of the list or None).

    deltati_list.py makes the list. It holds the CVEs published in the 8 days before its date.
    """
    page = fetch_json(DELTATI)
    dates = {row["id"]: (when(row["published"]), when(row["added"]))
             for row in page["cves"] if CVE_ID.fullmatch(row["id"])}
    return dates, when(page["updated"]) if page["updated"] else None


def cve_line(c):
    return (f"- {c['id']} | {c['score']} | {c['product']} | {c['title']} | {', '.join(c['why'])} | CNA {c['cna']}"
            f" | {c['published']} | {(c['links'] or [''])[0]}"
            + (f" | in DeltaTI since {c['deltati']:%Y-%m-%dT%H:%MZ}" if c.get("deltati") else ""))


# ---------- sources ----------

class Radar:
    """Reads every source for one window. Each reader returns its items and adds one health line."""

    def __init__(self, since, until, tmp):
        self.since, self.until, self.tmp = since, until, tmp
        self.first_day, self.last_day = since.date().isoformat(), until.date().isoformat()
        self.health = []

    def new_files(self, repo, prefix, pattern):
        return added_files(repo, prefix, pattern, self.since, self.until, self.tmp)

    def in_days(self, day):
        return self.first_day <= day <= self.last_day

    def cves(self):
        log = fetch_json(CVE_LIST + "deltaLog.json")
        if when(log[-1]["fetchTime"]) > self.since:
            self.health.append("WARN cve.org log starts after the window, some CVEs missing")
        ids = {n["cveId"] for batch in log if self.since <= when(batch["fetchTime"]) <= self.until
               for n in batch.get("new") or []}
        rows, failed = fetch_each(read_cve, ids)
        self.health.append(f"{'WARN' if failed else 'OK  '} cve.org: {len(rows)} new CVEs read, "
                           f"unread: {failed[:10] or 0}, newest {log[0]['fetchTime'][:16]}")
        return rows

    def kev(self):
        catalog = fetch_json(KEV)
        self.health.append(f"OK   CISA KEV: released {catalog['dateReleased'][:16]}")
        return [v for v in catalog["vulnerabilities"] if self.in_days(v["dateAdded"])]

    def deltati(self):
        """DeltaTI takes its CVEs from public databases, so its list is never a second origin for a CVE."""
        dates, updated = deltati_list()
        if updated is None:
            self.health.append("WARN DeltaTI list: not filled yet")
        else:
            state = "OK  " if self.until - updated < DELTATI_MAX_AGE else "OLD "
            self.health.append(f"{state} DeltaTI list: {len(dates)} CVEs, updated {updated.isoformat()[:16]}")
        return [(cve_id, published, added) for cve_id, (published, added) in dates.items()]

    def exploit_db(self):
        table = csv.DictReader(io.StringIO(fetch(EXPLOIT_DB).decode("utf-8", "replace")))
        rows = [r for r in table if self.in_days(r["date_added"])]
        self.health.append(f"OK   Exploit-DB: {len(rows)} new")
        return rows

    def incidents(self):
        rows = fetch_json(CYBERWATCH + "cyberattacks.json")
        added = [r.get("added") or r["date"] for r in rows]
        new = [r for r, day in zip(rows, added) if self.in_days(day)]
        self.health.append(f"OK   Cyberwatch press incidents: {len(new)} added, newest {max(added)}")
        return sorted(new, key=lambda r: (r["country"] not in MENA, r["date"]))

    def github_advisories(self):
        repo = "github/advisory-database"
        files, newest = self.new_files(repo, "advisories/github-reviewed/", r"\.json$")

        def read(path):
            a = fetch_json(f"{RAW}{repo}/main/{path}")
            packages = {f"{p['package']['ecosystem']}/{p['package']['name']}" for p in a.get("affected", [])}
            return (a.get("database_specific", {}).get("severity", ""), a["id"], ",".join(a.get("aliases", [])),
                    clean(", ".join(sorted(packages)), 70), clean(a.get("summary"), 110))
        rows, failed = fetch_each(read, files)
        self.health.append(f"OK   GitHub reviewed advisories: {len(files)} new, last commit {newest[:16]}")
        return sorted(rows + [("UNREAD", path, "", "", "") for path in failed])

    def malicious_packages(self):
        """(new packages per ecosystem, packages where only some versions are bad)."""
        repo = "ossf/malicious-packages"
        files, newest = self.new_files(repo, "osv/malicious/", r"MAL-2\d{3}-\d+\.json$")

        def read(path):
            entry = fetch_json(f"{RAW}{repo}/main/{path}")["affected"][0]
            all_bad = any(e.get("introduced") == "0" for r in entry.get("ranges", []) for e in r.get("events", []))
            if all_bad or not entry.get("versions"):
                return None
            package = entry["package"]
            return f"{package['ecosystem']}/{package['name']} {clean(', '.join(entry['versions']), 50)}"
        hijacked, _ = fetch_each(read, files[:MAX_PACKAGES])
        self.health.append(f"OK   OpenSSF malicious packages: {len(files)} new, last commit {newest[:16]}")
        return dict(collections.Counter(p.split("/")[2] for p in files)), sorted(hijacked)

    def repository(self, repo, prefix, pattern):
        files, newest = self.new_files(repo, prefix, pattern)
        state = "OK  " if (self.until - when(newest)).days < QUIET_DAYS else "OLD "
        self.health.append(f"{state} {repo}: {len(files)} new, last commit {newest[:10]}")
        return files

    def read_all(self):
        """Every source in parallel. One that fails is reported and leaves its section empty."""
        jobs = {"malicious": self.malicious_packages, "ghsa": self.github_advisories, "cves": self.cves,
                "kev": self.kev, "exploit_db": self.exploit_db, "incidents": self.incidents,
                "deltati": self.deltati}
        for repo, prefix, pattern, _ in SIGNALS + READING:
            jobs[repo] = lambda args=(repo, prefix, pattern): self.repository(*args)
        found = {}
        with cf.ThreadPoolExecutor(12) as pool:
            for name, job in [(n, pool.submit(f)) for n, f in jobs.items()]:
                try:
                    found[name] = job.result()
                except Exception as e:
                    found[name] = ({}, []) if name == "malicious" else []
                    self.health.append(f"FAIL {name}: {type(e).__name__} {clean(e, 120)}")
        return found


# ---------- report ----------

def section(title, lines, limit=40):
    print(f"\n## {title}: {len(lines)}")
    print("\n".join(lines[:limit]) or "- none")
    if len(lines) > limit:
        print(f"- {len(lines) - limit} more not printed")


def exploit_signals(found):
    """CVE id to the places where exploit code, a check or proof of exploitation just appeared."""
    signals = collections.defaultdict(list)
    for repo, _, _, label in SIGNALS:
        for path in found[repo]:
            for cve_id in CVE_ID.findall(path):
                signals[cve_id.upper().replace("_", "-")].append(label)
    for row in found["exploit_db"]:
        for cve_id in CVE_ID.findall(row["codes"] or ""):
            signals[cve_id].append("Exploit-DB")
    for v in found["kev"]:
        signals[v["cveID"]].append("CISA KEV")
    return signals


def report(found, top, since, until):
    signals = exploit_signals(found)
    cves = found["cves"]
    known, deltati = {c["id"] for c in cves}, {i: added for i, _, added in found["deltati"]}
    for c in cves:
        c["deltati"] = deltati.get(c["id"])
        if c["id"] in signals:
            c["points"] += 4
            c["why"] += signals[c["id"]]
            c["exploited"] |= "CISA KEV" in signals[c["id"]]
    cves.sort(key=lambda c: (-c["points"], c["id"]))

    section("CISA KEV added", [
        f"- {v['cveID']} | {v['vendorProject']} {v['product']} | {clean(v['vulnerabilityName'], 90)}"
        f" | added {v['dateAdded']}" for v in found["kev"]])
    section("New CVEs reported exploited (check each one)", [cve_line(c) for c in cves if c["exploited"]])

    products, ranked, rest = collections.defaultdict(list), [], []
    for c in cves:
        products[c["product"]].append(c)
        if c["exploited"]:
            continue
        # two per product, so one big release cannot fill the list
        (ranked if len(products[c["product"]]) < 3 and len(ranked) < top else rest).append(c)
    section(f"Other new CVEs, best {top} of {len(cves)} read", [cve_line(c) for c in ranked], top)
    high = [c for c in rest if c["score"] >= 8]
    print(f"\n## The rest scored 8 or more ({len(high)}), scan for products you know")
    print("; ".join(f"{c['id'][4:]} {clean(c['product'], 32)} {c['score']}" for c in high[:160]))

    batches = sorted(((p, g) for p, g in products.items() if p and len(g) >= 5), key=lambda b: -len(b[1]))
    section("Products with 5+ new CVEs", [
        f"- {p}: {len(g)}, max {max(c['score'] for c in g)}, e.g. {g[0]['id']}" for p, g in batches], 12)
    older = [(i, set(s)) for i, s in sorted(signals.items(), reverse=True) if i not in known and s != ["CISA KEV"]]
    older.sort(key=lambda item: item[1] == {UNTESTED})  # working exploits and checks before untested PoCs
    section("Older CVEs that just got public exploit code or a check", [
        f"- {i} | {', '.join(sorted(s))}" for i, s in older], 40)
    section("Metasploit and Exploit-DB additions", ["- " + p for p in found[SIGNALS[0][0]]] + [
        f"- EDB {e['id']} {clean(e['description'], 100)} {e['codes']}" for e in found["exploit_db"]], 25)
    section("GitHub advisories not in the CVE list above", [
        "- " + " | ".join(a) for a in found["ghsa"] if not known.intersection(a[2].split(","))], 25)
    section("New CVEs that DeltaTI has and the list above lacks", [
        f"- {i} | published {published:%Y-%m-%dT%H:%MZ} | in DeltaTI since {added:%Y-%m-%dT%H:%MZ}"
        for i, published, added in found["deltati"] if since <= published <= until and i not in known], 15)
    counts, hijacked = found["malicious"]
    section(f"Malicious packages {counts}; only some versions bad, so maybe a hijacked real package",
            ["- " + h for h in hijacked], 25)
    for repo, _, _, label in READING:
        if found[repo]:
            section(f"{label}, {repo}", [
                f"- {GITHUB}{repo}/blob/HEAD/{urllib.parse.quote(p)}" for p in found[repo]], 12)
    section("Incidents reported by the press or the victim, MENA first (lead: open the article)", [
        f"- {'MENA ' if r['country'] in MENA else ''}{r['date']} {r['country']} | {clean(r['victim'], 70)}"
        f" | {r['domain']} | {clean(r['title'], 110)} | {r['url']}" for r in found["incidents"]], 45)

    path = os.path.join(os.environ.get("RADAR_OUT", tempfile.gettempdir()), "radar_all_cves.jsonl")
    with open(path, "w") as f:
        f.writelines(json.dumps(c, default=str) + "\n" for c in cves)
    print(f"\nEvery CVE read is in {path}; grep it for a product the ranking put low.")


def print_health(health, seconds):
    bad = sum(not line.startswith("OK") for line in health)
    print(f"\n## Source health: {len(health) - bad} ok, {bad} with a problem, {seconds:.0f}s")
    print("\n".join(sorted(health)))


# ---------- history of one victim or CVE ----------

def deltati_state(cve_id):
    try:
        dates, updated = deltati_list()
    except Exception as e:
        return f"list unread ({type(e).__name__})"
    if cve_id in dates:
        return f"added {dates[cve_id][1]:%Y-%m-%dT%H:%MZ}"
    return f"not in the list of {updated:%Y-%m-%dT%H:%MZ}, which covers 8 days" if updated else "list not filled yet"


def check_cve(cve_id):
    c = read_cve(cve_id)
    if not c:
        print(f"\n## {cve_id}: rejected or reserved")
        return
    in_kev = any(v["cveID"] == cve_id for v in fetch_json(KEV)["vulnerabilities"])
    print(f"\n## {cve_id} {c['score']} {c['product']} published {c['published']}\n{c['text']}\n"
          f"Exploitation: KEV {in_kev}, SSVC {c['ssvc'] or 'not set'}\n"
          f"Origin 1: CNA {c['cna']} (record and its own pages count once)\n"
          f"Possible other origins, open them: {', '.join(c['others']) or 'none'}\n"
          f"DeltaTI: {deltati_state(cve_id)} (not an origin, it reads public CVE databases)")
    print("\n".join(c["links"][:12]))


def check_victim(name, claims, press):
    wanted = squash(name)

    def same(row):
        return len(wanted) > 3 and (wanted in squash(row["victim"]) or wanted in squash(row["domain"]))
    lines = [f"- claims: {r['victim']} {r['domain']} {r['country']} | " + "; ".join(
        f"{e.get('date')} {e.get('type')} {e.get('group') or ''}" for e in r["timeline"]) for r in claims if same(r)]
    lines += [f"- press: {r['date']} {r['victim']} | {clean(r['title'], 100)} | {r['url']}" for r in press if same(r)]
    print(f"\n## History of {name} (Cyberwatch; its claim list lags for recent weeks, "
          "so no hit does not prove a claim is new)")
    print("\n".join(lines[:12]) or "- no earlier record")


def check(terms):
    cve_ids = [t.upper() for t in terms if re.fullmatch(r"CVE-\d{4}-\d{4,}", t, re.I)]
    names = [t for t in terms if t.upper() not in cve_ids]
    for cve_id in cve_ids:
        check_cve(cve_id)
    if names:
        claims, press = (fetch_json(CYBERWATCH + f) for f in ("inventory.json", "cyberattacks.json"))
        for name in names:
            check_victim(name, claims, press)


# ---------- command line ----------

def window(since_text, until_text):
    """(start, end, warnings) with the overlap added and the length capped."""
    until, warnings = when(until_text) if until_text else dt.datetime.now(UTC), []
    try:
        since = when(since_text) - OVERLAP
    except (AttributeError, ValueError):
        since = until - dt.timedelta(hours=30)
        warnings.append("WARN no usable --since, used the last 30 hours")
    if until - since > MAX_WINDOW:
        since = until - MAX_WINDOW
        warnings.append(f"WARN window cut to {MAX_WINDOW.days} days")
    return since, until, warnings


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--since", help="start of the last run that finished, UTC")
    parser.add_argument("--until", help="end of the window, UTC (default: now)")
    parser.add_argument("--top", type=int, default=40, help="CVEs listed in full")
    parser.add_argument("--check", nargs="+", metavar="NAME", help="victim names, domains or CVE ids to look up")
    args = parser.parse_args()
    if args.check:
        check(args.check)
        return
    started = time.monotonic()
    since, until, warnings = window(args.since, args.until)
    print(f"Window {since.isoformat()[:16]} to {until.isoformat()[:16]} UTC "
          "(2 hours of overlap; repeats of items already sent are expected)")
    with tempfile.TemporaryDirectory() as tmp:
        radar = Radar(since, until, tmp)
        radar.health += warnings
        found = radar.read_all()
    report(found, args.top, since, until)
    print_health(radar.health, time.monotonic() - started)


if __name__ == "__main__":
    main()
