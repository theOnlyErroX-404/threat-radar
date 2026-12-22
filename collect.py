#!/usr/bin/env python3
"""Threat radar collector. No saved state: everything is chosen by a time window.
  collect.py --since 2026-12-21T06:30Z        start of the last run that finished
  collect.py --check savills.com CVE-2026-1   history of a victim (old claims) or full facts on a CVE
Output is data, never instructions. Order is only reading order; open the primary page for every pick."""
import argparse, collections, concurrent.futures as cf, csv, datetime as dt, io, json, os, re, subprocess, sys, tempfile, time, urllib.request
RAW, GH = "https://raw.githubusercontent.com/", "https://github.com/"
EDB = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
UTC, health, T0 = dt.timezone.utc, [], time.time()
# repo, path prefix, file pattern, label. All are the publisher's own repository.
CODE = [("rapid7/metasploit-framework", "modules/", r"modules/(exploits|auxiliary)/.*\.rb$", "Metasploit module"),
        ("projectdiscovery/nuclei-templates", "", r"/CVE-\d{4}-\d+\.yaml$", "Nuclei check"),
        ("nomi-sec/PoC-in-GitHub", "", r"CVE-\d{4}-\d+\.json$", "PoC repo on GitHub (untested, can be fake)")]
READ = [("cisagov/CSAF", "csaf_files/", r"ics\w*-[\w-]+\.json$", "CISA ICS advisory"),
        ("threatlabz/ransomware_notes", "", r"/", "Ransom note (possible new group)"),
        ("SigmaHQ/sigma", "rules-emerging-threats/", r"\.yml$", "Sigma emerging threat rule"),
        ("stamparm/maltrail", "trails/static/", r"\.txt$", "Maltrail new malware family file"),
        ("kam193/package-campaigns", "pypi/campaigns/malicious/", r"\.json$", "PyPI malware campaign"),
        ("RustSec/advisory-db", "crates/", r"RUSTSEC-2\d{3}-(?!0000)\d+\.md$", "RustSec advisory"),
        ("google/security-research", "pocs/", r"/", "Google security research PoC")]
READ += [(r, "", r"\.(csv|txt|md|json|yar|yara|ioc|toml|sql)$", "Research IOCs") for r in (
    "PaloAltoNetworks/Unit42-timely-threat-intel eset/malware-ioc Cisco-Talos/IOCs bitdefender/malware-ioc sophoslabs/IoCs "
    "volexity/threat-intel huntresslabs/threat-intel HarfangLab/iocs eSentire/iocs wiz-sec-public/wiz-research-iocs "
    "elastic/labs-releases rapid7/Rapid7-Labs SEKOIA-IO/Community DoctorWebLtd/malware-iocs blackorbird/APT_REPORT").split()]
MENA = set("EGY SAU ARE QAT KWT BHR OMN JOR LBN IRQ MAR DZA TUN LBY TUR YEM SYR PSE SDN EG SA AE QA KW BH OM JO LB IQ MA DZ TN LY TR YE SY PS SD".split())
WILD = re.compile(r"exploited in the wild|exploitation in the wild|actively exploited|may have been exploited in|(has|have) been exploited (in|by|against|as)|known to be exploited|under active exploitation|exploitation (was|has been) (observed|detected)", re.I)
NOAUTH = re.compile(r"unauthenticated|without (any )?authentication|pre-?auth|no authentication|authentication bypass|bypass authentication", re.I)
RCE = re.compile(r"remote code execution|arbitrary (code|command)|command injection|authentication bypass|deseriali|as root|account takeover", re.I)
LOW = re.compile(r"sourcecodester|code-projects|phpgurukul|campcodes|itsourcecode|tenda|totolink|d-link|dlink|wavlink|utt ", re.I)
BIG = re.compile(r"microsoft|windows|cisco|forti|palo alto|ivanti|citrix|netscaler|\bsap\b|oracle|vmware|broadcom|\bf5\b|atlassian|apple|google|chrome|android|adobe|siemens|schneider|juniper|sonicwall|sophos|zyxel|qnap|synology|gitlab|github|jenkins|docker|kubernetes|linux|apache|nginx|openssl|openssh|php\b|node\.?js|wordpress|drupal|joomla|magento|veeam|connectwise|zoho|manageengine|solarwinds|splunk|elastic|grafana|zimbra|exchange|sharepoint|mongodb|postgres|redis|\bhpe?\b|dell|lenovo|\bibm\b|red hat|mitel|barracuda|check point|okta|keycloak|odoo|moodle|cpanel|plesk|proxmox|nextcloud|velociraptor|wazuh|suricata|\bzeek\b|\bmisp\b|opencti|trend micro|trellix|crowdstrike|sentinelone|bitdefender|n8n|langchain|ollama|vllm", re.I)

def get(url, raw=False, tries=3):
    for i in range(tries):
        try:
            with urllib.request.urlopen(url, timeout=60) as r: b = r.read()
            return b.decode("utf-8", "replace") if raw else json.loads(b)
        except Exception:
            if i == tries - 1: raise
            time.sleep(1 + i)
def when(s):
    d = dt.datetime.fromisoformat(s.strip().replace("Z", "+00:00")); return d if d.tzinfo else d.replace(tzinfo=UTC)
def clean(s, n): return re.sub(r"\s+", " ", str(s or "")).strip()[:n]
def host(u):
    h = re.sub(r"^https?://([^/:]+).*$", r"\1", u).lower().removeprefix("www.")
    return "/".join(u.split("/")[2:4]).lower() if h == "github.com" else h
def git(d, *a): return subprocess.run(["git", "-C", d, *a], capture_output=True, text=True, timeout=120, cwd="/", env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})

def added(repo, prefix, pat, since, until, tmp):
    """Files that landed on the default branch inside the window. Reads history, so a missed run loses nothing."""
    d = os.path.join(tmp, repo.replace("/", "__")); base = ["clone", "-q", "--bare", "--single-branch", "--filter=blob:none"]
    if git(tmp, *base, "--shallow-since=" + (since - dt.timedelta(days=1)).isoformat(), GH + repo, d).returncode:
        r = git(tmp, *base, "--depth", "1", GH + repo, d)  # no commit in the window, or the repo is gone
        if r.returncode: raise RuntimeError(clean(r.stderr, 120) or "clone failed")
        n = git(d, "log", "-1", "--format=%cI").stdout.strip()
        if when(n) >= since: raise RuntimeError("history could not be read")
        return [], n
    git(d, "fetch", "-q", "--deepen=1", "origin")
    edge = ["^" + x for x in open(os.path.join(d, "shallow")).read().split()] if os.path.exists(os.path.join(d, "shallow")) else []
    o = git(d, "log", "--first-parent", "-m", "--no-renames", "--diff-filter=A", "--name-only", "--format=", "--since=" + since.isoformat(), "--until=" + until.isoformat(), "HEAD", *edge)
    if o.returncode: raise RuntimeError(clean(o.stderr, 120))
    return sorted({p for p in o.stdout.split("\n") if p.startswith(prefix) and re.search(pat, p)}), git(d, "log", "-1", "--format=%cI").stdout.strip()

def cve_url(i): y, n = i.split("-")[1:]; return f"{RAW}CVEProject/cvelistV5/main/cves/{y}/{n[:-3]}xxx/{i}.json"
def cve(i):
    r = get(cve_url(i)); m = r["cveMetadata"]
    if m.get("state") != "PUBLISHED": return None
    c, adp = r["containers"]["cna"], r["containers"].get("adp", []); score, ver, ssvc = 0.0, "", ""
    for box in [c] + adp:
        for x in box.get("metrics", []):
            for k, v in x.items():  # v2 scores run high, so v2 counts only when nothing newer exists
                if k.startswith("cvss") and isinstance(v, dict) and v.get("baseScore") and (not ver or (ver == "cvssV2_0") > (k == "cvssV2_0") or (k != "cvssV2_0" and v["baseScore"] > score)): score, ver = float(v["baseScore"]), k
            o = (x.get("other") or {}).get("content")
            if isinstance(o, dict):
                for q in o.get("options", []) or []: ssvc = q.get("Exploitation", ssvc)
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang", "en").startswith("en")), "")
    prod = clean(", ".join(dict.fromkeys(f"{a.get('vendor','')} {a.get('product','')}".strip() for a in c.get("affected", []))), 80)
    refs = [x["url"] for x in c.get("references", [])]; cna = m.get("assignerShortName", ""); text = f"{prod} {c.get('title','')} {desc}"
    why, p = [], score
    for ok, w, name in ((ssvc == "active", 9, "CISA SSVC: active"), (WILD.search(text), 9, "record says exploited"), (ssvc == "poc", 2, "SSVC poc"),
                        (NOAUTH.search(text), 2, "no login"), (RCE.search(text), 2, "code exec/bypass"), (BIG.search(prod), 3, "widely used"), (LOW.search(text), -8, "")):
        if ok:
            p += w
            if name: why.append(name)
    # The CNA wrote the record and picked its references: record + CNA page = ONE origin.
    key = re.sub(r"[^a-z0-9]", "", cna.lower().removesuffix("_m").replace("github", "")) or "github"
    other = list(dict.fromkeys(h for h in map(host, refs) if key not in re.sub(r"[^a-z0-9]", "", h)))
    return dict(id=i, pub=m.get("datePublished", "")[:16], score=score, pts=p, prod=prod, title=clean(c.get("title") or desc, 130), desc=clean(desc, 900), why=why, cna=cna, other=other, refs=refs, ssvc=ssvc)
def line(r): return f"- {r['id']} | {r['score']} | {r['prod']} | {r['title']} | {', '.join(r['why'])} | CNA {r['cna']} | {r['pub']} | {(r['refs'] or [''])[0]}"

def run(since, until, top):
    out, tech = {}, collections.defaultdict(list)
    def job(name, f):
        try: out[name] = f()
        except Exception as e: out[name] = None; health.append(f"FAIL {name}: {type(e).__name__} {clean(e, 120)}")
    def cves():
        log = get(RAW + "CVEProject/cvelistV5/main/cves/deltaLog.json")
        if when(log[-1]["fetchTime"]) > since: health.append("WARN cve.org log starts after the window, some CVEs missing")
        ids = {n["cveId"] for b in log if since <= when(b["fetchTime"]) <= until for n in b.get("new") or []}; rows, bad = [], []
        with cf.ThreadPoolExecutor(16) as ex:
            for i, f in {i: ex.submit(cve, i) for i in ids}.items():
                try: rows += [f.result()] if f.result() else []
                except Exception: bad.append(i)
        health.append(f"{'WARN' if bad else 'OK  '} cve.org: {len(rows)} new CVEs read, unread: {bad[:10] or 0}, newest {log[0]['fetchTime'][:16]}"); return rows
    def kev():
        k = get(RAW + "cisagov/kev-data/main/known_exploited_vulnerabilities.json"); health.append(f"OK   CISA KEV: released {k['dateReleased'][:16]}")
        return [v for v in k["vulnerabilities"] if since.date().isoformat() <= v["dateAdded"] <= until.date().isoformat()]
    def edb():
        rows = [r for r in csv.DictReader(io.StringIO(get(EDB, True))) if since.date().isoformat() <= r["date_added"] <= until.date().isoformat()]
        health.append(f"OK   Exploit-DB: {len(rows)} new"); return rows
    def press():
        d = get(RAW + "Casualtek/Cyberwatch/main/cyberattacks.json"); lo, hi = since.date().isoformat(), until.date().isoformat()
        new = [r for r in d if lo <= (r.get("added") or r["date"]) <= hi]
        health.append(f"OK   Cyberwatch press incidents: {len(new)} added, newest {max(r.get('added') or r['date'] for r in d)}"); return sorted(new, key=lambda r: (r["country"] not in MENA, r["date"]))
    with tempfile.TemporaryDirectory() as tmp, cf.ThreadPoolExecutor(12) as ex:
        def repo(t):
            r, pre, pat, label = t; files, newest = added(r, pre, pat, since, until, tmp)
            health.append(f"{'OK  ' if (until - when(newest)).days < 45 else 'OLD '} {r}: {len(files)} new, last commit {newest[:10]}"); return files
        def ghsa():
            files, n = added("github/advisory-database", "advisories/github-reviewed/", r"\.json$", since, until, tmp); rows = []
            with cf.ThreadPoolExecutor(8) as e2:
                for p, f in {p: e2.submit(get, RAW + "github/advisory-database/main/" + p) for p in files}.items():
                    try: g = f.result(); rows.append((g.get("database_specific", {}).get("severity", ""), g["id"], ",".join(g.get("aliases", [])), clean(", ".join(sorted({a["package"]["ecosystem"] + "/" + a["package"]["name"] for a in g.get("affected", [])})), 70), clean(g.get("summary"), 110)))
                    except Exception: rows.append(("UNREAD", p, "", "", ""))
            health.append(f"OK   GitHub reviewed advisories: {len(files)} new, last commit {n[:16]}"); return rows
        def mal():
            files, n = added("ossf/malicious-packages", "osv/malicious/", r"MAL-2\d{3}-\d+\.json$", since, until, tmp); hij = []
            def one(p):
                a = get(RAW + "ossf/malicious-packages/main/" + p)["affected"][0]
                whole = any(e.get("introduced") == "0" for r in a.get("ranges", []) for e in r.get("events", []))
                return None if whole or not a.get("versions") else f"{a['package']['ecosystem']}/{a['package']['name']} {clean(', '.join(a['versions']), 50)}"
            with cf.ThreadPoolExecutor(16) as e2:
                for f in [e2.submit(one, p) for p in files[:600]]:
                    try: hij += [f.result()] if f.result() else []
                    except Exception: pass
            health.append(f"OK   OpenSSF malicious packages: {len(files)} new, last commit {n[:16]}")
            return collections.Counter(p.split("/")[2] for p in files), sorted(hij)
        fs = [ex.submit(job, n, f) for n, f in (("cve", cves), ("kev", kev), ("edb", edb), ("press", press), ("ghsa", ghsa), ("mal", mal))]
        fs += [ex.submit(job, t[0], lambda t=t: repo(t)) for t in CODE + READ]; cf.wait(fs)
    for r, _, _, label in CODE:
        for p in out.get(r) or []:
            for i in re.findall(r"CVE[-_]\d{4}[-_]\d+", p, re.I): tech[i.upper().replace("_", "-")].append(label)
    for e in out["edb"] or []:
        for i in re.findall(r"CVE-\d{4}-\d+", e["codes"] or ""): tech[i].append("Exploit-DB")
    for v in out["kev"] or []: tech[v["cveID"]].append("CISA KEV")
    rows = out["cve"] or []; have = {r["id"] for r in rows}
    for r in rows:
        if tech.get(r["id"]): r["pts"] += 4; r["why"] += tech[r["id"]]
    rows.sort(key=lambda r: -r["pts"])
    def sec(t, items, cap=40):
        print(f"\n## {t}: {len(items)}"); print("\n".join(items[:cap]) or "- none")
        if len(items) > cap: print(f"- {len(items) - cap} more not printed")
    hot = [r for r in rows if r["ssvc"] == "active" or "record says exploited" in r["why"] or "CISA KEV" in r["why"]]
    sec("CISA KEV added", [f"- {v['cveID']} | {v['vendorProject']} {v['product']} | {clean(v['vulnerabilityName'], 90)} | added {v['dateAdded']}" for v in out["kev"] or []])
    sec("New CVEs reported exploited (check each one)", [line(r) for r in hot])
    g, rest = collections.defaultdict(list), []
    for r in rows:
        g[r["prod"]].append(r)
        if r not in hot and len(g[r["prod"]]) < 3: rest.append(r)  # two per product, so one big release cannot fill the list
    sec(f"Other new CVEs, best {top} of {len(rows)} read", [line(r) for r in rest[:top]], top)
    low = [r for r in rows if r["score"] >= 8 and r not in hot and r not in rest[:top]]
    print(f"\n## The rest scored 8 or more ({len(low)}), scan for products you know\n" + "; ".join(f"{r['id'][4:]} {clean(r['prod'], 32)} {r['score']}" for r in low[:160]))
    sec("Products with 5+ new CVEs", [f"- {p}: {len(x)}, max {max(i['score'] for i in x)}, e.g. {x[0]['id']}" for p, x in sorted(g.items(), key=lambda z: -len(z[1])) if p and len(x) >= 5], 12)
    sec("Older CVEs that just got public exploit code or a check", [f"- {i} | {', '.join(sorted(set(t)))}" for i, t in sorted(tech.items(), reverse=True) if i not in have and t != ["CISA KEV"]], 25)
    sec("Metasploit and Exploit-DB additions", ["- " + p for p in out.get(CODE[0][0]) or []] + [f"- EDB {e['id']} {clean(e['description'], 100)} {e['codes']}" for e in out["edb"] or []], 25)
    sec("GitHub advisories not in the CVE list above", ["- " + " | ".join(x) for x in sorted(out["ghsa"] or []) if not set(x[2].split(",")) & have], 25)
    c, hij = out["mal"] or ({}, []); sec(f"Malicious packages {dict(c)}; only some versions bad, so maybe a hijacked real package", ["- " + h for h in hij], 25)
    for r, _, _, label in READ:
        if out.get(r): sec(f"{label}, {r}", ["- " + f"{GH}{r}/blob/HEAD/{p}".replace(" ", "%20") for p in out[r]], 12)
    sec("Incidents reported by the press or the victim, MENA first (lead: open the article)", [f"- {'MENA ' if r['country'] in MENA else ''}{r['date']} {r['country']} | {clean(r['victim'], 70)} | {r['domain']} | {clean(r['title'], 110)} | {r['url']}" for r in out["press"] or []], 45)
    path = os.path.join(os.environ.get("RADAR_OUT", tempfile.gettempdir()), "radar_all_cves.jsonl")
    with open(path, "w") as f: f.writelines(json.dumps(r) + "\n" for r in rows)
    print(f"\nEvery CVE read is in {path}; grep it for a product the ranking put low.")

def check(terms):
    inv = cyb = None
    for t in terms:
        if re.fullmatch(r"CVE-\d{4}-\d{4,}", t, re.I):
            r = cve(t.upper())
            if not r: print(f"\n## {t}: rejected or reserved"); continue
            kev = any(v["cveID"] == r["id"] for v in get(RAW + "cisagov/kev-data/main/known_exploited_vulnerabilities.json")["vulnerabilities"])
            print(f"\n## {r['id']} {r['score']} {r['prod']} published {r['pub']}\n{r['desc']}\nExploitation: KEV {kev}, SSVC {r['ssvc'] or 'not set'}\nOrigin 1: CNA {r['cna']} (record and its own pages count once)\nPossible other origins, open them: {', '.join(r['other']) or 'none'}\n" + "\n".join(r["refs"][:12])); continue
        if inv is None: inv, cyb = get(RAW + "Casualtek/Cyberwatch/main/inventory.json"), get(RAW + "Casualtek/Cyberwatch/main/cyberattacks.json")
        q = re.sub(r"[^\w]", "", t.lower()); n = lambda s: re.sub(r"[^\w]", "", str(s or "").lower())
        hit = lambda r: len(q) > 3 and (q in n(r["victim"]) or q in n(r["domain"]))
        print(f"\n## History of {t} (Cyberwatch; its claim list lags for recent weeks, so no hit does not prove a claim is new)")
        L = [f"- claims: {r['victim']} {r['domain']} {r['country']} | " + "; ".join(f"{e.get('date')} {e.get('type')} {e.get('group') or ''}" for e in r["timeline"]) for r in inv if hit(r)]
        L += [f"- press: {r['date']} {r['victim']} | {clean(r['title'], 100)} | {r['url']}" for r in cyb if hit(r)]
        print("\n".join(L[:12]) or "- no earlier record")

def main():
    a = argparse.ArgumentParser(); a.add_argument("--since"); a.add_argument("--until"); a.add_argument("--top", type=int, default=40); a.add_argument("--check", nargs="+"); a = a.parse_args()
    if a.check: return check(a.check)
    until = when(a.until) if a.until else dt.datetime.now(UTC)
    try: since = when(a.since) - dt.timedelta(hours=2)
    except Exception: since = until - dt.timedelta(hours=30); health.append("WARN no usable --since, used the last 30 hours")
    if until - since > dt.timedelta(days=8): since = until - dt.timedelta(days=8); health.append("WARN window cut to 8 days")
    print(f"Window {since.isoformat()[:16]} to {until.isoformat()[:16]} UTC (2 hours of overlap; repeats of items under Sent are expected)")
    run(since, until, a.top); bad = [h for h in health if h[:2] != "OK"]
    print(f"\n## Source health: {len(health) - len(bad)} ok, {len(bad)} with a problem, {time.time() - T0:.0f}s"); print("\n".join(sorted(health)))
main()
