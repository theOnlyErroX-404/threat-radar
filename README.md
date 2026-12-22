# threat-radar

A single-file collector for threat intelligence leads. It reads 32 public data sources, almost all of them official repositories on GitHub, and prints what is new inside a time window. Python 3.11 or later and git, no packages to install, no keys.

## Use

```
python3 -I collect.py --since 2026-12-21T06:30Z
python3 -I collect.py --check example.com CVE-2026-12345
```

`--since` is the start of the last run that finished. The collector goes back 2 more hours, keeps no state, and covers up to 8 days, so a run that fails loses nothing. A run takes about 10 seconds.

`--check` prints earlier extortion claims and press reports for a victim, or the full facts on a CVE.

## What it reads

| Area | Sources |
| --- | --- |
| Vulnerabilities | CVE List, CISA KEV, CISA ICS advisories, GitHub advisories, RustSec, the DeltaTI list |
| Exploit signals | Metasploit, Nuclei, Exploit-DB, PoC-in-GitHub, Google security research |
| Malicious packages | OpenSSF malicious-packages, package-campaigns |
| Reported attacks | Cyberwatch by Casualtek |
| Detection and malware | Sigma, Maltrail, ransomware notes by ThreatLabz |
| Research indicators | Unit 42, ESET, Talos, Bitdefender, Sophos, Volexity, Huntress, HarfangLab, eSentire, Wiz, Elastic, Rapid7, Sekoia, Dr.Web, APT_REPORT |

## Reading the output

- The order is a reading order, not a verdict. Open the primary page before using an item.
- A CVE record and the page of the CNA that issued it count as one origin.
- "in DeltaTI since" means that DeltaTI held the CVE by that time. DeltaTI reads public CVE databases, so it is not a second origin.
- PoC repositories are untested and can be fake or malicious.
- An extortion claim is only a claim until the victim or an authority confirms it.
- The last section lists the health of every source.

## The DeltaTI list

DeltaTI needs a sign-in, so `deltati_list.py` runs as a GitHub job twice a day and publishes [`deltati.json`](https://github.com/theOnlyErroX-404/threat-radar/blob/data/deltati.json) on the `data` branch. The collector reads that file like any other source.

- It holds only CVE ids, the time each was published and the time DeltaTI added it.
- It covers CVEs published in the last 8 days that DeltaTI took from NVD or the CVE List and marks TLP:CLEAR. Nothing from its other feeds is read into the list.
- The job signs in with a read-only TAXII token, kept in the repository secret `DELTATI_TAXII_TOKEN`. The token opens DeltaTI's TAXII feed and nothing else.
- A failed run publishes nothing, so the last good list stays. The collector shows its age and reports it as OLD after 30 hours.

## Tests

```
python3 -m unittest
```

They run offline and cover the CVE rules, the time window, the reading of git history and the DeltaTI list, which is tested against a fake DeltaTI on this computer.

## Data terms

This repository holds code and the DeltaTI list of CVE ids and dates, no other source data. Each source keeps its own terms. Cyberwatch is CC BY-NC 4.0, so cite the original article and do not use its data commercially.
