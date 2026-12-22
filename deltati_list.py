#!/usr/bin/env python3
"""Writes the public list of CVEs that are new in DeltaTI: CVE ids and dates, nothing else.

  DELTATI_TAXII_TOKEN=... deltati_list.py deltati.json

Reads DeltaTI's TAXII feed with a read-only token. The logs of this job are public, so it prints
only its own fixed messages, never anything the server sent. On any failure it writes no file, and
the last good list stays published.
"""
import datetime as dt
import http.client
import json
import os
import re
import ssl
import sys
import time
import urllib.parse

HOST = "api.deltati.io"  # fixed here, so the token cannot be sent anywhere else
VULNERABILITIES = "/taxii/api/collections/63d5f156-a80e-51ed-8710-b52e84d9ab50/objects"
TLP_CLEAR = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
PUBLIC_SOURCES = {"NVD", "CVEProject"}  # DeltaTI's other feeds can restrict sharing
WINDOW = dt.timedelta(days=8)  # as far back as the collector ever looks
PAGE_SIZE = 1000
MAX_PAGES = 100  # DeltaTI allows 250 requests in 5 minutes
MAX_PAGE_BYTES = 64 * 1024 * 1024
TOKEN = re.compile(r"dti_taxii_[A-Za-z0-9_-]{20,100}", re.ASCII)
CVE_ID = re.compile(r"CVE-(?:1999|20\d\d)-\d{4,7}", re.ASCII)


class Problem(Exception):
    """A failure whose text is ours and safe to print."""


def connect():
    return http.client.HTTPSConnection(HOST, timeout=60, context=ssl.create_default_context())


def read_page(token, query, tries=3):
    """One page of the feed. Redirects are not followed: they would carry the token away."""
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/taxii+json;version=2.1",
               "User-Agent": "threat-radar"}
    for attempt in range(1, tries + 1):
        conn = connect()
        try:
            conn.request("GET", f"{VULNERABILITIES}?{urllib.parse.urlencode(query)}", headers=headers)
            reply = conn.getresponse()
            status, body = reply.status, reply.read(MAX_PAGE_BYTES + 1)
        except (OSError, http.client.HTTPException):
            status, body = 0, b""
        finally:
            conn.close()
        if status == 200:
            break
        if status == 401:
            raise Problem("DeltaTI refused the token: it is wrong, expired or revoked")
        if attempt == tries or status not in (0, 429, 500, 502, 503, 504):
            raise Problem(f"DeltaTI answered HTTP {status}" if status else "DeltaTI could not be reached")
        time.sleep(20 * attempt)
    if len(body) > MAX_PAGE_BYTES:
        raise Problem("a page was too large")
    try:
        page = json.loads(body)
        return page.get("objects") or [], page["next"] if page.get("more") else None
    except (ValueError, AttributeError, KeyError):
        raise Problem("a page was not valid TAXII") from None


def read_feed(token, since):
    """Every vulnerability object added to DeltaTI after `since`."""
    query, objects = {"limit": PAGE_SIZE, "added_after": since.strftime("%Y-%m-%dT%H:%M:%SZ")}, []
    for _ in range(MAX_PAGES):
        page, cursor = read_page(token, query)
        objects += page
        if cursor is None:
            return objects
        query["next"] = cursor
    raise Problem("there were more pages than expected")


def moment(text):
    """A date from the feed, or None. Only the date leaves here, never the text it came in."""
    try:
        value = dt.datetime.fromisoformat(text)
        return value.astimezone(dt.timezone.utc) if value.tzinfo else None
    except (TypeError, ValueError):
        return None


def public_rows(objects, since, until):
    """Ids and dates of CVEs published after `since`, from public CVE databases and marked TLP:CLEAR.

    DeltaTI holds one entry per database for the same CVE, so the earliest dates count. An old CVE that
    was only edited lately also enters DeltaTI as a new entry: its published date keeps it out.
    """
    dates = {}
    for item in objects:
        if not isinstance(item, dict):
            continue
        cve_id, published, added = item.get("name"), moment(item.get("created")), moment(item.get("x_deltati_added"))
        if (item.get("type") == "vulnerability" and isinstance(cve_id, str) and CVE_ID.fullmatch(cve_id)
                and item.get("object_marking_refs") == [TLP_CLEAR]
                and item.get("x_deltati_source") in PUBLIC_SOURCES and published and added):
            before = dates.get(cve_id, (published, added))
            dates[cve_id] = min(before[0], published), min(before[1], added)
    return [{"id": cve_id, "published": f"{published:%Y-%m-%dT%H:%MZ}", "added": f"{added:%Y-%m-%dT%H:%MZ}"}
            for cve_id, (published, added) in sorted(dates.items(), key=lambda d: (d[1][1], d[0]))
            if since <= published <= until and added <= until]


def write_list(path, rows, now):
    """One CVE per line, written whole or not at all."""
    lines = ",\n".join("  " + json.dumps(row) for row in rows)
    with open(path + ".part", "w", encoding="ascii") as f:
        f.write(f'{{"updated": "{now:%Y-%m-%dT%H:%MZ}", "cves": [\n{lines}\n]}}\n')
    os.replace(path + ".part", path)


def main():
    token = os.environ.get("DELTATI_TAXII_TOKEN", "").strip()
    if not token:
        print("::notice::The secret DELTATI_TAXII_TOKEN is not set yet, so nothing was read")
        return 0
    try:
        if not TOKEN.fullmatch(token):
            raise Problem("DELTATI_TAXII_TOKEN is not a DeltaTI TAXII token (they start with dti_taxii_)")
        now = dt.datetime.now(dt.timezone.utc)
        rows = public_rows(read_feed(token, now - WINDOW), now - WINDOW, now)
        if not rows:  # new CVEs are published every day, so an empty week means something broke
            raise Problem("no new CVE in 8 days, so the last good list was kept")
        write_list(sys.argv[1], rows, now)
    except Problem as e:
        print(f"::error::{e}")
        return 1
    except Exception as e:  # a traceback could show what the server sent
        print(f"::error::Unexpected {type(e).__name__}")
        return 1
    print("The list was written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
