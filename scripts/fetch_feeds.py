#!/usr/bin/env python3
"""
Ridz' // THE SENTINEL INITIATIVE — threat feed updater.

Run by the GitHub Action every 6 hours (or locally: `python scripts/fetch_feeds.py`).
Uses only the Python standard library. Writes:
  data/cves.json  - recent HIGH/CRITICAL CVEs from NVD, flagged with CISA KEV + FIRST EPSS
  data/kev.json   - latest additions to the CISA Known Exploited Vulnerabilities catalogue
  data/news.json  - security headlines (title + link only) from RSS/Atom feeds
  data/vendors.json - Vendor Watch: recent high/critical CVEs + KEV entries per vendor in data/watchlist.json
  data/meta.json  - last update time and per-source status

If a source fails, its previous file is kept so the site never goes blank.
Optional: set NVD_API_KEY (repo secret) for higher NVD rate limits.
"""
import json
import os
import sys
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
UA = "SentinelInitiative-FeedBot/1.0 (+https://github.com/)"

CVE_DAYS = 7          # how far back to look for new CVEs
CVE_MIN_SCORE = 7.0   # keep HIGH and CRITICAL only
CVE_MAX = 300
KEV_MAX = 60
NEWS_DAYS = 14
VENDOR_DAYS = 90      # Vendor Watch window for NVD keyword searches (NVD max 120)
VENDOR_CVE_MAX = 20
KEV_WATCH_YEARS = 3
KEV_WATCH_PER_VENDOR = 25
NEWS_PER_SOURCE = 15
NEWS_MAX = 80

# Edit this list to choose your news sources.
NEWS_FEEDS = {
    "CISA Advisories": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "SANS ISC": "https://isc.sans.edu/rssfeed_full.xml",
    "Krebs on Security": "https://krebsonsecurity.com/feed/",
}

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"

status = {}


def log(*a):
    print(*a, file=sys.stderr, flush=True)


def get(url, headers=None, timeout=60, retries=3):
    h = {"User-Agent": UA, "Accept": "*/*"}
    h.update(headers or {})
    last = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers=h)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except Exception as e:  # noqa: BLE001
            last = e
            log(f"  retry {attempt + 1}/{retries} for {url[:90]}: {e}")
            time.sleep(6 * (attempt + 1))
    raise last


def load_prev(name, default):
    try:
        return json.loads((DATA / name).read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return default


def save(name, obj):
    (DATA / name).write_text(json.dumps(obj, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------- KEV
def fetch_kev():
    data = json.loads(get(KEV_URL))
    vulns = data.get("vulnerabilities", [])
    all_ids = {v["cveID"] for v in vulns}
    meta = {v["cveID"]: v for v in vulns}
    vulns.sort(key=lambda v: v.get("dateAdded", ""), reverse=True)
    items = [{
        "cveID": v.get("cveID"),
        "vendorProject": v.get("vendorProject"),
        "product": v.get("product"),
        "vulnerabilityName": v.get("vulnerabilityName"),
        "dateAdded": v.get("dateAdded"),
        "dueDate": v.get("dueDate"),
        "ransomware": v.get("knownRansomwareCampaignUse", "Unknown"),
    } for v in vulns[:KEV_MAX]]
    return {"count": len(vulns), "catalogVersion": data.get("catalogVersion"), "items": items}, all_ids, meta, vulns


def slim_kev(v):
    return {"cveID": v.get("cveID"), "vendorProject": v.get("vendorProject"), "product": v.get("product"),
            "vulnerabilityName": v.get("vulnerabilityName"), "dateAdded": v.get("dateAdded"),
            "dueDate": v.get("dueDate"), "ransomware": v.get("knownRansomwareCampaignUse", "Unknown")}


def matches(vendor, text):
    t = (text or "").lower()
    return any(m.lower() in t for m in vendor.get("match", [vendor["name"]]))


def kev_for_vendors(watch, vulns):
    cutoff = (datetime.now(timezone.utc) - timedelta(days=365 * KEV_WATCH_YEARS)).strftime("%Y-%m-%d")
    out = {}
    for v in watch:
        hits = [slim_kev(k) for k in vulns if k.get("dateAdded", "") >= cutoff
                and matches(v, f"{k.get('vendorProject', '')} {k.get('product', '')}")]
        out[v["key"]] = hits[:KEV_WATCH_PER_VENDOR]
    return out


# ---------------------------------------------------------------- NVD
def pick_cvss(metrics):
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        arr = metrics.get(key) or []
        if arr:
            primary = next((m for m in arr if m.get("type") == "Primary"), arr[0])
            d = primary.get("cvssData", {})
            return d.get("baseScore"), d.get("baseSeverity"), d.get("vectorString")
    return None, None, None


def vendor_product(cve):
    for conf in cve.get("configurations", []) or []:
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                parts = m.get("criteria", "").split(":")
                if len(parts) > 4:
                    nice = lambda s: s.replace("_", " ").replace("\\", "").title() if s not in ("*", "-") else ""
                    return nice(parts[3]), nice(parts[4])
    return "", ""


def slim_cve(c, kev_ids, kev_meta):
    score, sev, vec = pick_cvss(c.get("metrics", {}))
    if score is None:
        return None
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
    vendor, product = vendor_product(c)
    cid = c.get("id")
    if not vendor and cid in kev_meta:
        vendor, product = kev_meta[cid].get("vendorProject", ""), kev_meta[cid].get("product", "")
    return {
        "id": cid, "published": (c.get("published") or "")[:19] + "Z",
        "score": score, "severity": sev, "vector": vec,
        "description": desc[:320] + ("…" if len(desc) > 320 else ""),
        "vendor": vendor, "product": product,
        "kev": cid in kev_ids, "epss": None,
        "url": f"https://nvd.nist.gov/vuln/detail/{cid}",
    }


def nvd_headers():
    key = os.environ.get("NVD_API_KEY", "").strip()
    return ({"apiKey": key} if key else {}), (1 if key else 7)


def fetch_vendor(v, kev_ids, kev_meta):
    """Newest high/critical CVEs for one vendor via NVD keywordSearch (results come oldest-first, so read the tail)."""
    headers, pause = nvd_headers()
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=VENDOR_DAYS)
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    base = {"keywordSearch": v.get("nvd") or v["name"], "pubStartDate": start.strftime(fmt), "pubEndDate": end.strftime(fmt)}
    first = json.loads(get(f"{NVD_URL}?{urllib.parse.urlencode({**base, 'resultsPerPage': 1})}", headers=headers, timeout=90))
    total = first.get("totalResults", 0)
    if not total:
        return []
    time.sleep(pause)
    per = 200
    page = json.loads(get(f"{NVD_URL}?{urllib.parse.urlencode({**base, 'resultsPerPage': per, 'startIndex': max(0, total - per)})}",
                          headers=headers, timeout=90))
    out = [x for x in (slim_cve(r.get("cve", {}), kev_ids, kev_meta) for r in page.get("vulnerabilities", [])) if x and x["score"] >= CVE_MIN_SCORE]
    out.sort(key=lambda x: (x["published"], x["score"]), reverse=True)
    return out[:VENDOR_CVE_MAX]


def fetch_nvd(kev_ids, kev_meta):
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=CVE_DAYS)
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    headers, pause = nvd_headers()  # NVD: 5 req / 30s without key

    out, idx, total = [], 0, None
    while total is None or idx < total:
        q = urllib.parse.urlencode({
            "pubStartDate": start.strftime(fmt), "pubEndDate": end.strftime(fmt),
            "resultsPerPage": 2000, "startIndex": idx, "noRejected": "",
        })
        page = json.loads(get(f"{NVD_URL}?{q}", headers=headers, timeout=120))
        total = page.get("totalResults", 0)
        vulns = page.get("vulnerabilities", [])
        log(f"  NVD page {idx}: {len(vulns)} of {total}")
        for v in vulns:
            x = slim_cve(v.get("cve", {}), kev_ids, kev_meta)
            if x and x["score"] >= CVE_MIN_SCORE:
                out.append(x)
        idx += len(vulns) or 2000
        if idx < total:
            time.sleep(pause)

    out.sort(key=lambda x: (x["published"], x["score"]), reverse=True)
    return out[:CVE_MAX]


# ---------------------------------------------------------------- EPSS
def add_epss(items):
    ids = [c["id"] for c in items]
    scores = {}
    for i in range(0, len(ids), 50):
        batch = ",".join(ids[i:i + 50])
        data = json.loads(get(f"{EPSS_URL}?cve={batch}"))
        for row in data.get("data", []):
            try:
                scores[row["cve"]] = round(float(row["epss"]), 5)
            except (KeyError, ValueError):
                pass
        time.sleep(1)
    for c in items:
        c["epss"] = scores.get(c["id"])


# ---------------------------------------------------------------- News
ATOM = "{http://www.w3.org/2005/Atom}"


def parse_date(s):
    if not s:
        return None
    s = s.strip()
    try:
        return parsedate_to_datetime(s)
    except Exception:  # noqa: BLE001
        pass
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except Exception:  # noqa: BLE001
        return None


def parse_feed(xml_bytes, source):
    root = ET.fromstring(xml_bytes)
    items = []
    for it in root.iter("item"):  # RSS 2.0
        items.append((it.findtext("title"), it.findtext("link"), it.findtext("pubDate") or it.findtext("{http://purl.org/dc/elements/1.1/}date")))
    for e in root.iter(f"{ATOM}entry"):  # Atom
        link = e.find(f"{ATOM}link[@rel='alternate']")
        if link is None:  # note: Elements without children are falsy, so no `or`
            link = e.find(f"{ATOM}link")
        items.append((e.findtext(f"{ATOM}title"), link.get("href") if link is not None else None,
                      e.findtext(f"{ATOM}published") or e.findtext(f"{ATOM}updated")))
    cutoff = datetime.now(timezone.utc) - timedelta(days=NEWS_DAYS)
    out = []
    for title, link, date in items:
        if not title or not link:
            continue
        dt = parse_date(date)
        if dt and dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        if dt and dt < cutoff:
            continue
        out.append({"title": " ".join(title.split()), "link": link.strip(), "source": source,
                    "published": iso(dt) if dt else None})
    out.sort(key=lambda x: x["published"] or "", reverse=True)
    return out[:NEWS_PER_SOURCE]


def fetch_news(prev):
    prev_by_src = {}
    for n in prev.get("items", []):
        prev_by_src.setdefault(n["source"], []).append(n)
    allitems = []
    for name, url in NEWS_FEEDS.items():
        try:
            allitems += parse_feed(get(url, headers={"Accept": "application/rss+xml, application/atom+xml, application/xml"}), name)
            status[f"news:{name}"] = "ok"
        except Exception as e:  # noqa: BLE001
            log(f"  news source failed: {name}: {e}")
            status[f"news:{name}"] = "failed"
            allitems += prev_by_src.get(name, [])
    seen, dedup = set(), []
    for n in sorted(allitems, key=lambda x: x["published"] or "", reverse=True):
        if n["link"] in seen:
            continue
        seen.add(n["link"])
        dedup.append(n)
    return {"items": dedup[:NEWS_MAX]}


# ---------------------------------------------------------------- main
def main():
    DATA.mkdir(exist_ok=True)
    kev_ids, kev_meta, kev_all, kev_watch = set(), {}, [], {}
    watch = load_prev("watchlist.json", {"vendors": []}).get("vendors", [])

    log("Fetching CISA KEV…")
    try:
        kev, kev_ids, kev_meta, kev_all = fetch_kev()
        kev_watch = kev_for_vendors(watch, kev_all)
        seen, flat = set(), []
        for lst in kev_watch.values():
            for k in lst:
                if k["cveID"] not in seen:
                    seen.add(k["cveID"]); flat.append(k)
        kev["watch"] = flat
        save("kev.json", kev)
        status["kev"] = "ok"
    except Exception as e:  # noqa: BLE001
        log(f"  KEV failed: {e}")
        status["kev"] = "failed"
        prev = load_prev("kev.json", {"items": []})
        kev_ids = {k["cveID"] for k in prev.get("items", [])}

    log("Fetching NVD CVEs…")
    try:
        cves = fetch_nvd(kev_ids, kev_meta)
        status["nvd"] = "ok"
        log("Fetching EPSS…")
        try:
            add_epss(cves)
            status["epss"] = "ok"
        except Exception as e:  # noqa: BLE001
            log(f"  EPSS failed: {e}")
            status["epss"] = "failed"
        save("cves.json", {"items": cves})
    except Exception as e:  # noqa: BLE001
        log(f"  NVD failed: {e}")
        status["nvd"] = "failed"

    log("Fetching Vendor Watch…")
    prev_v = {v["key"]: v for v in load_prev("vendors.json", {"vendors": []}).get("vendors", [])}
    if not kev_all:
        kev_watch = {k: v.get("kev", []) for k, v in prev_v.items()}
    vendors, epss_targets = [], []
    for v in watch:
        try:
            cves_v = fetch_vendor(v, kev_ids, kev_meta)
            status[f"vendor:{v['key']}"] = "ok"
        except Exception as e:  # noqa: BLE001
            log(f"  vendor failed: {v['name']}: {e}")
            status[f"vendor:{v['key']}"] = "failed"
            cves_v = prev_v.get(v["key"], {}).get("cves", [])
        epss_targets += cves_v
        vendors.append({"key": v["key"], "name": v["name"], "cves": cves_v, "kev": kev_watch.get(v["key"], [])})
        time.sleep(nvd_headers()[1])
    try:
        add_epss(epss_targets)
    except Exception as e:  # noqa: BLE001
        log(f"  vendor EPSS failed: {e}")
    save("vendors.json", {"vendors": vendors})

    log("Fetching news…")
    save("news.json", fetch_news(load_prev("news.json", {"items": []})))

    save("meta.json", {"updated": iso(datetime.now(timezone.utc)), "engine": "github", "sample": False, "sources": status})
    log("Done:", json.dumps(status))
    # Fail the run only if the core sources all failed, so you get an email from GitHub.
    if all(status.get(k) == "failed" for k in ("kev", "nvd")):
        sys.exit(1)


if __name__ == "__main__":
    main()
