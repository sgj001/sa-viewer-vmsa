#!/usr/bin/env python3
"""Builds site/vmsa.json for the Security Assessment Viewer.

Reads Broadcom's public security-advisory list (the same call the Broadcom
advisory page makes) and keeps VMware advisories from 2022 onward that name
ESXi or vCenter. Standard library only. If the download fails or looks wrong
the script exits with an error and the previously published file is left alone.
"""
import json, re, sys, time, datetime, urllib.request

API = "https://support.broadcom.com/web/ecx/security-advisory/-/securityadvisory/getSecurityAdvisoryList"
SINCE = 2022
SEV = {"CRITICAL": "C", "HIGH": "H", "IMPORTANT": "H", "MEDIUM": "M", "MODERATE": "M", "LOW": "L"}

def fetch_page(n, size=100, segment="VC"):
    body = json.dumps({"pageNumber": n, "pageSize": size, "searchVal": "", "segment": segment,
                       "sortInfo": {"column": "", "order": ""}}).encode()
    req = urllib.request.Request(API, data=body, method="POST", headers={
        "accept": "application/json", "content-type": "application/json",
        "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124 Safari/537.36"})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.load(r)["data"]["list"]
        except Exception as e:
            if attempt == 2: raise
            time.sleep(5 * (attempt + 1))

def fetch_all():
    out, n = [], 0
    while n < 40:
        page = fetch_page(n)
        out += page
        if len(page) < 100: break
        n += 1
    return out

def convert(items):
    rows = []
    for x in items:
        title = x.get("title") or ""
        m = re.search(r"VMSA-(\d{4}-\d{4})", title)
        if not m or int(m.group(1)[:4]) < SINCE: continue
        hay = title + " " + (x.get("supportProducts") or "")
        flags = ("E" if re.search(r"\bESXi?\b", hay, re.I) else "") + ("V" if re.search(r"vCenter", hay, re.I) else "")
        if not flags: continue
        clean = re.sub(r"\s*\(CVE-[^)]*\)\s*$", "", re.sub(r"^.*?VMSA-\d{4}-\d{4}\s*:?\s*", "", title)).strip()
        clean = re.sub(r"^[.\d]+:\s*", "", clean)
        try: d = datetime.datetime.strptime(x["published"].strip(), "%d %B %Y").strftime("%d %b %Y")
        except Exception: d = x.get("published", "")
        cves = [c for c in re.split(r",\s*", x.get("affectedCve") or "") if c]
        rows.append([m.group(1), d, SEV.get((x.get("severity") or "").upper(), ""), flags, clean,
                     str(x.get("notificationId", "")), len(cves)])
    rows.sort(key=lambda r: r[0], reverse=True)
    return rows

if __name__ == "__main__":
    out = sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else "site/vmsa.json"
    items = json.load(open(sys.argv[sys.argv.index("--from-file") + 1])) if "--from-file" in sys.argv else fetch_all()
    rows = convert(items)
    if len(rows) < 20:
        sys.exit("Only %d advisories found; refusing to publish." % len(rows))
    with open(out, "w", encoding="utf-8") as f:
        json.dump({"asOf": datetime.date.today().isoformat(), "rows": rows}, f, ensure_ascii=False, separators=(",", ":"))
    print("wrote", out, len(rows), "advisories")
