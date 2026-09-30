"""
CVE enrichment — cross-references fingerprinted software versions (from
Server/X-Powered-By response headers) against the public NVD CVE feed for
free "known-vuln-version" findings, with no local CVE database to maintain.

This is deliberately a heuristic, not a precise CPE version-range match:
NVD's keywordSearch is free-text search, so a result here is a starting
point for manual triage ("this version is mentioned by a real CVE") rather
than a guaranteed-affected verdict — reported at MEDIUM confidence
accordingly, same spirit as every other best-effort signal in this codebase.
"""
import json
import re

try:
    import requests
except ImportError:
    requests = None

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# "nginx/1.31.6", "Apache/2.4.41 (Ubuntu)", "PHP/8.1.2", "Microsoft-IIS/10.0", ...
VERSION_RE = re.compile(r'([A-Za-z][A-Za-z0-9._-]*)/(\d+(?:\.\d+){1,3})')

# (product.lower(), version) -> results, so re-scanning the same fingerprint
# within one process never re-queries NVD.
_CACHE: dict[tuple[str, str], list[dict]] = {}


def parse_product_version(header_value: str) -> list[tuple[str, str]]:
    """Extract (product, version) pairs from a Server/X-Powered-By header
    value — a single header can list several, e.g. 'Apache/2.4.41 (Unix) PHP/7.4.3'."""
    return VERSION_RE.findall(header_value or "")


def _mentions_version(cve: dict, version: str) -> bool:
    if version in json.dumps(cve.get("descriptions", [])):
        return True
    configs = cve.get("configurations", [])
    return version in json.dumps(configs)


def lookup_cves(product: str, version: str, max_results: int = 5, timeout: int = 15) -> list[dict]:
    """Query NVD for CVEs whose description/CPE configuration mentions both
    the product name and this exact version string. Returns [] on any
    failure (offline, rate-limited, malformed response) — this is an
    enrichment, never something that should break a scan."""
    if not requests:
        return []
    key = (product.lower(), version)
    if key in _CACHE:
        return _CACHE[key]

    params = {"keywordSearch": f"{product} {version}", "resultsPerPage": 20}
    try:
        resp = requests.get(NVD_API, params=params, timeout=timeout,
                             headers={"User-Agent": "GhostRecon/4.0 (security research)"})
        if resp.status_code != 200:
            _CACHE[key] = []
            return []
        data = resp.json()
    except Exception:
        _CACHE[key] = []
        return []

    results = []
    for item in data.get("vulnerabilities", []) if isinstance(data, dict) else []:
        cve = item.get("cve", {})
        cve_id = cve.get("id", "")
        if not cve_id or not _mentions_version(cve, version):
            continue
        descriptions = cve.get("descriptions", [])
        desc_text = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")

        cvss = None
        metrics = cve.get("metrics", {})
        for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(metric_key)
            if entries:
                cvss = entries[0].get("cvssData", {}).get("baseScore")
                break

        results.append({
            "id": cve_id,
            "summary": desc_text[:300],
            "cvss": cvss,
            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        })

    results.sort(key=lambda c: c["cvss"] or 0, reverse=True)
    results = results[:max_results]
    _CACHE[key] = results
    return results
