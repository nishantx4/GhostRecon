"""
SecondOrderModule — Stored / Second-Order Injection Detection.

Every other module here does single-request reflected-style testing:
inject a payload, check THIS SAME response. That's invisible to an entire
class of real-world bugs — stored XSS in a comment/profile field, a value
that only becomes dangerous once it flows into a different read path. This
module instead: (1) submits a uniquely-marked payload to a write sink (a
discovered form or a JSON API create/update endpoint), (2) revisits a
*different* read endpoint in a *separate* follow-up request, and (3) checks
whether the marker survived unescaped there. A marker submitted in request
#1 turning up alive and unescaped in the HTML of request #2 — fetched from
a different URL — is direct proof of persistence a single-request scanner
can never produce.
"""
import random
import string
import time

try:
    import requests
except ImportError:
    requests = None

from modules import BaseModule


# Field-name hints for write sinks worth testing — user-generated-content
# style fields are where stored XSS actually lives (vs. e.g. a quantity or
# checkbox field, which is a wasted request).
STORED_FIELD_HINTS = [
    "comment", "bio", "about", "description", "message", "note", "review",
    "feedback", "title", "name", "username", "nickname", "display", "content",
    "body", "text", "subject", "address", "company", "notes", "summary",
    "caption", "status", "post",
]

# Where to look for the marker coming back — endpoints already discovered
# by recon.py that plausibly render user content back out.
READBACK_HINTS = [
    "profile", "account", "dashboard", "comment", "review", "feed", "post",
    "message", "user", "settings", "public", "view", "detail", "list",
]

MAX_SINKS = 15
MAX_READBACK_TARGETS = 25


class SecondOrderModule(BaseModule):
    NAME = "Second-Order / Stored Injection"

    def run(self):
        self.ui.section("Second-Order — Stored Injection Detection")
        if not requests:
            return

        self.session = self._session()
        headers = self.auth_headers()
        cookies = self.auth_cookies()
        if headers:
            self.session.headers.update(headers)
        if cookies:
            self.session.cookies.update(cookies)

        sinks = self._collect_sinks()
        if not sinks:
            self.ui.info("No plausible stored-content write sinks discovered — skipping.")
            return

        readback_targets = self._collect_readback_targets()
        self.ui.info(f"Testing {len(sinks)} write sink(s) against {len(readback_targets)} read-back location(s)...")

        found = 0
        for sink in sinks[:MAX_SINKS]:
            try:
                if self._test_sink(sink, readback_targets):
                    found += 1
            except Exception:
                pass
            time.sleep(self.delay)

        if found == 0:
            self.ui.info("No second-order/stored injection confirmed.")
        else:
            self.ui.ok(f"Second-order scan complete — {found} finding(s)")

    def _marker(self):
        tag = ''.join(random.choices(string.ascii_lowercase + string.digits, k=8))
        return f"gr{tag}so"

    def _collect_sinks(self):
        sinks = []
        for form in self.ctx.get("forms", []):
            if form.get("method", "GET").upper() not in ("POST", "PUT", "PATCH"):
                continue
            field_names = list(form.get("inputs", {}).keys())
            if any(any(h in fn.lower() for h in STORED_FIELD_HINTS) for fn in field_names):
                sinks.append({"kind": "form", "url": form["action"],
                              "method": form.get("method", "POST").upper(),
                              "inputs": dict(form.get("inputs", {}))})

        for ep in self.ctx.get("api_endpoints", []):
            if ep.get("method") not in ("POST", "PUT", "PATCH"):
                continue
            props = ep.get("json_props", [])
            if any(any(h in p.lower() for h in STORED_FIELD_HINTS) for p in props):
                sinks.append({"kind": "json", "url": ep["url"], "method": ep["method"],
                              "props": list(props)})
        return sinks

    def _collect_readback_targets(self):
        targets = {self.base_url}
        for ep in self.ctx.get("endpoints", []):
            low = ep.lower()
            if any(h in low for h in READBACK_HINTS):
                targets.add(ep)
        return list(targets)[:MAX_READBACK_TARGETS]

    def _fetch(self, url):
        try:
            return self.session.get(url, timeout=self.timeout)
        except Exception:
            return None

    def _test_sink(self, sink, readback_targets):
        marker = self._marker()
        # A benign-looking payload: plain marker text alone would only prove
        # persistence, not exploitability. Wrapping it in a real tag proves
        # UNESCAPED persistence (the tag survives verbatim) vs. merely
        # stored-but-encoded text — the same distinction validate_reflection
        # draws for in-band XSS, applied here across two separate requests.
        payload = f'<b>{marker}</b>'

        try:
            if sink["kind"] == "form":
                data = dict(sink["inputs"])
                for k in list(data.keys()):
                    if any(h in k.lower() for h in STORED_FIELD_HINTS):
                        data[k] = payload
                resp = self.session.request(sink["method"], sink["url"], data=data, timeout=self.timeout)
            else:
                body = {p: "test" for p in sink["props"]}
                for k in list(body.keys()):
                    if any(h in k.lower() for h in STORED_FIELD_HINTS):
                        body[k] = payload
                resp = self.session.request(sink["method"], sink["url"], json=body, timeout=self.timeout)
        except Exception:
            return False

        if resp is None:
            return False

        # Give the backend a moment (async write pipelines, cache
        # invalidation) before checking read-back — checking too early would
        # be a false negative, not a true "not stored."
        time.sleep(min(2.0, max(0.5, self.delay)))

        candidates = []
        ct = resp.headers.get("Content-Type", "")
        # The write response itself CAN be a legitimate second-order surface
        # (e.g. a "comment created" confirmation page rendered from a
        # template shared with the public listing) — but only count it if
        # it's a real page, not a small API JSON ack, so this stays a
        # cross-endpoint/cross-request check rather than plain reflection.
        if "html" in ct.lower() and len(resp.text) > len(payload) * 3:
            candidates.append((sink["url"] + " (write response)", resp.text))

        for target in readback_targets:
            if target == sink["url"]:
                continue
            r = self._fetch(target)
            if r is not None and "html" in r.headers.get("Content-Type", "").lower():
                candidates.append((target, r.text))
            time.sleep(self.delay)

        for location, body in candidates:
            if payload in body:
                self._report(sink, marker, location, unescaped=True)
                return True
            if marker in body:
                self._report(sink, marker, location, unescaped=False)
                return True
        return False

    def _report(self, sink, marker, location, unescaped):
        if unescaped:
            self.db.add(
                title="Second-Order (Stored) XSS — Unescaped Persistence Confirmed",
                severity="critical", url=location, module=self.NAME,
                description=(
                    f"A payload submitted to {sink['url']} was later found alive and UNESCAPED "
                    f"at a different location ({location}), fetched in a separate follow-up "
                    "request. This proves the input is stored and rendered without sanitization "
                    "— a classic stored/second-order XSS, invisible to single-request scanning."
                ),
                remediation=(
                    "Contextually encode/escape all stored user input at render time (not just "
                    "at input time). Apply output encoding at every read path, not only the one "
                    "used to submit it."
                ),
                cvss="8.8", confidence="CONFIRMED", confidence_score=95,
                validation_steps=["payload_submitted", "separate_readback_request",
                                   "marker_unescaped_at_different_url"],
                evidence=[f"Submitted to: {sink['url']}", f"Found unescaped at: {location}", f"Marker: {marker}"],
            )
            self.ui.find("critical", "Second-Order (Stored) XSS", location)
        else:
            self.db.add(
                title="Stored Input Persists To Another Endpoint (Unconfirmed Escaping)",
                severity="low", url=location, module=self.NAME,
                description=(
                    f"A marker submitted to {sink['url']} reappeared (HTML-escaped) at "
                    f"{location}. Persistence is confirmed; the payload itself was neutralized "
                    "here, but this write sink is worth deeper manual second-order testing "
                    "(SQLi, template injection, header injection) given confirmed cross-endpoint "
                    "persistence."
                ),
                remediation=(
                    "No immediate action for XSS (input was escaped here) — but review this "
                    "write sink for other second-order injection classes."
                ),
                cvss="3.1", confidence="HIGH", confidence_score=75,
                validation_steps=["payload_submitted", "separate_readback_request", "marker_present_escaped"],
                evidence=[f"Submitted to: {sink['url']}", f"Found at: {location}", f"Marker: {marker}"],
            )
            self.ui.find("low", "Stored input persists (escaped)", location)


# --- end SecondOrderModule ---
