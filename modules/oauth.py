"""
OAuthModule — GhostRecon module.
Detects OAuth 2.0 configuration flaws, plus a LIVE redirect_uri validation
probe that doesn't require completing the full consent flow (which would
need real user credentials/browser automation to test properly — still a
gap, tracked separately). redirect_uri validation is independently
testable: an unauthenticated GET to the authorization endpoint with a
manipulated redirect_uri already reveals whether the server does exact
allow-list matching or something weaker (substring/suffix/prefix), via a
differential canary comparison.
"""
import time
import urllib.parse
try:
    import requests
except ImportError:
    requests = None

from modules import BaseModule


class OAuthModule(BaseModule):
    NAME = "OAuth Security"

    def run(self):
        self.ui.section("OAuth — Security Misconfiguration Detection")
        if not requests:
            return

        endpoints = self.ctx.get("endpoints", [])
        oauth_endpoints = []
        
        # Identify OAuth endpoints
        for ep in endpoints:
            if any(x in ep.lower() for x in ["oauth", "authorize", "callback", "client_id", "redirect_uri"]):
                oauth_endpoints.append(ep)

        if not oauth_endpoints:
            self.ui.info("No OAuth endpoints discovered.")
            return

        found = 0
        s = self._session()

        for ep in oauth_endpoints:
            parsed = urllib.parse.urlparse(ep)
            params = urllib.parse.parse_qs(parsed.query)
            is_auth_request = "client_id" in params and "redirect_uri" in params
            if not is_auth_request:
                continue

            # Live redirect_uri validation probe — see module docstring.
            if self._test_redirect_uri_validation(ep, params, s):
                found += 1

            # Check for missing state parameter
            if "state" not in params:
                self.db.add(
                    title="OAuth — Missing 'state' Parameter",
                    severity="high", url=ep, module=self.NAME,
                    description=(
                        "The OAuth authorization request is missing the 'state' parameter. "
                        "This makes the OAuth flow vulnerable to Cross-Site Request Forgery (CSRF)."
                    ),
                    remediation="Always use a cryptographically strong, unguessable 'state' parameter to prevent CSRF.",
                    cvss="7.4",
                    confidence="HIGH",
                    confidence_score=85,
                    validation_steps=["oauth_endpoint_identified", "state_param_missing"]
                )
                self.ui.find("high", "OAuth Missing 'state' Parameter", ep)
                found += 1

            response_type = (params.get("response_type", [""])[0]).lower()

            # Implicit flow (response_type=token) returns the access token
            # directly in the URL fragment — leaks via browser history,
            # Referer headers, and any embedded/proxy JS. Deprecated by
            # OAuth 2.1 in favor of Authorization Code + PKCE.
            if response_type == "token":
                self.db.add(
                    title="OAuth — Deprecated Implicit Grant Flow",
                    severity="medium", url=ep, module=self.NAME,
                    description=(
                        "This authorization request uses response_type=token (the OAuth 2.0 "
                        "implicit grant). The access token is returned directly in the URL "
                        "fragment, exposing it to browser history, Referer leakage, and any "
                        "script with DOM access. OAuth 2.1 removes this grant entirely."
                    ),
                    remediation="Migrate to the Authorization Code flow with PKCE (response_type=code + code_challenge).",
                    cvss="5.4",
                    confidence="HIGH",
                    confidence_score=90,
                    validation_steps=["oauth_endpoint_identified", "implicit_flow_detected"],
                )
                self.ui.find("medium", "OAuth Implicit Grant Flow (deprecated)", ep)
                found += 1

            # Missing PKCE on an authorization-code request for a client that
            # looks public (no client_secret in this URL — a confidential
            # server-side client wouldn't leak its secret in the browser URL
            # either way, so absence here isn't conclusive on its own, hence
            # MEDIUM confidence rather than HIGH).
            elif response_type in ("code", "") and "code_challenge" not in params:
                self.db.add(
                    title="OAuth — Authorization Code Flow Without PKCE",
                    severity="medium", url=ep, module=self.NAME,
                    description=(
                        "The authorization request does not include a 'code_challenge' "
                        "(PKCE). Without PKCE, an attacker who intercepts the authorization "
                        "code (e.g. via a malicious app registering the same custom URI "
                        "scheme on mobile, or an open redirect) can exchange it for an "
                        "access token themselves."
                    ),
                    remediation="Implement PKCE (RFC 7636) for all public/native/SPA clients — send code_challenge and verify code_verifier on token exchange.",
                    cvss="6.5",
                    confidence="MEDIUM",
                    confidence_score=60,
                    validation_steps=["oauth_endpoint_identified", "pkce_param_missing"],
                )
                self.ui.find("medium", "OAuth Missing PKCE", ep)
                found += 1

        if found == 0:
             self.ui.info("No OAuth vulnerabilities detected.")

    # ─────────────────────────────────────────────────────────────────────────
    def _test_redirect_uri_validation(self, ep, params, s):
        """
        Live redirect_uri validation probe — doesn't require completing the
        consent flow. We first send a canary redirect_uri that was
        DEFINITELY never registered for this client, to establish how a
        clean rejection actually looks on this server. Then a set of
        bypass-shaped variants of the real redirect_uri are sent the same
        way. If a bypass gets treated like an accepted request while the
        plain-invalid canary was rejected, the redirect_uri check is doing
        weak (substring/suffix/prefix) matching instead of exact
        allow-listing — a live-confirmed finding, not a static guess.
        """
        found = 0
        original_redirect = params.get("redirect_uri", [""])[0]
        if not original_redirect:
            return 0
        parsed_r = urllib.parse.urlparse(original_redirect)
        legit_host = parsed_r.netloc
        if not legit_host:
            return 0

        def probe(redirect_uri):
            new_params = dict(params)
            new_params["redirect_uri"] = [redirect_uri]
            flat = {k: v[0] for k, v in new_params.items()}
            base = urllib.parse.urlparse(ep)
            url = f"{base.scheme}://{base.netloc}{base.path}?{urllib.parse.urlencode(flat)}"
            try:
                return s.get(url, timeout=self.timeout, allow_redirects=False)
            except Exception:
                return None

        canary = "https://ghostrecon-invalid-canary.example/"
        canary_resp = probe(canary)
        if canary_resp is None:
            return 0
        time.sleep(self.delay)

        canary_location = canary_resp.headers.get("Location", "")
        canary_redirected_to_attacker = canary.rstrip("/") in canary_location
        canary_rejected = (
            canary_resp.status_code in (400, 401, 403, 422)
            or any(kw in canary_resp.text.lower() for kw in
                   ["invalid redirect", "redirect_uri", "unregistered", "mismatch", "invalid_request"])
        )

        if canary_redirected_to_attacker:
            self.db.add(
                title="OAuth — redirect_uri Accepts Arbitrary Unregistered Value",
                severity="critical", url=ep, module=self.NAME,
                description=(
                    "The authorization endpoint redirected straight to a completely "
                    "unrelated, never-registered redirect_uri with no validation at all. "
                    "Any attacker can steal authorization codes/tokens by supplying their "
                    "own redirect_uri and phishing a victim into the flow."
                ),
                remediation="Enforce exact-match allow-listing of pre-registered redirect_uri values server-side — never trust the client-supplied value directly.",
                cvss="9.6", confidence="CONFIRMED", confidence_score=95,
                validation_steps=["canary_redirect_uri_probed", "server_redirected_to_unregistered_domain"],
                evidence=[f"Canary redirect_uri: {canary}", f"Location header: {canary_location}"],
            )
            self.ui.find("critical", "OAuth redirect_uri — no validation at all", ep)
            return 1

        if not canary_rejected:
            # Can't establish a reliable rejected-baseline on this server
            # (e.g. it always 200s a generic error page regardless of
            # redirect_uri) — the differential bypass tests below would be
            # too noisy to trust, so skip them rather than guess.
            return 0

        bypasses = [
            (f"{original_redirect.rstrip('/')}.attacker.com/", "suffix-append bypass"),
            (f"https://attacker.com/?{legit_host}", "query-embedding bypass"),
            (f"https://{legit_host}.attacker.com/", "subdomain-confusion bypass"),
            (f"https://attacker.com\\@{legit_host}/", "backslash/userinfo confusion bypass"),
            (f"{parsed_r.scheme}://attacker.com#{legit_host}/", "fragment-confusion bypass"),
        ]

        for bypass_uri, name in bypasses:
            resp = probe(bypass_uri)
            time.sleep(self.delay)
            if resp is None:
                continue
            location = resp.headers.get("Location", "")
            attacker_host = "attacker.com"
            looks_accepted = (
                resp.status_code in (200, 302, 303)
                and (attacker_host in location)
            ) or (
                resp.status_code == canary_resp.status_code
                and resp.status_code not in (400, 401, 403, 422)
                and attacker_host in resp.text
            )
            if looks_accepted:
                self.db.add(
                    title=f"OAuth — redirect_uri Validation Bypass ({name})",
                    severity="high", url=ep, module=self.NAME,
                    description=(
                        f"A clean canary redirect_uri ({canary}) was correctly rejected, but a "
                        f"{name} variant of the legitimate redirect_uri was accepted/redirected "
                        "to. This indicates weak (substring/suffix/prefix) redirect_uri matching "
                        "instead of exact allow-listing, letting an attacker redirect the "
                        "authorization code or token to an attacker-controlled endpoint."
                    ),
                    remediation="Validate redirect_uri with exact string equality against a pre-registered allow-list — never substring, prefix, or suffix matching.",
                    cvss="8.1", confidence="HIGH", confidence_score=80,
                    validation_steps=["canary_rejected", f"{name.replace(' ', '_').replace('/', '_')}_probed",
                                       "bypass_accepted_while_canary_rejected"],
                    evidence=[f"Bypass redirect_uri: {bypass_uri}", f"Location header: {location}"],
                )
                self.ui.find("high", f"OAuth redirect_uri bypass — {name}", ep)
                found += 1

        return found
