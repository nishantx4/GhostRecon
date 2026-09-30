"""
ClickjackingModule — GhostRecon module.
Detects missing frame protection headers (X-Frame-Options, CSP frame-ancestors).
"""
import time

try:
    import requests
except ImportError:
    requests = None

from modules import BaseModule


class ClickjackingModule(BaseModule):
    NAME = "Clickjacking"

    def _capture_iframe_evidence(self):
        """Best-effort playwright screenshot of the target actually
        rendered inside a third-party iframe (see core/screenshot.py) —
        returns None immediately, cheaply, if playwright isn't installed."""
        try:
            from core.screenshot import capture_iframe_embed
        except Exception:
            return None
        try:
            return capture_iframe_embed(self.base_url, self.output_dir, "clickjacking")
        except Exception:
            return None

    def run(self):
        self.ui.section("Clickjacking — Frame Protection Detection")
        if not requests:
            return
        try:
            import urllib3; urllib3.disable_warnings()
        except Exception:
            pass

        s = self._session()

        try:
            resp = s.get(self.base_url, timeout=self.timeout)
        except Exception:
            self.ui.error("Failed to connect to target.")
            return

        xfo = resp.headers.get("X-Frame-Options", "").strip().upper()
        csp = resp.headers.get("Content-Security-Policy", "")

        has_xfo = xfo in ("DENY", "SAMEORIGIN")
        has_frame_ancestors = "frame-ancestors" in csp.lower()

        if has_xfo and has_frame_ancestors:
            self.ui.info("Frame protection is properly configured (X-Frame-Options + CSP frame-ancestors).")
            return

        if not has_xfo and not has_frame_ancestors:
            evidence = ["X-Frame-Options: missing", "CSP frame-ancestors: missing"]
            confidence, confidence_score = "HIGH", 85
            screenshot_path = self._capture_iframe_evidence()
            if screenshot_path:
                evidence.append(f"Screenshot (target rendered inside an iframe): {screenshot_path}")
                confidence, confidence_score = "CONFIRMED", 96

            self.db.add(
                title="Clickjacking — No Frame Protection",
                severity="medium", url=self.base_url, module=self.NAME,
                description=(
                    "Neither X-Frame-Options nor Content-Security-Policy frame-ancestors "
                    "headers are set. The page can be embedded in an iframe on any domain, "
                    "enabling clickjacking/UI redressing attacks."
                    + (" A screenshot confirms the page actually renders inside a third-party "
                       "iframe with no visible restriction." if screenshot_path else "")
                ),
                remediation=(
                    "Set X-Frame-Options: DENY or SAMEORIGIN on all responses. "
                    "Additionally, set Content-Security-Policy: frame-ancestors 'self'."
                ),
                cvss="4.7",
                confidence=confidence,
                confidence_score=confidence_score,
                validation_steps=["xfo_missing", "csp_frame_ancestors_missing"] + (["iframe_render_screenshotted"] if screenshot_path else []),
                evidence=evidence,
            )
            self.ui.find("medium", "Clickjacking — Both protections missing", self.base_url)
        elif not has_xfo:
            self.db.add(
                title="Clickjacking — Missing X-Frame-Options (CSP present)",
                severity="low", url=self.base_url, module=self.NAME,
                description=(
                    "X-Frame-Options header is not set, but CSP frame-ancestors is present. "
                    "Older browsers that don't support CSP may still be vulnerable."
                ),
                remediation="Add X-Frame-Options: DENY or SAMEORIGIN for defense-in-depth.",
                cvss="3.1",
                confidence="MEDIUM",
                confidence_score=60,
                validation_steps=["xfo_missing", "csp_present"],
            )
            self.ui.find("low", "Missing X-Frame-Options (CSP fallback exists)", self.base_url)
        else:
            self.db.add(
                title="Clickjacking — Missing CSP frame-ancestors (XFO present)",
                severity="info", url=self.base_url, module=self.NAME,
                description=(
                    "Content-Security-Policy frame-ancestors is not set, but X-Frame-Options is present. "
                    "Consider adding CSP frame-ancestors for modern browser support."
                ),
                remediation="Add Content-Security-Policy: frame-ancestors 'self' for defense-in-depth.",
                cvss="0.0",
                confidence="MEDIUM",
                confidence_score=60,
                validation_steps=["xfo_present", "csp_missing"],
            )
            self.ui.find("info", "Missing CSP frame-ancestors (XFO fallback exists)", self.base_url)
