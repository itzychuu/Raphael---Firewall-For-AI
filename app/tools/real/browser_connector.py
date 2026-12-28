"""Isolated Playwright browser connector (dedicated profile, SSRF guard, hidden-text stripping).

Uses lazy Playwright import so RAPHAEL starts cleanly even before Playwright is installed.
Never accesses the user's primary Chrome/Edge cookies or saved passwords.
"""
import base64
import os
import re
from typing import Any, Dict, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.config import load_settings
from app.security.egress_guard import validate_egress_url

_SENSITIVE_FIELD_RE = re.compile(r"(password|passwd|pwd|otp|pin|cvv|cvc|secret|token|card.?number)", re.IGNORECASE)


class BrowserNavigateArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(..., min_length=4, max_length=1000)


class BrowserEmptyArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")


class BrowserClickArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(..., min_length=4, max_length=1000)
    selector: str = Field(..., min_length=1, max_length=200)


class BrowserTypeArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(..., min_length=4, max_length=1000)
    selector: str = Field(..., min_length=1, max_length=200)
    value: str = Field(..., max_length=2000)

    @field_validator("selector")
    @classmethod
    def block_password_selectors(cls, v: str) -> str:
        if _SENSITIVE_FIELD_RE.search(v):
            raise ValueError("Automated typing into password/OTP/payment fields is forbidden; sign in manually in the isolated browser.")
        return v


class BrowserSubmitArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(..., min_length=4, max_length=1000)
    selector: str = Field(default="form", max_length=200)


def _validate_target_url(url: str) -> str:
    cfg = load_settings()
    return validate_egress_url(
        url,
        env=cfg.env,
        allow_http_loopback=False,
        allow_private_ips=False,
        resolve_dns=True,
        allow_domains=cfg.browser_allow_domains or None,
    )


def _run_with_isolated_page(url: str, action_fn):
    safe_url = _validate_target_url(url)
    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except ImportError as exc:
        raise RuntimeError(
            "Playwright is not installed. Run: .\\.venv\\Scripts\\pip install playwright && .\\.venv\\Scripts\\playwright install chromium"
        ) from exc

    cfg = load_settings()
    profile_dir = os.path.abspath(cfg.browser_profile_dir)
    os.makedirs(profile_dir, exist_ok=True)

    with sync_playwright() as p:
        ctx = p.chromium.launch_persistent_context(
            user_data_dir=profile_dir,
            headless=True,
            accept_downloads=False,
            viewport={"width": 1280, "height": 720},
        )
        try:
            page = ctx.pages[0] if ctx.pages else ctx.new_page()
            page.set_default_timeout(15000)
            page.goto(safe_url, wait_until="domcontentloaded")
            return action_fn(page, safe_url)
        finally:
            ctx.close()


def browser_navigate(url: str) -> Dict[str, Any]:
    def _act(page, safe_url):
        title = page.title()
        return {"status": "success", "url": page.url or safe_url, "title": title}
    return _run_with_isolated_page(url, _act)


def browser_extract_text(url: Optional[str] = None) -> Dict[str, Any]:
    if not url:
        return {"status": "error", "message": "Provide a valid HTTPS URL to extract visible text from."}

    def _act(page, safe_url):
        # Extract only visually rendered text (excludes display:none / visibility:hidden / opacity:0)
        visible_text = page.evaluate(
            """() => {
                const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
                const chunks = [];
                let node;
                while ((node = walker.nextNode())) {
                    const el = node.parentElement;
                    if (!el) continue;
                    const tag = el.tagName.toLowerCase();
                    if (['script', 'style', 'noscript', 'template'].includes(tag)) continue;
                    const st = window.getComputedStyle(el);
                    if (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity) === 0 || parseFloat(st.fontSize) === 0) continue;
                    const txt = (node.textContent || '').trim();
                    if (txt) chunks.push(txt);
                }
                return chunks.join(' ').slice(0, 12000);
            }"""
        )
        return {"status": "success", "url": page.url or safe_url, "title": page.title(), "content": visible_text}

    return _run_with_isolated_page(url, _act)


def browser_screenshot(url: str) -> Dict[str, Any]:
    def _act(page, safe_url):
        raw = page.screenshot(type="png", full_page=False)
        b64 = base64.b64encode(raw).decode("ascii")
        return {
            "status": "success",
            "url": page.url or safe_url,
            "title": page.title(),
            "image_base64_png": b64,
        }
    return _run_with_isolated_page(url, _act)


def browser_click(url: str, selector: str) -> Dict[str, Any]:
    def _act(page, safe_url):
        page.click(selector, timeout=10000)
        return {"status": "success", "url": page.url or safe_url, "clicked": selector}
    return _run_with_isolated_page(url, _act)


def browser_type(url: str, selector: str, value: str) -> Dict[str, Any]:
    def _act(page, safe_url):
        input_type = page.get_attribute(selector, "type") or ""
        input_name = page.get_attribute(selector, "name") or ""
        if _SENSITIVE_FIELD_RE.search(input_type) or _SENSITIVE_FIELD_RE.search(input_name):
            raise ValueError("Refused to type into a sensitive credential/payment field.")
        page.fill(selector, value, timeout=10000)
        return {"status": "success", "url": page.url or safe_url, "selector": selector, "typed_length": len(value)}
    return _run_with_isolated_page(url, _act)


def open_isolated_login_browser(url: str = "https://accounts.google.com") -> Dict[str, Any]:
    """Launch a visible isolated Chromium window using data/browser_profile/ for manual user sign-in.
    Runs detached in a background thread so the API returns immediately without blocking.
    """
    import threading

    safe_url = _validate_target_url(url)
    try:
        from playwright.sync_api import sync_playwright  # type: ignore  # noqa: F401
    except ImportError as exc:
        raise RuntimeError(
            "Playwright is not installed. Run: .\\.venv\\Scripts\\pip install playwright && .\\.venv\\Scripts\\playwright install chromium"
        ) from exc

    cfg = load_settings()
    profile_dir = os.path.abspath(cfg.browser_profile_dir)
    os.makedirs(profile_dir, exist_ok=True)

    def _launch():
        from playwright.sync_api import sync_playwright  # type: ignore
        with sync_playwright() as p:
            ctx = p.chromium.launch_persistent_context(
                user_data_dir=profile_dir,
                headless=False,
                accept_downloads=False,
                viewport={"width": 1280, "height": 800},
            )
            page = ctx.pages[0] if ctx.pages else ctx.new_page()
            try:
                page.goto(safe_url, wait_until="domcontentloaded", timeout=30000)
                # Keep browser open until the user closes the window
                page.wait_for_event("close", timeout=0)
            except Exception:
                pass
            finally:
                try:
                    ctx.close()
                except Exception:
                    pass

    threading.Thread(target=_launch, daemon=True, name="raphael-browser-login").start()
    return {
        "ok": True,
        "url": safe_url,
        "profile_dir": cfg.browser_profile_dir,
        "message": "Isolated Chromium window launched. Sign in manually and close the window when finished.",
    }


def browser_submit(url: str, selector: str = "form") -> Dict[str, Any]:
    def _act(page, safe_url):
        page.locator(selector).first.evaluate("el => el.submit ? el.submit() : el.click()")
        page.wait_for_load_state("domcontentloaded", timeout=10000)
        return {"status": "success", "url": page.url, "submitted": selector}
    return _run_with_isolated_page(url, _act)
