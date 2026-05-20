#!/usr/bin/env python3
"""
Stealth browser with automatic CAPTCHA solving fallback.

Layer 1: CloakBrowser (prevents CAPTCHAs from appearing)
Layer 2: CapSolver / 2Captcha (solves CAPTCHAs that slip through)

Usage:
    python3 stealth_browse.py --url "https://example.com"
    python3 stealth_browse.py --url "https://example.com" --humanize --headless
    python3 stealth_browse.py --url "https://example.com" --solve-captcha
"""

import argparse
import base64
import json
import os
import re
import sys
import time
from pathlib import Path


def _js_safe(value):
    """Safely encode a value for embedding in JavaScript string literals."""
    return json.dumps(str(value))


# ── Config ──────────────────────────────────────────────────────────────────

CAPSOLVER_API_URL = "https://api.capsolver.com/createTask"
CAPSOLVER_RESULT_URL = "https://api.capsolver.com/getTaskResult"
TWOCAPTCHA_API_URL = "https://2captcha.com/in.php"
TWOCAPTCHA_RESULT_URL = "https://2captcha.com/res.php"

CAPTCHA_INDICATORS = [
    "recaptcha",
    "g-recaptcha",
    "hcaptcha",
    "h-captcha",
    "cf-challenge",
    "challenge-running",
    "challenge-platform",
    "checking your browser",
    "verify you are human",
    "please complete the security check",
    "cf-turnstile",
    "turnstile-wrapper",
    "funcaptcha",
    "arkose",
    "arkoselabs",
    "aws-waf",
    "captchacharacters",
    "friendly-challenge",
    "friendlycaptcha",
    "frc-captcha",
    "keycaptcha",
    "datadome",
    "dd-js",
    "kasada",
    "cdn.cas",
    "akamai",
    "akamaized",
    "ak.bm",
    "incapsula",
    "imperva",
    "visid_incap",
    "reese84",
    "smartcaptcha",
    "js-captcha-si",
    "vk.com/captcha",
    "captcha.vk",
    "tencent.com/captcha",
    "tcaptcha",
    "leminnow",
    "lemin-captcha",
    "mtcaptcha",
    "cybersiara",
    "cutcaptcha",
    "capy.me",
    "capy-captcha",
    "atbcaptcha",
    "aidigger",
    "altcha",
    "prosopo",
    "procaptcha",
    "yidun",
    "nvc",
    "captchafox",
    "huntdiscaptcha",
]


def get_api_keys():
    """Load API keys from config files or env vars."""
    keys = {}

    # CapSolver
    capsolver_key = os.getenv("CAPSOLVER_API_KEY")
    if not capsolver_key:
        path = Path.home() / ".config" / "capsolver" / "api_key"
        if path.exists():
            capsolver_key = path.read_text().strip()
    keys["capsolver"] = capsolver_key

    # 2Captcha
    twocaptcha_key = os.getenv("CAPTCHA_API_KEY") or os.getenv("TWOCAPTCHA_API_KEY")
    if not twocaptcha_key:
        path = Path.home() / ".config" / "2captcha" / "api_key"
        if path.exists():
            twocaptcha_key = path.read_text().strip()
    keys["2captcha"] = twocaptcha_key

    return keys


def detect_captcha(page):
    """Detect if a CAPTCHA is present on the page. Returns type or None."""
    try:
        content = page.content().lower()

        # ── Cloudflare checks FIRST (Turnstile uses data-sitekey too) ──

        # Cloudflare active challenge / interstitial
        if any(x in content for x in ["cf-challenge", "challenge-running"]):
            return "cloudflare"

        if "checking your browser" in content and "cloudflare" in content:
            return "cloudflare_interstitial"

        # Cloudflare Turnstile widget
        # NOTE: Many sites embed Turnstile as invisible spam protection.
        # Only flag as cloudflare if it's actually blocking access.
        if "cf-turnstile" in content or "turnstile-wrapper" in content:
            has_turnstile = page.evaluate(
                """() => {
                // Must have actual Turnstile widget, not just the word in text
                const div = document.querySelector('.cf-turnstile, [data-sitekey].cf-turnstile, turnstile-wrapper');
                const iframe = document.querySelector('iframe[src*="challenges.cloudflare.com"]');
                return div !== null || iframe !== null;
            }"""
            )
            if has_turnstile:
                return "cloudflare"

        # ── hCaptcha ──

        if "h-captcha" in content or "hcaptcha" in content or "hcaptcha.com" in content:
            has_iframe = page.evaluate(
                """() => {
                const iframe = document.querySelector('iframe[src*="hcaptcha"]');
                const div = document.querySelector('.h-captcha, [data-hcaptcha-sitekey], [data-sitekey][class*=hcaptcha]');
                const script = document.querySelector('script[src*="hcaptcha"]');
                return iframe !== null || div !== null || script !== null;
            }"""
            )
            if has_iframe:
                return "hcaptcha"

        # ── reCAPTCHA (checked after Turnstile — both use data-sitekey) ──

        if "g-recaptcha" in content or "recaptcha" in content:
            # Check for actual reCAPTCHA widget — be specific to avoid
            # matching Turnstile pages that also have data-sitekey.
            has_widget = page.evaluate(
                """() => {
                // Must have reCAPTCHA-specific elements (not just data-sitekey)
                const recaptchaDiv = document.querySelector('.g-recaptcha');
                const recaptchaIframe = document.querySelector('iframe[src*="recaptcha"]');
                const recaptchaScript = document.querySelector('script[src*="recaptcha"]');
                // Exclude if only Turnstile is present
                const hasTurnstile = document.querySelector('.cf-turnstile, iframe[src*="challenges.cloudflare.com"]');
                const hasRecaptcha = recaptchaDiv !== null || recaptchaIframe !== null || recaptchaScript !== null;
                // If both are present, prefer Turnstile only if recaptcha div is absent
                if (hasTurnstile && !recaptchaDiv) return false;
                return hasRecaptcha;
            }"""
            )
            if has_widget:
                # FIRST: Check if it's enterprise
                is_enterprise = page.evaluate(
                    """() => {
                    const enterpriseScript = document.querySelector('script[src*="recaptcha/enterprise"]');
                    const enterpriseConfig = typeof ___grecaptcha_cfg !== 'undefined' &&
                        Object.values(___grecaptcha_cfg.clients || {}).some(c => c?.enterprise);
                    return enterpriseScript !== null || enterpriseConfig;
                }"""
                )
                if is_enterprise:
                    return "recaptcha_enterprise"

                # THEN: Check if it's v3 (no visible checkbox, just a score-based challenge)
                is_v3 = page.evaluate(
                    """() => {
                    // v3 widgets use a badge (not a checkbox)
                    const badge = document.querySelector('.grecaptcha-badge');
                    const v3script = document.querySelector('script[src*="recaptcha"][src*="render="]');
                    // If there's a badge and NO visible checkbox iframe, it's v3
                    const checkbox = document.querySelector('iframe[src*="recaptcha"][src*="bframe"]');
                    return (badge !== null || v3script !== null) && checkbox === null;
                }"""
                )
                return "recaptcha_v3" if is_v3 else "recaptcha"

        # ── GeeTest ──

        if any(x in content for x in ["geetest", "gee.captcha", "gee-test"]):
            has_geetest = page.evaluate(
                """() => {
                // GeeTest embeds a script and creates a div.geetest_holder or uses initGeetest
                const div = document.querySelector('.geetest_holder, .geetest_panel, [class*="geetest"]');
                const script = document.querySelector('script[src*="geetest"]');
                return div !== null || script !== null;
            }"""
            )
            if has_geetest:
                return "geetest"

        # ── FunCaptcha / Arkose Labs ──

        if any(x in content for x in ["arkose", "funcaptcha", "arkoselabs"]):
            has_funcaptcha = page.evaluate(
                """() => {
                const script = document.querySelector('script[src*="arkose"], script[src*="funcaptcha"], script[src*="arkoselabs"]');
                const iframe = document.querySelector('iframe[src*="arkose"], iframe[src*="funcaptcha"]');
                const div = document.querySelector('#arkose, [data-arkose], .arkose-iframe-container, .funcaptcha');
                return script !== null || iframe !== null || div !== null;
            }"""
            )
            if has_funcaptcha:
                return "funcaptcha"

        # ── Amazon WAF ──

        if any(x in content for x in ["captchacharacters", "aws-waf", "amazon-waf"]):
            has_amazon_waf = page.evaluate(
                """() => {
                const div = document.querySelector('#captchacharacters, .captchacharacters, [id*="captcha"][id*="amazon"]');
                const script = document.querySelector('script[src*="captcha.js"], script[src*="aws-waf"]');
                return div !== null || script !== null;
            }"""
            )
            if has_amazon_waf:
                return "amazon_waf"

        # ── Friendly Captcha ──

        if any(x in content for x in ["frc-captcha", "friendly-challenge", "friendlycaptcha"]):
            has_friendly = page.evaluate(
                """() => {
                const div = document.querySelector('.frc-captcha, [data-sitekey].frc-captcha, frc-captcha');
                const script = document.querySelector('script[src*="friendly-challenge"], script[src*="friendlycaptcha"], script[src*="frc"]');
                return div !== null || script !== null;
            }"""
            )
            if has_friendly:
                return "friendly_captcha"

        # ── KeyCaptcha ──

        if "keycaptcha" in content:
            has_keycaptcha = page.evaluate(
                """() => {
                const script = document.querySelector('script[src*="keycaptcha"]');
                const div = document.querySelector('#kc_div, .keycaptcha, [id*="keycaptcha"]');
                return script !== null || div !== null;
            }"""
            )
            if has_keycaptcha:
                return "keycaptcha"

        # ── DataDome ──

        if any(x in content for x in ["datadome", "dd-js"]):
            has_datadome = page.evaluate(
                """() => {
                const script = document.querySelector('script[src*="datadome"], script[src*="dd-js"]');
                const iframe = document.querySelector('iframe[src*="datadome"], iframe[src*="captcha.datadome"]');
                const cookie = document.cookie.includes('datadome');
                return script !== null || iframe !== null || cookie;
            }"""
            )
            if has_datadome:
                return "datadome"

        # ── Kasada ──

        if any(x in content for x in ["kasada", "cdn.cas"]):
            has_kasada = page.evaluate(
                """() => {
                const script = document.querySelector('script[src*="kasada"], script[src*="cdn.cas"], script[id*="kasada"]');
                const meta = document.querySelector('meta[name*="kasada"], meta[content*="kasada"]');
                const body = document.body?.innerHTML?.toLowerCase() || '';
                const hasKasada = body.includes('kasada') && body.includes('cdv_');
                return script !== null || meta !== null || hasKasada;
            }"""
            )
            if has_kasada:
                return "kasada"

        # ── Akamai / Akamai BMP ──

        if any(x in content for x in ["akamai", "akamaized", "ak.bm"]):
            has_akamai = page.evaluate(
                """() => {
                const script = document.querySelector('script[src*="akamai"], script[src*="akamai.bmp"], script[src*=".akamaized.net"]');
                const pixel = document.querySelector('img[src*="akamai"][width="1"], img[src*="ak.bm"]');
                const body = document.body?.innerHTML?.toLowerCase() || '';
                const hasAkamai = (body.includes('akamai') || body.includes('ak.bm')) && body.includes('pixel');
                return script !== null || pixel !== null || hasAkamai;
            }"""
            )
            if has_akamai:
                return "akamai"

        # ── Imperva / Incapsula ──

        if any(x in content for x in ["incapsula", "imperva", "incap_ses", "visid_incap", "reese84"]):
            has_imperva = page.evaluate(
                """() => {
                const script = document.querySelector('script[src*="incapsula"], script[src*="imperva"]');
                const cookie = document.cookie.includes('incap_ses') || document.cookie.includes('visid_incap');
                const body = document.body?.innerHTML?.toLowerCase() || '';
                const hasImperva = body.includes('incapsula') && (body.includes('_incap') || body.includes('reese84'));
                return script !== null || cookie || hasImperva;
            }"""
            )
            if has_imperva:
                return "imperva"

        # ── Yandex SmartCaptcha ──

        if any(x in content for x in ["smartcaptcha", "js-captcha-si"]):
            has_yandex = page.evaluate(
                """() => {
                const script = document.querySelector('script[src*="smartcaptcha"]');
                const div = document.querySelector('.smart-captcha, #js-captcha-si');
                return script !== null || div !== null;
            }"""
            )
            if has_yandex:
                return "yandex"

        # ── VK Captcha ──

        if any(x in content for x in ["vk.com/captcha", "captcha.vk"]):
            has_vk = page.evaluate(
                """() => {
                const img = document.querySelector('img[src*="vk.com/captcha"], img[src*="captcha.vk"]');
                const div = document.querySelector('#captcha');
                return img !== null || div !== null;
            }"""
            )
            if has_vk:
                return "vk_captcha"

        # ── Tencent Captcha ──

        if any(x in content for x in ["tencent.com/captcha", "tcaptcha"]):
            has_tencent = page.evaluate(
                """() => {
                const script = document.querySelector('script[src*="tencent.com/captcha"]');
                const div = document.querySelector('#tcaptcha_transform_dy, .tcaptcha');
                return script !== null || div !== null;
            }"""
            )
            if has_tencent:
                return "tencent"

        # ── Lemin CAPTCHA ──

        if any(x in content for x in ["leminnow", "lemin-captcha"]):
            has_lemin = page.evaluate(
                """() => {
                const script = document.querySelector('script[src*="leminnow"]');
                const div = document.querySelector('.lemin-captcha, #lemin-captcha');
                return script !== null || div !== null;
            }"""
            )
            if has_lemin:
                return "lemin"

        # ── MTCaptcha ──

        if "mtcaptcha" in content:
            has_mtcaptcha = page.evaluate(
                """() => {
                const script = document.querySelector('script[src*="mtcaptcha"]');
                const div = document.querySelector('.mtcaptcha, #mtcaptcha-verify-form');
                return script !== null || div !== null;
            }"""
            )
            if has_mtcaptcha:
                return "mtcaptcha"

        # ── CyberSiARA ──

        if "cybersiara" in content:
            has_cybersiara = page.evaluate(
                """() => {
                const script = document.querySelector('script[src*="cybersiara"]');
                const div = document.querySelector('.cybersiara-slider');
                const iframe = document.querySelector('iframe[src*="cybersiara"]');
                return script !== null || div !== null || iframe !== null;
            }"""
            )
            if has_cybersiara:
                return "cybersiara"

        # ── Cutcaptcha ──

        if "cutcaptcha" in content:
            has_cutcaptcha = page.evaluate(
                """() => {
                const script = document.querySelector('script[src*="cutcaptcha"]');
                const div = document.querySelector('.cutcaptcha, #cc-captcha');
                return script !== null || div !== null;
            }"""
            )
            if has_cutcaptcha:
                return "cutcaptcha"

        # ── Capy CAPTCHA ──

        if any(x in content for x in ["capy.me", "capy-captcha"]):
            has_capy = page.evaluate(
                """() => {
                const script = document.querySelector('script[src*="capy.me"]');
                const div = document.querySelector('.capy-captcha, #capy-captcha');
                return script !== null || div !== null;
            }"""
            )
            if has_capy:
                return "capy"

        # ── atbCAPTCHA ──

        if any(x in content for x in ["atbcaptcha", "aidigger"]):
            has_atbcaptcha = page.evaluate(
                """() => {
                const script = document.querySelector('script[src*="aidigger"]');
                const div = document.querySelector('.atbcaptcha');
                return script !== null || div !== null;
            }"""
            )
            if has_atbcaptcha:
                return "atbcaptcha"

        # ── ALTCHA (proof-of-work) ──

        if "altcha" in content:
            has_altcha = page.evaluate(
                """() => {
                const widget = document.querySelector('altcha-widget, .altcha');
                const script = document.querySelector('script[src*="altcha"]');
                return widget !== null || script !== null;
            }"""
            )
            if has_altcha:
                return "altcha"

        # ── Prosopo Procaptcha ──

        if any(x in content for x in ["prosopo", "procaptcha"]):
            has_procaptcha = page.evaluate(
                """() => {
                const script = document.querySelector('script[src*="prosopo"]');
                const div = document.querySelector('.procaptcha, [data-procaptcha]');
                return script !== null || div !== null;
            }"""
            )
            if has_procaptcha:
                return "procaptcha"

        # ── Yidun / NECaptcha (stub) ──

        if "yidun" in content:
            has_yidun = page.evaluate(
                """() => {
                const script = document.querySelector('script[src*="yidun"]');
                const div = document.querySelector('.yidun');
                return script !== null || div !== null;
            }"""
            )
            if has_yidun:
                return "yidun"

        # ── Alibaba Cloud Captcha (stub) ──

        if any(x in content for x in ["nvc", "nc_1_wrapper"]):
            has_alibaba = page.evaluate(
                """() => {
                const script = document.querySelector('script[src*="aliyun"], script[src*="nvc"]');
                const div = document.querySelector('#nc_1_wrapper');
                return script !== null || div !== null;
            }"""
            )
            if has_alibaba:
                return "alibaba"

        # ── Binance Captcha (stub) ──

        if "binance" in content:
            has_binance = page.evaluate(
                """() => {
                const script = document.querySelector('script[src*="binance"]');
                const captchaEl = document.querySelector('[class*="captcha"], [id*="captcha"]');
                return script !== null && captchaEl !== null;
            }"""
            )
            if has_binance:
                return "binance"

        # ── Temu Captcha (stub) ──

        if "temu" in content:
            has_temu = page.evaluate(
                """() => {
                const script = document.querySelector('script[src*="temu"]');
                const geetest = document.querySelector('.geetest_holder, [class*="captcha"]');
                return script !== null && geetest !== null;
            }"""
            )
            if has_temu:
                return "temu"

        # ── CaptchaFox (stub) ──

        if "captchafox" in content:
            has_captchafox = page.evaluate(
                """() => {
                const script = document.querySelector('script[src*="captchafox"]');
                const div = document.querySelector('.captchafox');
                return script !== null || div !== null;
            }"""
            )
            if has_captchafox:
                return "captchafox"

        # ── Hunt Captcha (stub) ──

        if any(x in content for x in ["huntdiscaptcha", "hunt"]):
            has_huntcaptcha = page.evaluate(
                """() => {
                const script = document.querySelector('script[src*="huntdiscaptcha"], script[src*="hunt"]');
                return script !== null;
            }"""
            )
            if has_huntcaptcha:
                return "huntcaptcha"

        # ── Classic image CAPTCHA ──

        # Look for img elements with captcha-related src + nearby input
        has_image_captcha = page.evaluate(
            """() => {
            const imgs = document.querySelectorAll('img');
            for (const img of imgs) {
                const src = (img.src || '').toLowerCase();
                if (src.endsWith('.svg')) continue;  // Skip SVGs (logos, icons)
                if (src.includes('captcha') || src.includes('capcha') || src.includes('securimage')
                    || src.includes('captch') || src.includes('simplecaptcha')) {
                    // Check if there's an input field nearby for the answer
                    const form = img.closest('form');
                    const parent = img.parentElement;
                    const inputs = form ? form.querySelectorAll('input[type="text"]') : [];
                    const nearbyInputs = parent ? parent.parentElement.querySelectorAll('input[type="text"]') : [];
                    if (inputs.length > 0 || nearbyInputs.length > 0) return true;
                }
            }
            return false;
        }"""
        )
        if has_image_captcha:
            return "image"

        # ── Generic indicators ──

        for indicator in ["verify you are human", "please complete the security check"]:
            if indicator in content:
                return "generic"

        return None
    except Exception as e:
        print(f"Warning: CAPTCHA detection error: {e}", file=sys.stderr)
        return None


def _captcha_already_solved(page, captcha_type):
    """Check if a CAPTCHA was already solved on this page.

    After injecting a token, the widget/iframe may still be in the DOM,
    so detect_captcha() would flag it again. This checks for actual
    solved state instead.
    """
    try:
        if captcha_type in ("recaptcha", "recaptcha_v3"):
            # Check if g-recaptcha-response has a token value
            has_token = page.evaluate(
                """() => {
                const el = document.getElementById('g-recaptcha-response');
                if (el && el.value && el.value.length > 10) return true;
                // Also check for common success indicators in page text
                const body = (document.body?.innerText || '').toLowerCase();
                if (body.includes('captcha is passed') || body.includes('verified successfully')
                    || body.includes('verification successful') || body.includes('captcha passed')) return true;
                return false;
            }"""
            )
            return has_token
        elif captcha_type == "hcaptcha":
            has_token = page.evaluate(
                """() => {
                const el = document.querySelector('[name="h-captcha-response"]');
                if (el && el.value && el.value.length > 10) return true;
                return false;
            }"""
            )
            return has_token
        elif captcha_type == "image":
            # Image CAPTCHA is solved once text is in the input field
            has_text = page.evaluate(
                """() => {
                const inputs = document.querySelectorAll('input[type="text"]');
                for (const inp of inputs) {
                    const name = (inp.name || '').toLowerCase();
                    if ((name.includes('captcha') || name.includes('capcha') || name.includes('answer')
                        || name.includes('code')) && inp.value.length > 0) return true;
                }
                return false;
            }"""
            )
            return has_text
        elif captcha_type in ("cloudflare", "cloudflare_interstitial"):
            # Check Turnstile token first
            has_turnstile_token = page.evaluate(
                """() => {
                const el = document.querySelector('[name="cf-turnstile-response"]');
                if (el && el.value && el.value.length > 10) return true;
                // Also check for common success indicators
                const body = (document.body?.innerText || '').toLowerCase();
                if (body.includes('captcha is passed') || body.includes('verified successfully')
                    || body.includes('verification successful') || body.includes('success')) return true;
                return false;
            }"""
            )
            if has_turnstile_token:
                return True
            # Fall back to checking if challenge is gone
            return detect_captcha(page) is None
        elif captcha_type == "recaptcha_enterprise":
            # Same check as reCAPTCHA v2
            has_token = page.evaluate(
                """() => {
                const el = document.getElementById('g-recaptcha-response');
                if (el && el.value && el.value.length > 10) return true;
                const body = (document.body?.innerText || '').toLowerCase();
                if (body.includes('captcha is passed') || body.includes('verified successfully')) return true;
                return false;
            }"""
            )
            return has_token
        elif captcha_type == "funcaptcha":
            has_token = page.evaluate(
                """() => {
                const el = document.querySelector('input[name="fc-token"], input[name="funcaptcha_token"]');
                if (el && el.value && el.value.length > 10) return true;
                return false;
            }"""
            )
            return has_token
        elif captcha_type == "amazon_waf":
            # Amazon WAF solved = page reloaded with cookie, CAPTCHA gone
            return detect_captcha(page) is None
        elif captcha_type == "friendly_captcha":
            has_token = page.evaluate(
                """() => {
                const el = document.querySelector('.frc-captcha-solution, input[name="frc-captcha-solution"]');
                if (el && el.value && el.value.length > 10) return true;
                return false;
            }"""
            )
            return has_token
        elif captcha_type == "keycaptcha":
            has_token = page.evaluate(
                """() => {
                const el = document.querySelector('#capkey');
                if (el && el.value && el.value.length > 10) return true;
                return false;
            }"""
            )
            return has_token
        elif captcha_type == "datadome":
            # DataDome solved = cookie set and challenge gone
            return detect_captcha(page) is None
        elif captcha_type == "kasada":
            # Kasada solved = cookies set and challenge gone
            return detect_captcha(page) is None
        elif captcha_type == "akamai":
            # Akamai solved = cookies set and challenge gone
            return detect_captcha(page) is None
        elif captcha_type == "imperva":
            # Imperva solved = cookies set and challenge gone
            return detect_captcha(page) is None
        elif captcha_type == "yandex":
            has_token = page.evaluate(
                """() => {
                const el = document.querySelector('input[name="smart-captcha"], input[name="smart_captcha"]');
                if (el && el.value && el.value.length > 10) return true;
                return false;
            }"""
            )
            return has_token
        elif captcha_type == "vk_captcha":
            has_text = page.evaluate(
                """() => {
                const inp = document.querySelector('#captcha input[type="text"], input[name="captcha_key"]');
                if (inp && inp.value && inp.value.length > 0) return true;
                return false;
            }"""
            )
            return has_text
        elif captcha_type == "tencent":
            return detect_captcha(page) is None
        elif captcha_type == "lemin":
            has_token = page.evaluate(
                """() => {
                const el = document.querySelector('input[name="lemin_answer"], .lemin-captcha input[type="hidden"]');
                if (el && el.value && el.value.length > 10) return true;
                return false;
            }"""
            )
            return has_token
        elif captcha_type == "mtcaptcha":
            has_token = page.evaluate(
                """() => {
                const el = document.querySelector('input[name="mtcaptcha-verified-token"]');
                if (el && el.value && el.value.length > 10) return true;
                return false;
            }"""
            )
            return has_token
        elif captcha_type == "cybersiara":
            return detect_captcha(page) is None
        elif captcha_type == "cutcaptcha":
            return detect_captcha(page) is None
        elif captcha_type == "capy":
            has_token = page.evaluate(
                """() => {
                const el = document.querySelector('input[name="capy_captchakey"], input[name="capy_challengekey"]');
                if (el && el.value && el.value.length > 10) return true;
                return false;
            }"""
            )
            return has_token
        elif captcha_type == "atbcaptcha":
            return detect_captcha(page) is None
        elif captcha_type == "altcha":
            has_token = page.evaluate(
                """() => {
                const el = document.querySelector('input[name="altcha"], .altcha input[type="hidden"]');
                if (el && el.value && el.value.length > 10) return true;
                return false;
            }"""
            )
            return has_token
        elif captcha_type == "procaptcha":
            return detect_captcha(page) is None
        elif captcha_type in ("yidun", "alibaba", "binance", "temu", "captchafox", "huntcaptcha"):
            return detect_captcha(page) is None
    except Exception:
        pass
    return False


def extract_recaptcha_params(page):
    """Extract reCAPTCHA sitekey and other params from page."""
    try:
        sitekey = page.evaluate(
            """() => {
            // Try data-sitekey attribute
            const el = document.querySelector('[data-sitekey]');
            if (el) return el.getAttribute('data-sitekey');
            // Try iframe src
            const iframe = document.querySelector('iframe[src*="recaptcha"]');
            if (iframe) {
                const match = iframe.src.match(/[?&]k=([^&]+)/);
                if (match) return match[1];
            }
            return null;
        }"""
        )
        return {"sitekey": sitekey, "pageurl": page.url}
    except Exception as e:
        print(f"Warning: Could not extract reCAPTCHA params: {e}", file=sys.stderr)
        return None


def extract_hcaptcha_params(page):
    """Extract hCaptcha sitekey from page."""
    try:
        sitekey = page.evaluate(
            """() => {
            // Standard attribute
            const el = document.querySelector('[data-sitekey], [data-hcaptcha-sitekey]');
            if (el) {
                return el.getAttribute('data-sitekey') || el.getAttribute('data-hcaptcha-sitekey');
            }
            // Iframe src
            const iframe = document.querySelector('iframe[src*="hcaptcha"]');
            if (iframe) {
                const match = iframe.src.match(/[?&]k=([^&]+)/);
                if (match) return match[1];
            }
            return null;
        }"""
        )
        # Fallback: search page HTML for hCaptcha UUID sitekey
        if not sitekey:
            import re
            content = page.content()
            uuids = re.findall(r'[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}', content)
            # hCaptcha sitekeys are UUIDs — take the first one if page has hCaptcha
            # (most pages only have one UUID, and it's the sitekey)
            if uuids:
                sitekey = uuids[0]
                print(f'  Extracted hCaptcha sitekey from page HTML: {sitekey}', file=sys.stderr)
        return {"sitekey": sitekey, "pageurl": page.url}
    except Exception as e:
        print(f"Warning: Could not extract hCaptcha params: {e}", file=sys.stderr)
        return None


def extract_turnstile_params(page):
    """Extract Cloudflare Turnstile sitekey from page."""
    try:
        sitekey = page.evaluate(
            """() => {
            // Try data-sitekey on turnstile widget
            const el = document.querySelector('[data-sitekey]');
            if (el) return el.getAttribute('data-sitekey');
            // Try hidden input
            const input = document.querySelector('input[name="cf-turnstile-response"]');
            if (input) {
                const parent = input.closest('[data-sitekey]');
                if (parent) return parent.getAttribute('data-sitekey');
            }
            // Try from script
            const scripts = document.querySelectorAll('script');
            for (const s of scripts) {
                const match = s.textContent.match(/sitekey['"]\\s*[:=]\\s*['"]([^'"]+)['"]/);
                if (match) return match[1];
            }
            return null;
        }"""
        )
        return {"sitekey": sitekey, "pageurl": page.url}
    except Exception as e:
        print(f"Warning: Could not extract Turnstile params: {e}", file=sys.stderr)
        return None


# ── Solvers ─────────────────────────────────────────────────────────────────


def solve_with_capsolver(task_data, api_key, timeout=120):
    """Solve a CAPTCHA task via CapSolver API. Returns solution dict."""
    task_data["clientKey"] = api_key

    print(f"  Submitting to CapSolver (type: {task_data.get('task', {}).get('type', 'unknown')})...", file=sys.stderr)
    response = _post_json(CAPSOLVER_API_URL, task_data)
    result = response.json()

    if result.get("errorId") != 0:
        raise Exception(f"CapSolver submit failed: {result.get('errorDescription', 'Unknown')}")

    task_id = result["taskId"]
    print(f"  Task ID: {task_id}", file=sys.stderr)

    # Poll for result
    start = time.time()
    while time.time() - start < timeout:
        time.sleep(3)
        check = {"clientKey": api_key, "taskId": task_id}
        resp = _post_json(CAPSOLVER_RESULT_URL, check).json()

        if resp.get("status") == "ready":
            elapsed = int(time.time() - start)
            print(f"  ✓ Solved in {elapsed}s", file=sys.stderr)
            return resp["solution"]
        elif resp.get("status") == "processing":
            continue
        else:
            raise Exception(f"CapSolver error: {resp.get('errorDescription', 'Unknown')}")

    raise TimeoutError(f"CapSolver timeout after {timeout}s")


def solve_recaptcha_v2_capsolver(api_key, sitekey, pageurl, invisible=False):
    """Solve reCAPTCHA v2 via CapSolver. Returns token string."""
    task = {
        "task": {
            "type": "ReCaptchaV2TaskProxyLess",
            "websiteURL": pageurl,
            "websiteKey": sitekey,
        }
    }
    if invisible:
        task["task"]["isInvisible"] = True

    solution = solve_with_capsolver(task, api_key)
    return solution["gRecaptchaResponse"]


def solve_hcaptcha_capsolver(api_key, sitekey, pageurl):
    """Solve hCaptcha via CapSolver. Returns token string."""
    task = {
        "task": {
            "type": "HCaptchaTaskProxyLess",
            "websiteURL": pageurl,
            "websiteKey": sitekey,
        }
    }
    solution = solve_with_capsolver(task, api_key)
    return solution["gRecaptchaResponse"]


def solve_hcaptcha_2captcha(api_key, sitekey, pageurl, timeout=180):
    """Solve hCaptcha via 2Captcha. Returns token string."""
    import requests as _requests

    print(f"  Submitting hCaptcha to 2Captcha...", file=sys.stderr)
    params = {
        "key": api_key,
        "method": "hcaptcha",
        "sitekey": sitekey,
        "pageurl": pageurl,
        "json": 1,
    }
    resp = _requests.post(TWOCAPTCHA_API_URL, data=params).json()
    if resp.get("status") != 1:
        raise Exception(f"2Captcha hCaptcha submit failed: {resp.get('request', 'Unknown')}")

    request_id = resp["request"]
    print(f"  Task ID: {request_id}", file=sys.stderr)

    # hCaptcha takes longer — wait 15s before first poll
    time.sleep(15)

    start = time.time()
    while time.time() - start < timeout:
        time.sleep(5)
        check_params = {
            "key": api_key,
            "action": "get",
            "id": request_id,
            "json": 1,
        }
        resp = _requests.get(TWOCAPTCHA_RESULT_URL, params=check_params).json()
        if resp.get("status") == 1:
            elapsed = int(time.time() - start)
            print(f"  ✓ hCaptcha solved in {elapsed}s", file=sys.stderr)
            return resp["request"]
        elif resp.get("request") == "CAPCHA_NOT_READY":
            continue
        else:
            raise Exception(f"2Captcha hCaptcha error: {resp.get('request', 'Unknown')}")

    raise TimeoutError(f"2Captcha hCaptcha timeout after {timeout}s")


def solve_turnstile_capsolver(api_key, sitekey, pageurl):
    """Solve Cloudflare Turnstile via CapSolver. Returns token string."""
    task = {
        "task": {
            "type": "AntiTurnstileTaskProxyLess",
            "websiteURL": pageurl,
            "websiteKey": sitekey,
        }
    }
    solution = solve_with_capsolver(task, api_key)
    return solution.get("token") or solution.get("gRecaptchaResponse", "")


def solve_recaptcha_v2_2captcha(api_key, sitekey, pageurl, invisible=False, timeout=120):
    """Solve reCAPTCHA v2 via 2Captcha. Returns token string."""
    import requests as _requests

    print(f"  Submitting to 2Captcha...", file=sys.stderr)
    params = {
        "key": api_key,
        "method": "userrecaptcha",
        "googlekey": sitekey,
        "pageurl": pageurl,
        "invisible": int(invisible),
        "json": 1,
    }
    resp = _requests.post(TWOCAPTCHA_API_URL, data=params).json()
    if resp.get("status") != 1:
        raise Exception(f"2Captcha submit failed: {resp.get('request', 'Unknown')}")

    request_id = resp["request"]
    print(f"  Task ID: {request_id}", file=sys.stderr)

    # Wait before polling
    time.sleep(10)

    start = time.time()
    while time.time() - start < timeout:
        time.sleep(5)
        check_params = {
            "key": api_key,
            "action": "get",
            "id": request_id,
            "json": 1,
        }
        resp = _requests.get(TWOCAPTCHA_RESULT_URL, params=check_params).json()
        if resp.get("status") == 1:
            elapsed = int(time.time() - start)
            print(f"  ✓ Solved in {elapsed}s", file=sys.stderr)
            return resp["request"]
        elif resp.get("request") == "CAPCHA_NOT_READY":
            continue
        else:
            raise Exception(f"2Captcha error: {resp.get('request', 'Unknown')}")

    raise TimeoutError(f"2Captcha timeout after {timeout}s")


def solve_recaptcha_v3_2captcha(api_key, sitekey, pageurl, action="verify", min_score=0.9, timeout=120):
    """Solve reCAPTCHA v3 via 2Captcha. Returns token string."""
    import requests as _requests

    print(f"  Submitting reCAPTCHA v3 to 2Captcha...", file=sys.stderr)
    params = {
        "key": api_key,
        "method": "userrecaptcha",
        "version": "v3",
        "googlekey": sitekey,
        "pageurl": pageurl,
        "action": action,
        "min_score": min_score,
        "json": 1,
    }
    resp = _requests.post(TWOCAPTCHA_API_URL, data=params).json()
    if resp.get("status") != 1:
        raise Exception(f"2Captcha v3 submit failed: {resp.get('request', 'Unknown')}")

    request_id = resp["request"]
    print(f"  Task ID: {request_id}", file=sys.stderr)

    time.sleep(10)

    start = time.time()
    while time.time() - start < timeout:
        time.sleep(5)
        check_params = {
            "key": api_key,
            "action": "get",
            "id": request_id,
            "json": 1,
        }
        resp = _requests.get(TWOCAPTCHA_RESULT_URL, params=check_params).json()
        if resp.get("status") == 1:
            elapsed = int(time.time() - start)
            print(f"  ✓ Solved v3 in {elapsed}s", file=sys.stderr)
            return resp["request"]
        elif resp.get("request") == "CAPCHA_NOT_READY":
            continue
        else:
            raise Exception(f"2Captcha v3 error: {resp.get('request', 'Unknown')}")

    raise TimeoutError(f"2Captcha v3 timeout after {timeout}s")


def solve_recaptcha_v3_capsolver(api_key, sitekey, pageurl, action="verify", min_score=0.9):
    """Solve reCAPTCHA v3 via CapSolver. Returns token string."""
    task = {
        "task": {
            "type": "ReCaptchaV3TaskProxyLess",
            "websiteURL": pageurl,
            "websiteKey": sitekey,
            "pageAction": action,
            "minScore": min_score,
        }
    }
    solution = solve_with_capsolver(task, api_key)
    return solution["gRecaptchaResponse"]


def solve_turnstile_2captcha(api_key, sitekey, pageurl, timeout=120):
    """Solve Cloudflare Turnstile via 2Captcha. Returns token string."""
    import requests as _requests

    print(f"  Submitting Turnstile to 2Captcha...", file=sys.stderr)
    params = {
        "key": api_key,
        "method": "turnstile",
        "sitekey": sitekey,
        "pageurl": pageurl,
        "json": 1,
    }
    resp = _requests.post(TWOCAPTCHA_API_URL, data=params).json()
    if resp.get("status") != 1:
        raise Exception(f"2Captcha Turnstile submit failed: {resp.get('request', 'Unknown')}")

    request_id = resp["request"]
    print(f"  Task ID: {request_id}", file=sys.stderr)

    time.sleep(10)

    start = time.time()
    while time.time() - start < timeout:
        time.sleep(5)
        check_params = {
            "key": api_key,
            "action": "get",
            "id": request_id,
            "json": 1,
        }
        resp = _requests.get(TWOCAPTCHA_RESULT_URL, params=check_params).json()
        if resp.get("status") == 1:
            elapsed = int(time.time() - start)
            print(f"  ✓ Turnstile solved in {elapsed}s", file=sys.stderr)
            return resp["request"]
        elif resp.get("request") == "CAPCHA_NOT_READY":
            continue
        else:
            raise Exception(f"2Captcha Turnstile error: {resp.get('request', 'Unknown')}")

    raise TimeoutError(f"2Captcha Turnstile timeout after {timeout}s")


def solve_geetest_2captcha(api_key, gt, challenge, pageurl, api_server="", timeout=180):
    """Solve GeeTest CAPTCHA via 2Captcha. Returns solution dict."""
    import requests as _requests

    print(f"  Submitting GeeTest to 2Captcha...", file=sys.stderr)
    params = {
        "key": api_key,
        "method": "geetest",
        "gt": gt,
        "challenge": challenge,
        "pageurl": pageurl,
        "json": 1,
    }
    if api_server:
        params["api_server"] = api_server

    resp = _requests.post(TWOCAPTCHA_API_URL, data=params).json()
    if resp.get("status") != 1:
        raise Exception(f"2Captcha GeeTest submit failed: {resp.get('request', 'Unknown')}")

    request_id = resp["request"]
    print(f"  Task ID: {request_id}", file=sys.stderr)

    # GeeTest takes longer — wait 20s before first poll
    time.sleep(20)

    start = time.time()
    while time.time() - start < timeout:
        time.sleep(5)
        check_params = {
            "key": api_key,
            "action": "get",
            "id": request_id,
            "json": 1,
        }
        resp = _requests.get(TWOCAPTCHA_RESULT_URL, params=check_params).json()
        if resp.get("status") == 1:
            elapsed = int(time.time() - start)
            print(f"  ✓ GeeTest solved in {elapsed}s", file=sys.stderr)
            return json.loads(resp["request"])
        elif resp.get("request") == "CAPCHA_NOT_READY":
            continue
        else:
            raise Exception(f"2Captcha GeeTest error: {resp.get('request', 'Unknown')}")

    raise TimeoutError(f"2Captcha GeeTest timeout after {timeout}s")


def solve_recaptcha_enterprise_2captcha(api_key, sitekey, pageurl, timeout=120):
    """Solve reCAPTCHA Enterprise via 2Captcha. Returns token string."""
    import requests as _requests

    print(f"  Submitting reCAPTCHA Enterprise to 2Captcha...", file=sys.stderr)
    params = {
        "key": api_key,
        "method": "userrecaptcha",
        "googlekey": sitekey,
        "pageurl": pageurl,
        "enterprise": 1,
        "json": 1,
    }
    resp = _requests.post(TWOCAPTCHA_API_URL, data=params).json()
    if resp.get("status") != 1:
        raise Exception(f"2Captcha enterprise submit failed: {resp.get('request', 'Unknown')}")

    request_id = resp["request"]
    print(f"  Task ID: {request_id}", file=sys.stderr)

    time.sleep(10)

    start = time.time()
    while time.time() - start < timeout:
        time.sleep(5)
        check_params = {
            "key": api_key,
            "action": "get",
            "id": request_id,
            "json": 1,
        }
        resp = _requests.get(TWOCAPTCHA_RESULT_URL, params=check_params).json()
        if resp.get("status") == 1:
            elapsed = int(time.time() - start)
            print(f"  ✓ Enterprise solved in {elapsed}s", file=sys.stderr)
            return resp["request"]
        elif resp.get("request") == "CAPCHA_NOT_READY":
            continue
        else:
            raise Exception(f"2Captcha enterprise error: {resp.get('request', 'Unknown')}")

    raise TimeoutError(f"2Captcha enterprise timeout after {timeout}s")


def solve_recaptcha_enterprise_capsolver(api_key, sitekey, pageurl):
    """Solve reCAPTCHA Enterprise via CapSolver. Returns token string."""
    task = {
        "task": {
            "type": "ReCaptchaV2EnterpriseTaskProxyLess",
            "websiteURL": pageurl,
            "websiteKey": sitekey,
        }
    }
    solution = solve_with_capsolver(task, api_key)
    return solution["gRecaptchaResponse"]


def solve_funcaptcha_2captcha(api_key, sitekey, pageurl, surl=None, timeout=120):
    """Solve FunCaptcha / Arkose Labs via 2Captcha. Returns token string."""
    import requests as _requests

    print(f"  Submitting FunCaptcha to 2Captcha...", file=sys.stderr)
    params = {
        "key": api_key,
        "method": "funcaptcha",
        "publickey": sitekey,
        "pageurl": pageurl,
        "json": 1,
    }
    if surl:
        params["surl"] = surl

    resp = _requests.post(TWOCAPTCHA_API_URL, data=params).json()
    if resp.get("status") != 1:
        raise Exception(f"2Captcha FunCaptcha submit failed: {resp.get('request', 'Unknown')}")

    request_id = resp["request"]
    print(f"  Task ID: {request_id}", file=sys.stderr)

    time.sleep(10)

    start = time.time()
    while time.time() - start < timeout:
        time.sleep(5)
        check_params = {
            "key": api_key,
            "action": "get",
            "id": request_id,
            "json": 1,
        }
        resp = _requests.get(TWOCAPTCHA_RESULT_URL, params=check_params).json()
        if resp.get("status") == 1:
            elapsed = int(time.time() - start)
            print(f"  ✓ FunCaptcha solved in {elapsed}s", file=sys.stderr)
            return resp["request"]
        elif resp.get("request") == "CAPCHA_NOT_READY":
            continue
        else:
            raise Exception(f"2Captcha FunCaptcha error: {resp.get('request', 'Unknown')}")

    raise TimeoutError(f"2Captcha FunCaptcha timeout after {timeout}s")


def solve_funcaptcha_capsolver(api_key, sitekey, pageurl, surl=None):
    """Solve FunCaptcha / Arkose Labs via CapSolver. Returns token string."""
    task_inner = {
        "type": "FunCaptchaTaskProxyLess",
        "websiteURL": pageurl,
        "websitePublicKey": sitekey,
    }
    if surl:
        task_inner["funcaptchaApiJSSubdomain"] = surl
    task = {"task": task_inner}
    solution = solve_with_capsolver(task, api_key)
    return solution.get("token", "")


def solve_amazon_waf_2captcha(api_key, pageurl, sitekey=None, iv="", context="",
                               challenge_script="", captcha_script="", timeout=120):
    """Solve Amazon WAF CAPTCHA via 2Captcha. Returns solution dict."""
    import requests as _requests

    print(f"  Submitting Amazon WAF to 2Captcha...", file=sys.stderr)
    params = {
        "key": api_key,
        "method": "amazon_waf",
        "iv": iv,
        "context": context,
        "challenge_script": challenge_script,
        "captcha_script": captcha_script,
        "pageurl": pageurl,
        "json": 1,
    }
    if sitekey:
        params["sitekey"] = sitekey

    resp = _requests.post(TWOCAPTCHA_API_URL, data=params).json()
    if resp.get("status") != 1:
        raise Exception(f"2Captcha Amazon WAF submit failed: {resp.get('request', 'Unknown')}")

    request_id = resp["request"]
    print(f"  Task ID: {request_id}", file=sys.stderr)

    time.sleep(10)

    start = time.time()
    while time.time() - start < timeout:
        time.sleep(5)
        check_params = {
            "key": api_key,
            "action": "get",
            "id": request_id,
            "json": 1,
        }
        resp = _requests.get(TWOCAPTCHA_RESULT_URL, params=check_params).json()
        if resp.get("status") == 1:
            elapsed = int(time.time() - start)
            print(f"  ✓ Amazon WAF solved in {elapsed}s", file=sys.stderr)
            return json.loads(resp["request"])
        elif resp.get("request") == "CAPCHA_NOT_READY":
            continue
        else:
            raise Exception(f"2Captcha Amazon WAF error: {resp.get('request', 'Unknown')}")

    raise TimeoutError(f"2Captcha Amazon WAF timeout after {timeout}s")


def solve_amazon_waf_capsolver(api_key, pageurl, iv="", context="",
                                challenge_script="", captcha_script=""):
    """Solve Amazon WAF CAPTCHA via CapSolver. Returns solution dict."""
    task = {
        "task": {
            "type": "AntiAwsWafTaskProxyLess",
            "websiteURL": pageurl,
            "awsWafIv": iv,
            "awsWafContext": context,
            "awsChallengeScript": challenge_script,
            "awsCaptchaScript": captcha_script,
        }
    }
    solution = solve_with_capsolver(task, api_key)
    return solution


def solve_friendly_captcha_2captcha(api_key, sitekey, pageurl, timeout=120):
    """Solve Friendly Captcha via 2Captcha. Returns solution string."""
    import requests as _requests

    print(f"  Submitting Friendly Captcha to 2Captcha...", file=sys.stderr)
    params = {
        "key": api_key,
        "method": "friendly_captcha",
        "sitekey": sitekey,
        "pageurl": pageurl,
        "json": 1,
    }
    resp = _requests.post(TWOCAPTCHA_API_URL, data=params).json()
    if resp.get("status") != 1:
        raise Exception(f"2Captcha Friendly Captcha submit failed: {resp.get('request', 'Unknown')}")

    request_id = resp["request"]
    print(f"  Task ID: {request_id}", file=sys.stderr)

    time.sleep(10)

    start = time.time()
    while time.time() - start < timeout:
        time.sleep(5)
        check_params = {
            "key": api_key,
            "action": "get",
            "id": request_id,
            "json": 1,
        }
        resp = _requests.get(TWOCAPTCHA_RESULT_URL, params=check_params).json()
        if resp.get("status") == 1:
            elapsed = int(time.time() - start)
            print(f"  ✓ Friendly Captcha solved in {elapsed}s", file=sys.stderr)
            return resp["request"]
        elif resp.get("request") == "CAPCHA_NOT_READY":
            continue
        else:
            raise Exception(f"2Captcha Friendly Captcha error: {resp.get('request', 'Unknown')}")

    raise TimeoutError(f"2Captcha Friendly Captcha timeout after {timeout}s")


def solve_friendly_captcha_capsolver(api_key, sitekey, pageurl):
    """Solve Friendly Captcha via CapSolver. Returns solution string."""
    task = {
        "task": {
            "type": "FriendlyCaptchaTaskProxyLess",
            "websiteURL": pageurl,
            "websitePublicKey": sitekey,
        }
    }
    solution = solve_with_capsolver(task, api_key)
    return solution.get("solution", solution.get("token", ""))


def solve_keycaptcha_2captcha(api_key, pageurl, user_id="", session_id="",
                               web_server_sign="", web_server_sign2="", timeout=120):
    """Solve KeyCaptcha via 2Captcha. Returns solution JS string."""
    import requests as _requests

    print(f"  Submitting KeyCaptcha to 2Captcha...", file=sys.stderr)
    params = {
        "key": api_key,
        "method": "keycaptcha",
        "s_s_c_user_id": user_id,
        "s_s_c_session_id": session_id,
        "s_s_c_web_server_sign": web_server_sign,
        "s_s_c_web_server_sign2": web_server_sign2,
        "pageurl": pageurl,
        "json": 1,
    }
    resp = _requests.post(TWOCAPTCHA_API_URL, data=params).json()
    if resp.get("status") != 1:
        raise Exception(f"2Captcha KeyCaptcha submit failed: {resp.get('request', 'Unknown')}")

    request_id = resp["request"]
    print(f"  Task ID: {request_id}", file=sys.stderr)

    time.sleep(10)

    start = time.time()
    while time.time() - start < timeout:
        time.sleep(5)
        check_params = {
            "key": api_key,
            "action": "get",
            "id": request_id,
            "json": 1,
        }
        resp = _requests.get(TWOCAPTCHA_RESULT_URL, params=check_params).json()
        if resp.get("status") == 1:
            elapsed = int(time.time() - start)
            print(f"  ✓ KeyCaptcha solved in {elapsed}s", file=sys.stderr)
            return resp["request"]
        elif resp.get("request") == "CAPCHA_NOT_READY":
            continue
        else:
            raise Exception(f"2Captcha KeyCaptcha error: {resp.get('request', 'Unknown')}")

    raise TimeoutError(f"2Captcha KeyCaptcha timeout after {timeout}s")


def solve_keycaptcha_capsolver(api_key, pageurl, user_id="", session_id="",
                                web_server_sign="", web_server_sign2=""):
    """Solve KeyCaptcha via CapSolver. Returns solution."""
    task = {
        "task": {
            "type": "KeyCaptchaTaskProxyLess",
            "websiteURL": pageurl,
            "userId": user_id,
            "sessionId": session_id,
            "webServerSign": web_server_sign,
            "webServerSign2": web_server_sign2,
        }
    }
    solution = solve_with_capsolver(task, api_key)
    return solution


def inject_recaptcha_token(page, token):
    """Inject a reCAPTCHA token into the page."""
    safe_token = _js_safe(token)
    page.evaluate(f"""() => {{
        const el = document.getElementById('g-recaptcha-response');
        if (el) {{
            el.innerHTML = {safe_token};
            el.value = {safe_token};
        }}
        // Try to find and call callback
        if (typeof ___grecaptcha_cfg !== 'undefined') {{
            try {{
                const clients = ___grecaptcha_cfg.clients;
                for (const key of Object.keys(clients)) {{
                    const client = clients[key];
                    const callback = client?.aa?.l?.callback;
                    if (callback) {{
                        callback({safe_token});
                        return true;
                    }}
                }}
            }} catch(e) {{}}
        }}
        return true;
    }}""")


def inject_hcaptcha_token(page, token):
    """Inject an hCaptcha token into the page."""
    safe_token = _js_safe(token)
    page.evaluate(f"""() => {{
        const textarea = document.querySelector('[name="h-captcha-response"]');
        if (textarea) {{
            textarea.innerHTML = {safe_token};
            textarea.value = {safe_token};
        }}
        // Try callback
        if (typeof hcaptcha !== 'undefined') {{
            try {{ hcaptcha.setResponse(0, {safe_token}); }} catch(e) {{}}
        }}
        return true;
    }}""")


def inject_turnstile_token(page, token):
    """Inject a Cloudflare Turnstile token into the page."""
    safe_token = _js_safe(token)
    page.evaluate(f"""() => {{
        const input = document.querySelector('input[name="cf-turnstile-response"]');
        if (input) {{
            const nativeSetter = Object.getOwnPropertyDescriptor(
                window.HTMLInputElement.prototype, 'value'
            ).set;
            nativeSetter.call(input, {safe_token});
            input.dispatchEvent(new Event('input', {{bubbles: true}}));
            input.dispatchEvent(new Event('change', {{bubbles: true}}));
        }}
        // Try calling turnstile callback
        try {{
            const widgets = document.querySelectorAll('.cf-turnstile');
            for (const widget of widgets) {{
                if (widget.dataset && widget.dataset.callback) {{
                    const cb = window[widget.dataset.callback];
                    if (cb) cb({safe_token});
                }}
            }}
        }} catch(e) {{}}
        // Also try turnstile.render callback
        if (typeof window.turnstile !== 'undefined' && window.turnstile._callbacks) {{
            for (const cb of Object.values(window.turnstile._callbacks)) {{
                if (typeof cb === 'function') cb({safe_token});
            }}
        }}
        return true;
    }}""")


def extract_geetest_params(page):
    """Extract GeeTest parameters (gt, challenge, api_server) from page."""
    try:
        params = page.evaluate(
            """() => {
            // Try from initGeetest call or global captchaObj
            let gt = null, challenge = null, api_server = null;

            // Check script content for initGeetest params
            const scripts = document.querySelectorAll('script');
            for (const s of scripts) {
                const gtMatch = s.textContent.match(/gt['"]\\s*[:=]\\s*['"]([^'"]+)['"]/);
                const chMatch = s.textContent.match(/challenge['"]\\s*[:=]\\s*['"]([^'"]+)['"]/);
                const apiMatch = s.textContent.match(/api_server['"]\\s*[:=]\\s*['"]([^'"]+)['"]/);
                if (gtMatch) gt = gtMatch[1];
                if (chMatch) challenge = chMatch[1];
                if (apiMatch) api_server = apiMatch[1];
            }

            // Check window.captchaObj or similar
            if (!gt) {
                try {
                    const obj = window.captchaObj || window._captcha;
                    if (obj) {
                        gt = obj.gt || obj.captchaId;
                        challenge = obj.challenge;
                        api_server = obj.api_server;
                    }
                } catch(e) {}
            }

            return { gt, challenge, api_server };
        }"""
        )
        params["pageurl"] = page.url
        return params
    except Exception as e:
        print(f"Warning: Could not extract GeeTest params: {e}", file=sys.stderr)
        return None


def extract_funcaptcha_params(page):
    """Extract FunCaptcha public_key and surl from page."""
    try:
        params = page.evaluate("""() => {
            let public_key = null, surl = null;
            // From script src
            const script = document.querySelector('script[src*="arkose"], script[src*="funcaptcha"]');
            if (script) {
                const pkMatch = script.src.match(/[?&]pk=([^&]+)/);
                if (pkMatch) public_key = pkMatch[1];
            }
            // From data attributes
            const el = document.querySelector('[data-pk], [data-public-key], [data-sitekey]');
            if (el) {
                public_key = public_key || el.getAttribute('data-pk') || el.getAttribute('data-public-key') || el.getAttribute('data-sitekey');
            }
            // surl from config
            const surlEl = document.querySelector('[data-surl]');
            if (surlEl) surl = surlEl.getAttribute('data-surl');
            return { public_key, surl };
        }""")
        params["pageurl"] = page.url
        return params
    except Exception as e:
        print(f"Warning: Could not extract FunCaptcha params: {e}", file=sys.stderr)
        return None


def extract_amazon_waf_params(page):
    """Extract Amazon WAF CAPTCHA parameters from page."""
    try:
        return page.evaluate("""() => {
            let sitekey = null, iv = null, context = null, challenge_script = null, captcha_script = null;
            // From window or script configs
            try {
                const scripts = document.querySelectorAll('script');
                for (const s of scripts) {
                    const text = s.textContent || '';
                    const ivMatch = text.match(/["']iv["']\\s*[:=]\\s*["']([^"']+)["']/);
                    const ctxMatch = text.match(/["']context["']\\s*[:=]\\s*["']([^"']+)["']/);
                    if (ivMatch) iv = ivMatch[1];
                    if (ctxMatch) context = ctxMatch[1];
                }
            } catch(e) {}
            try {
                captcha_script = document.querySelector('script[src*="captcha.js"]')?.src || null;
                challenge_script = document.querySelector('script[src*="challenge"]')?.src || null;
            } catch(e) {}
            return { sitekey, iv, context, challenge_script, captcha_script };
        }""")
    except Exception as e:
        print(f"Warning: Could not extract Amazon WAF params: {e}", file=sys.stderr)
        return None


def extract_keycaptcha_params(page):
    """Extract KeyCaptcha parameters from page."""
    try:
        return page.evaluate("""() => {
            let s_s_c_user_id = null, s_s_c_session_id = null,
                s_s_c_web_server_sign = null, s_s_c_web_server_sign2 = null;
            // From script content or global variables
            try {
                const scripts = document.querySelectorAll('script');
                for (const s of scripts) {
                    const text = s.textContent || '';
                    const uidMatch = text.match(/s_s_c_user_id['"]\\s*[:=]\\s*['"]?(\\d+)/);
                    const sidMatch = text.match(/s_s_c_session_id['"]\\s*[:=]\\s*['"]?([^'"\\s,}]+)/);
                    const signMatch = text.match(/s_s_c_web_server_sign['"]\\s*[:=]\\s*['"]([^"']+)['"]/);
                    const sign2Match = text.match(/s_s_c_web_server_sign2['"]\\s*[:=]\\s*['"]([^"']+)['"]/);
                    if (uidMatch) s_s_c_user_id = uidMatch[1];
                    if (sidMatch) s_s_c_session_id = sidMatch[1];
                    if (signMatch) s_s_c_web_server_sign = signMatch[1];
                    if (sign2Match) s_s_c_web_server_sign2 = sign2Match[1];
                }
                // Also try window variables
                if (!s_s_c_user_id && typeof window.s_s_c_user_id !== 'undefined') s_s_c_user_id = String(window.s_s_c_user_id);
                if (!s_s_c_session_id && typeof window.s_s_c_session_id !== 'undefined') s_s_c_session_id = window.s_s_c_session_id;
                if (!s_s_c_web_server_sign && typeof window.s_s_c_web_server_sign !== 'undefined') s_s_c_web_server_sign = window.s_s_c_web_server_sign;
                if (!s_s_c_web_server_sign2 && typeof window.s_s_c_web_server_sign2 !== 'undefined') s_s_c_web_server_sign2 = window.s_s_c_web_server_sign2;
            } catch(e) {}
            return { s_s_c_user_id, s_s_c_session_id, s_s_c_web_server_sign, s_s_c_web_server_sign2 };
        }""")
    except Exception as e:
        print(f"Warning: Could not extract KeyCaptcha params: {e}", file=sys.stderr)
        return None


def inject_geetest_solution(page, solution):
    """Inject GeeTest solution into the page."""
    safe_validate = _js_safe(solution.get("validate", ""))
    safe_seccode = _js_safe(solution.get("seccode", ""))
    page.evaluate(f"""() => {{
        if (typeof window.captchaObj !== 'undefined' && window.captchaObj.success) {{
            window.captchaObj.success({{ geetest_validate: {safe_validate}, geetest_seccode: {safe_seccode} }});
        }}
        if (typeof window.geetest_cb !== 'undefined') {{
            window.geetest_cb({{ validate: {safe_validate}, seccode: {safe_seccode} }});
        }}
        return true;
    }}""")


def inject_funcaptcha_token(page, token):
    """Inject a FunCaptcha token into the page."""
    safe_token = _js_safe(token)
    page.evaluate(f"""() => {{
        const input = document.querySelector('input[name="fc-token"], input[name="funcaptcha_token"]');
        if (input) {{ input.value = {safe_token}; input.dispatchEvent(new Event('change')); }}
        if (typeof window.fcCallback !== 'undefined') fcCallback({safe_token});
    }}""")


def inject_amazon_waf_solution(page, solution):
    """Inject Amazon WAF solution by setting cookie and reloading."""
    cookie = solution.get("cookie", "")
    safe_cookie = _js_safe(cookie)
    page.evaluate(f"""() => {{
        document.cookie = {safe_cookie};
        location.reload();
    }}""")


def inject_friendly_captcha_solution(page, solution):
    """Inject Friendly Captcha solution into the page."""
    safe_solution = _js_safe(solution)
    page.evaluate(f"""() => {{
        const input = document.querySelector('.frc-captcha-solution, input[name="frc-captcha-solution"]');
        if (input) {{
            input.value = {safe_solution};
            input.dispatchEvent(new Event('change'));
        }}
    }}""")


def inject_keycaptcha_solution(page, solution_js):
    """Inject KeyCaptcha solution by executing the returned JS snippet.
    NOTE: solution_js is raw JS returned by 2Captcha API — this is the intended interface.
    """
    page.evaluate(solution_js)


def extract_datadome_params(page):
    """Extract DataDome challenge parameters from page."""
    try:
        params = page.evaluate("""() => {
            let captcha_url = null;
            const iframe = document.querySelector('iframe[src*="datadome"], iframe[src*="captcha.datadome"]');
            if (iframe) captcha_url = iframe.src;
            if (!captcha_url) {
                const script = document.querySelector('script[src*="datadome"]');
                if (script) captcha_url = script.src;
            }
            return { captcha_url };
        }""")
        params["pageurl"] = page.url
        return params
    except Exception as e:
        print(f"Warning: Could not extract DataDome params: {e}", file=sys.stderr)
        return None


def solve_datadome_2captcha(api_key, pageurl, captcha_url, timeout=120):
    """Solve DataDome CAPTCHA via 2Captcha. Returns cookie value string."""
    import requests as _requests

    print(f"  Submitting DataDome to 2Captcha...", file=sys.stderr)
    params = {
        "key": api_key,
        "method": "datadome",
        "pageurl": pageurl,
        "captcha_url": captcha_url,
        "json": 1,
    }
    resp = _requests.post(TWOCAPTCHA_API_URL, data=params).json()
    if resp.get("status") != 1:
        raise Exception(f"2Captcha DataDome submit failed: {resp.get('request', 'Unknown')}")

    request_id = resp["request"]
    print(f"  Task ID: {request_id}", file=sys.stderr)

    time.sleep(10)

    start = time.time()
    while time.time() - start < timeout:
        time.sleep(5)
        check_params = {
            "key": api_key,
            "action": "get",
            "id": request_id,
            "json": 1,
        }
        resp = _requests.get(TWOCAPTCHA_RESULT_URL, params=check_params).json()
        if resp.get("status") == 1:
            elapsed = int(time.time() - start)
            print(f"  ✓ DataDome solved in {elapsed}s", file=sys.stderr)
            return resp["request"]
        elif resp.get("request") == "CAPCHA_NOT_READY":
            continue
        else:
            raise Exception(f"2Captcha DataDome error: {resp.get('request', 'Unknown')}")

    raise TimeoutError(f"2Captcha DataDome timeout after {timeout}s")


def solve_datadome_capsolver(api_key, pageurl, captcha_url):
    """Solve DataDome CAPTCHA via CapSolver. Returns cookie value string."""
    task = {
        "task": {
            "type": "DataDomeSliderTaskProxyLess",
            "websiteURL": pageurl,
            "captchaUrl": captcha_url,
        }
    }
    solution = solve_with_capsolver(task, api_key)
    return solution.get("cookie", "")


def inject_datadome_solution(page, cookie_value):
    """Inject DataDome solution by setting cookie and reloading."""
    safe_value = _js_safe(cookie_value)
    page.evaluate(f"""() => {{
        document.cookie = "datadome=" + {safe_value} + "; path=/; domain=" + location.hostname;
        location.reload();
    }}""")


def solve_kasada_capsolver(api_key, pageurl):
    """Solve Kasada CAPTCHA via CapSolver. Returns solution dict with cookies/headers."""
    task = {
        "task": {
            "type": "KasadaTaskProxyLess",
            "websiteURL": pageurl,
        }
    }
    solution = solve_with_capsolver(task, api_key)
    return solution


def inject_kasada_solution(page, solution):
    """Inject Kasada solution by setting cookies and reloading."""
    cookies = solution.get("cookies", {})
    for name, value in cookies.items():
        safe_name = _js_safe(name)
        safe_value = _js_safe(value)
        page.evaluate(f'document.cookie = {safe_name} + "=" + {safe_value} + "; path=/"')
    page.evaluate("location.reload()")


def solve_akamai_capsolver(api_key, pageurl):
    """Solve Akamai BMP CAPTCHA via CapSolver. Returns solution dict."""
    task = {
        "task": {
            "type": "AntiAkamaiBmpTaskProxyLess",
            "websiteURL": pageurl,
        }
    }
    solution = solve_with_capsolver(task, api_key)
    return solution


def inject_akamai_solution(page, solution):
    """Inject Akamai solution by setting cookies and reloading."""
    cookies = solution.get("cookies", {})
    for name, value in cookies.items():
        safe_name = _js_safe(name)
        safe_value = _js_safe(value)
        page.evaluate(f'document.cookie = {safe_name} + "=" + {safe_value} + "; path=/"')
    page.evaluate("location.reload()")


def solve_imperva_capsolver(api_key, pageurl):
    """Solve Imperva/Incapsula CAPTCHA via CapSolver. Returns solution dict."""
    task = {
        "task": {
            "type": "AntiIncapsulaTaskProxyLess",
            "websiteURL": pageurl,
        }
    }
    solution = solve_with_capsolver(task, api_key)
    return solution


def inject_imperva_solution(page, solution):
    """Inject Imperva/Incapsula solution by setting cookies and reloading."""
    cookies = solution.get("cookies", {})
    for name, value in cookies.items():
        safe_name = _js_safe(name)
        safe_value = _js_safe(value)
        page.evaluate(f'document.cookie = {safe_name} + "=" + {safe_value} + "; path=/"')
    page.evaluate("location.reload()")


# ── Yandex SmartCaptcha ─────────────────────────────────────────────────────


def extract_yandex_params(page):
    """Extract Yandex SmartCaptcha sitekey from page."""
    try:
        sitekey = page.evaluate(
            """() => {
            const el = document.querySelector('.smart-captcha[data-sitekey], #js-captcha-si[data-sitekey], [data-sitekey]');
            if (el) return el.getAttribute('data-sitekey');
            return null;
        }"""
        )
        return {"sitekey": sitekey, "pageurl": page.url}
    except Exception as e:
        print(f"Warning: Could not extract Yandex params: {e}", file=sys.stderr)
        return None


def inject_yandex_solution(page, token):
    """Inject Yandex SmartCaptcha solution token."""
    safe_token = _js_safe(token)
    page.evaluate(f"""() => {{
        const inputs = document.querySelectorAll('input[name="smart-captcha"], input[name="smart_captcha"], .smart-captcha input[type="hidden"]');
        for (const el of inputs) {{
            el.value = {safe_token};
            el.dispatchEvent(new Event('change', {{ bubbles: true }}));
        }}
    }}""")


def solve_yandex_2captcha(api_key, sitekey, pageurl, timeout=120):
    """Solve Yandex SmartCaptcha via 2Captcha. Returns token string."""
    import requests as _requests

    print(f"  Submitting Yandex SmartCaptcha to 2Captcha...", file=sys.stderr)
    params = {
        "key": api_key,
        "method": "yandex",
        "sitekey": sitekey,
        "pageurl": pageurl,
        "json": 1,
    }
    resp = _requests.post(TWOCAPTCHA_API_URL, data=params).json()
    if resp.get("status") != 1:
        raise Exception(f"2Captcha Yandex submit failed: {resp.get('request', 'Unknown')}")

    request_id = resp["request"]
    print(f"  Task ID: {request_id}", file=sys.stderr)

    time.sleep(10)

    start = time.time()
    while time.time() - start < timeout:
        time.sleep(5)
        check_params = {
            "key": api_key,
            "action": "get",
            "id": request_id,
            "json": 1,
        }
        resp = _requests.get(TWOCAPTCHA_RESULT_URL, params=check_params).json()
        if resp.get("status") == 1:
            elapsed = int(time.time() - start)
            print(f"  ✓ Yandex SmartCaptcha solved in {elapsed}s", file=sys.stderr)
            return resp["request"]
        elif resp.get("request") == "CAPCHA_NOT_READY":
            continue
        else:
            raise Exception(f"2Captcha Yandex error: {resp.get('request', 'Unknown')}")

    raise TimeoutError(f"2Captcha Yandex timeout after {timeout}s")


# ── VK Captcha ──────────────────────────────────────────────────────────────


def extract_vk_captcha_params(page):
    """Extract VK Captcha image src and input selector from page."""
    try:
        info = page.evaluate(
            """() => {
            const img = document.querySelector('img[src*="vk.com/captcha"], img[src*="captcha.vk"]');
            if (!img) return null;
            const form = img.closest('form');
            let inputSelector = null;
            if (form) {
                const inp = form.querySelector('input[type="text"]');
                if (inp) inputSelector = inp.id ? '#' + inp.id : 'input[name="' + inp.name + '"]';
            }
            if (!inputSelector) {
                const inp = document.querySelector('#captcha input[type="text"], input[name="captcha_key"]');
                if (inp) inputSelector = inp.id ? '#' + inp.id : 'input[name="' + inp.name + '"]';
            }
            return { imgSrc: img.src, inputSelector: inputSelector };
        }"""
        )
        # Sanitize the selector — only allow simple CSS selectors
        if info and info.get("inputSelector"):
            sel = info["inputSelector"]
            if any(c in sel for c in ['<', '>', '(', ')', ';', '{', '}']):
                info["inputSelector"] = None
        return info
    except Exception as e:
        print(f"Warning: Could not extract VK Captcha params: {e}", file=sys.stderr)
        return None


def inject_vk_captcha_solution(page, text, input_selector):
    """Inject VK Captcha text solution into the input field."""
    page.fill(input_selector, text)
    page.evaluate(
        """(sel) => {
        const el = document.querySelector(sel);
        if (el) el.dispatchEvent(new Event('change', { bubbles: true }));
    }""",
        input_selector,
    )


# ── Tencent Captcha ─────────────────────────────────────────────────────────


def extract_tencent_params(page):
    """Extract Tencent Captcha app_id from page."""
    try:
        app_id = page.evaluate(
            """() => {
            // Try data attribute
            const el = document.querySelector('[data-appid], [data-app-id]');
            if (el) return el.getAttribute('data-appid') || el.getAttribute('data-app-id');
            // Try script src
            const script = document.querySelector('script[src*="tencent.com/captcha"]');
            if (script) {
                const match = script.src.match(/appid[=:]([^&"]+)/i);
                if (match) return match[1];
            }
            return null;
        }"""
        )
        return {"app_id": app_id, "pageurl": page.url}
    except Exception as e:
        print(f"Warning: Could not extract Tencent params: {e}", file=sys.stderr)
        return None


def inject_tencent_solution(page, ticket):
    """Inject Tencent Captcha solution by calling callback with ticket."""
    safe_ticket = _js_safe(ticket)
    page.evaluate(f"""() => {{
        if (typeof window.tcaptchaCallback === 'function') {{
            window.tcaptchaCallback({{ ret: 0, ticket: {safe_ticket} }});
        }} else if (typeof window.captchaCallback === 'function') {{
            window.captchaCallback({{ ret: 0, ticket: {safe_ticket} }});
        }}
        const inputs = document.querySelectorAll('input[name*="ticket"], input[name*="tcaptcha"]');
        for (const el of inputs) {{
            el.value = {safe_ticket};
            el.dispatchEvent(new Event('change', {{ bubbles: true }}));
        }}
    }}""")


def solve_tencent_2captcha(api_key, app_id, pageurl, timeout=120):
    """Solve Tencent Captcha via 2Captcha. Returns ticket string."""
    import requests as _requests

    print(f"  Submitting Tencent Captcha to 2Captcha...", file=sys.stderr)
    params = {
        "key": api_key,
        "method": "tencent",
        "app_id": app_id,
        "pageurl": pageurl,
        "json": 1,
    }
    resp = _requests.post(TWOCAPTCHA_API_URL, data=params).json()
    if resp.get("status") != 1:
        raise Exception(f"2Captcha Tencent submit failed: {resp.get('request', 'Unknown')}")

    request_id = resp["request"]
    print(f"  Task ID: {request_id}", file=sys.stderr)

    time.sleep(10)

    start = time.time()
    while time.time() - start < timeout:
        time.sleep(5)
        check_params = {
            "key": api_key,
            "action": "get",
            "id": request_id,
            "json": 1,
        }
        resp = _requests.get(TWOCAPTCHA_RESULT_URL, params=check_params).json()
        if resp.get("status") == 1:
            elapsed = int(time.time() - start)
            print(f"  ✓ Tencent Captcha solved in {elapsed}s", file=sys.stderr)
            return resp["request"]
        elif resp.get("request") == "CAPCHA_NOT_READY":
            continue
        else:
            raise Exception(f"2Captcha Tencent error: {resp.get('request', 'Unknown')}")

    raise TimeoutError(f"2Captcha Tencent timeout after {timeout}s")


# ── Lemin CAPTCHA ───────────────────────────────────────────────────────────


def extract_lemin_params(page):
    """Extract Lemin CAPTCHA captcha_id and div_id from page."""
    try:
        info = page.evaluate(
            """() => {
            const el = document.querySelector('.lemin-captcha[data-captcha-id], #lemin-captcha[data-captcha-id], [data-captcha-id]');
            if (el) {
                return {
                    captcha_id: el.getAttribute('data-captcha-id'),
                    div_id: el.id || 'lemin-captcha',
                };
            }
            return null;
        }"""
        )
        if info:
            info["pageurl"] = page.url
        return info
    except Exception as e:
        print(f"Warning: Could not extract Lemin params: {e}", file=sys.stderr)
        return None


def inject_lemin_solution(page, answer):
    """Inject Lemin CAPTCHA solution."""
    safe_answer = _js_safe(answer)
    page.evaluate(f"""() => {{
        const inputs = document.querySelectorAll('input[name="lemin_answer"], .lemin-captcha input[type="hidden"]');
        for (const el of inputs) {{
            el.value = {safe_answer};
            el.dispatchEvent(new Event('change', {{ bubbles: true }}));
        }}
        if (typeof window.leminCallback === 'function') {{
            window.leminCallback({safe_answer});
        }}
    }}""")


def solve_lemin_2captcha(api_key, captcha_id, div_id, pageurl, timeout=120):
    """Solve Lemin CAPTCHA via 2Captcha. Returns answer string."""
    import requests as _requests

    print(f"  Submitting Lemin CAPTCHA to 2Captcha...", file=sys.stderr)
    params = {
        "key": api_key,
        "method": "lemin",
        "captcha_id": captcha_id,
        "div_id": div_id,
        "pageurl": pageurl,
        "json": 1,
    }
    resp = _requests.post(TWOCAPTCHA_API_URL, data=params).json()
    if resp.get("status") != 1:
        raise Exception(f"2Captcha Lemin submit failed: {resp.get('request', 'Unknown')}")

    request_id = resp["request"]
    print(f"  Task ID: {request_id}", file=sys.stderr)

    time.sleep(10)

    start = time.time()
    while time.time() - start < timeout:
        time.sleep(5)
        check_params = {
            "key": api_key,
            "action": "get",
            "id": request_id,
            "json": 1,
        }
        resp = _requests.get(TWOCAPTCHA_RESULT_URL, params=check_params).json()
        if resp.get("status") == 1:
            elapsed = int(time.time() - start)
            print(f"  ✓ Lemin CAPTCHA solved in {elapsed}s", file=sys.stderr)
            return resp["request"]
        elif resp.get("request") == "CAPCHA_NOT_READY":
            continue
        else:
            raise Exception(f"2Captcha Lemin error: {resp.get('request', 'Unknown')}")

    raise TimeoutError(f"2Captcha Lemin timeout after {timeout}s")


def solve_lemin_capsolver(api_key, captcha_id, pageurl):
    """Solve Lemin CAPTCHA via CapSolver. Returns answer string."""
    task_data = {
        "type": "LeminTaskProxyLess",
        "websiteURL": pageurl,
        "captchaId": captcha_id,
    }
    result = solve_with_capsolver(task_data, api_key)
    if result:
        return result.get("answer", result.get("token", ""))
    return None


# ── MTCaptcha ───────────────────────────────────────────────────────────────


def extract_mtcaptcha_params(page):
    """Extract MTCaptcha sitekey from page."""
    try:
        sitekey = page.evaluate(
            """() => {
            const el = document.querySelector('[data-sitekey].mtcaptcha, .mtcaptcha[data-sitekey], [data-sitekey]');
            if (el) return el.getAttribute('data-sitekey');
            // Try mtcaptcha config
            if (typeof mtcaptchaConfig !== 'undefined' && mtcaptchaConfig.sitekey) return mtcaptchaConfig.sitekey;
            return null;
        }"""
        )
        return {"sitekey": sitekey, "pageurl": page.url}
    except Exception as e:
        print(f"Warning: Could not extract MTCaptcha params: {e}", file=sys.stderr)
        return None


def inject_mtcaptcha_solution(page, token):
    """Inject MTCaptcha solution token."""
    safe_token = _js_safe(token)
    page.evaluate(f"""() => {{
        const el = document.querySelector('input[name="mtcaptcha-verified-token"]');
        if (el) {{
            el.value = {safe_token};
            el.dispatchEvent(new Event('change', {{ bubbles: true }}));
        }}
        const inputs = document.querySelectorAll('.mtcaptcha input[type="hidden"]');
        for (const inp of inputs) {{
            inp.value = {safe_token};
            inp.dispatchEvent(new Event('change', {{ bubbles: true }}));
        }}
    }}""")


def solve_mtcaptcha_2captcha(api_key, sitekey, pageurl, timeout=120):
    """Solve MTCaptcha via 2Captcha. Returns token string."""
    import requests as _requests

    print(f"  Submitting MTCaptcha to 2Captcha...", file=sys.stderr)
    params = {
        "key": api_key,
        "method": "mt_captcha",
        "sitekey": sitekey,
        "pageurl": pageurl,
        "json": 1,
    }
    resp = _requests.post(TWOCAPTCHA_API_URL, data=params).json()
    if resp.get("status") != 1:
        raise Exception(f"2Captcha MTCaptcha submit failed: {resp.get('request', 'Unknown')}")

    request_id = resp["request"]
    print(f"  Task ID: {request_id}", file=sys.stderr)

    time.sleep(10)

    start = time.time()
    while time.time() - start < timeout:
        time.sleep(5)
        check_params = {
            "key": api_key,
            "action": "get",
            "id": request_id,
            "json": 1,
        }
        resp = _requests.get(TWOCAPTCHA_RESULT_URL, params=check_params).json()
        if resp.get("status") == 1:
            elapsed = int(time.time() - start)
            print(f"  ✓ MTCaptcha solved in {elapsed}s", file=sys.stderr)
            return resp["request"]
        elif resp.get("request") == "CAPCHA_NOT_READY":
            continue
        else:
            raise Exception(f"2Captcha MTCaptcha error: {resp.get('request', 'Unknown')}")

    raise TimeoutError(f"2Captcha MTCaptcha timeout after {timeout}s")


# ── CyberSiARA ──────────────────────────────────────────────────────────────


def extract_cybersiara_params(page):
    """Extract CyberSiARA params from page."""
    try:
        info = page.evaluate(
            """() => {
            // Look for master_url in page scripts or config
            const scripts = document.querySelectorAll('script');
            for (const s of scripts) {
                const text = s.textContent || '';
                const match = text.match(/master[_-]?url['"\\s:=]+['"](https?:\\/\\/[^'"]+)['"]/i);
                if (match) return { master_url: match[1] };
            }
            // Try iframe src
            const iframe = document.querySelector('iframe[src*="cybersiara"]');
            if (iframe) return { master_url: iframe.src };
            return null;
        }"""
        )
        if info:
            info["pageurl"] = page.url
        return info
    except Exception as e:
        print(f"Warning: Could not extract CyberSiARA params: {e}", file=sys.stderr)
        return None


def inject_cybersiara_solution(page, token):
    """Inject CyberSiARA solution by executing callback with token."""
    safe_token = _js_safe(token)
    page.evaluate(f"""() => {{
        if (typeof window.cyberSiaraCallback === 'function') {{
            window.cyberSiaraCallback({safe_token});
        }} else if (typeof window.onCaptchaSuccess === 'function') {{
            window.onCaptchaSuccess({safe_token});
        }}
        const inputs = document.querySelectorAll('.cybersiara-slider input[type="hidden"], input[name*="cybersiara"]');
        for (const el of inputs) {{
            el.value = {safe_token};
            el.dispatchEvent(new Event('change', {{ bubbles: true }}));
        }}
    }}""")


def solve_cybersiara_2captcha(api_key, master_url, pageurl, timeout=120):
    """Solve CyberSiARA via 2Captcha. Returns token string."""
    import requests as _requests

    print(f"  Submitting CyberSiARA to 2Captcha...", file=sys.stderr)
    params = {
        "key": api_key,
        "method": "cybersiara",
        "master_url_id": master_url,
        "pageurl": pageurl,
        "json": 1,
    }
    resp = _requests.post(TWOCAPTCHA_API_URL, data=params).json()
    if resp.get("status") != 1:
        raise Exception(f"2Captcha CyberSiARA submit failed: {resp.get('request', 'Unknown')}")

    request_id = resp["request"]
    print(f"  Task ID: {request_id}", file=sys.stderr)

    time.sleep(10)

    start = time.time()
    while time.time() - start < timeout:
        time.sleep(5)
        check_params = {
            "key": api_key,
            "action": "get",
            "id": request_id,
            "json": 1,
        }
        resp = _requests.get(TWOCAPTCHA_RESULT_URL, params=check_params).json()
        if resp.get("status") == 1:
            elapsed = int(time.time() - start)
            print(f"  ✓ CyberSiARA solved in {elapsed}s", file=sys.stderr)
            return resp["request"]
        elif resp.get("request") == "CAPCHA_NOT_READY":
            continue
        else:
            raise Exception(f"2Captcha CyberSiARA error: {resp.get('request', 'Unknown')}")

    raise TimeoutError(f"2Captcha CyberSiARA timeout after {timeout}s")


# ── Cutcaptcha ──────────────────────────────────────────────────────────────


def extract_cutcaptcha_params(page):
    """Extract Cutcaptcha params from page."""
    try:
        info = page.evaluate(
            """() => {
            const scripts = document.querySelectorAll('script');
            for (const s of scripts) {
                const text = s.textContent || '';
                const miseryMatch = text.match(/misery[_-]?key['"\\s:=]+['"](\\w+)['"]/i);
                const apiMatch = text.match(/api[_-]?key['"\\s:=]+['"](\\w+)['"]/i);
                if (miseryMatch || apiMatch) {
                    return {
                        misery_key: miseryMatch ? miseryMatch[1] : '',
                        api_key: apiMatch ? apiMatch[1] : '',
                    };
                }
            }
            return null;
        }"""
        )
        if info:
            info["pageurl"] = page.url
        return info
    except Exception as e:
        print(f"Warning: Could not extract Cutcaptcha params: {e}", file=sys.stderr)
        return None


def inject_cutcaptcha_solution(page, token):
    """Inject Cutcaptcha solution token."""
    safe_token = _js_safe(token)
    page.evaluate(f"""() => {{
        const inputs = document.querySelectorAll('.cutcaptcha input[type="hidden"], #cc-captcha input[type="hidden"], input[name*="cutcaptcha"]');
        for (const el of inputs) {{
            el.value = {safe_token};
            el.dispatchEvent(new Event('change', {{ bubbles: true }}));
        }}
    }}""")


def solve_cutcaptcha_2captcha(api_key, misery_key, cutcaptcha_api_key, pageurl, timeout=120):
    """Solve Cutcaptcha via 2Captcha. Returns token string."""
    import requests as _requests

    print(f"  Submitting Cutcaptcha to 2Captcha...", file=sys.stderr)
    params = {
        "key": api_key,
        "method": "cutcaptcha",
        "misery_key": misery_key,
        "api_key": cutcaptcha_api_key,
        "pageurl": pageurl,
        "json": 1,
    }
    resp = _requests.post(TWOCAPTCHA_API_URL, data=params).json()
    if resp.get("status") != 1:
        raise Exception(f"2Captcha Cutcaptcha submit failed: {resp.get('request', 'Unknown')}")

    request_id = resp["request"]
    print(f"  Task ID: {request_id}", file=sys.stderr)

    time.sleep(10)

    start = time.time()
    while time.time() - start < timeout:
        time.sleep(5)
        check_params = {
            "key": api_key,
            "action": "get",
            "id": request_id,
            "json": 1,
        }
        resp = _requests.get(TWOCAPTCHA_RESULT_URL, params=check_params).json()
        if resp.get("status") == 1:
            elapsed = int(time.time() - start)
            print(f"  ✓ Cutcaptcha solved in {elapsed}s", file=sys.stderr)
            return resp["request"]
        elif resp.get("request") == "CAPCHA_NOT_READY":
            continue
        else:
            raise Exception(f"2Captcha Cutcaptcha error: {resp.get('request', 'Unknown')}")

    raise TimeoutError(f"2Captcha Cutcaptcha timeout after {timeout}s")


# ── Capy CAPTCHA ────────────────────────────────────────────────────────────


def extract_capy_params(page):
    """Extract Capy CAPTCHA captchakey from page."""
    try:
        captchakey = page.evaluate(
            """() => {
            const el = document.querySelector('.capy-captcha[data-captchakey], #capy-captcha[data-captchakey], [data-captchakey]');
            if (el) return el.getAttribute('data-captchakey');
            return null;
        }"""
        )
        return {"captchakey": captchakey, "pageurl": page.url}
    except Exception as e:
        print(f"Warning: Could not extract Capy params: {e}", file=sys.stderr)
        return None


def inject_capy_solution(page, captchakey, challengekey):
    """Inject Capy CAPTCHA solution into hidden input values."""
    safe_captchakey = _js_safe(captchakey)
    safe_challengekey = _js_safe(challengekey)
    page.evaluate(f"""() => {{
        const ck = document.querySelector('input[name="capy_captchakey"]');
        if (ck) {{ ck.value = {safe_captchakey}; ck.dispatchEvent(new Event('change', {{ bubbles: true }})); }}
        const ch = document.querySelector('input[name="capy_challengekey"]');
        if (ch) {{ ch.value = {safe_challengekey}; ch.dispatchEvent(new Event('change', {{ bubbles: true }})); }}
    }}""")


def solve_capy_2captcha(api_key, captchakey, pageurl, timeout=120):
    """Solve Capy CAPTCHA via 2Captcha. Returns dict with captchakey and challengekey."""
    import requests as _requests

    print(f"  Submitting Capy CAPTCHA to 2Captcha...", file=sys.stderr)
    params = {
        "key": api_key,
        "method": "capy",
        "captchakey": captchakey,
        "pageurl": pageurl,
        "json": 1,
    }
    resp = _requests.post(TWOCAPTCHA_API_URL, data=params).json()
    if resp.get("status") != 1:
        raise Exception(f"2Captcha Capy submit failed: {resp.get('request', 'Unknown')}")

    request_id = resp["request"]
    print(f"  Task ID: {request_id}", file=sys.stderr)

    time.sleep(10)

    start = time.time()
    while time.time() - start < timeout:
        time.sleep(5)
        check_params = {
            "key": api_key,
            "action": "get",
            "id": request_id,
            "json": 1,
        }
        resp = _requests.get(TWOCAPTCHA_RESULT_URL, params=check_params).json()
        if resp.get("status") == 1:
            elapsed = int(time.time() - start)
            print(f"  ✓ Capy CAPTCHA solved in {elapsed}s", file=sys.stderr)
            return resp["request"]
        elif resp.get("request") == "CAPCHA_NOT_READY":
            continue
        else:
            raise Exception(f"2Captcha Capy error: {resp.get('request', 'Unknown')}")

    raise TimeoutError(f"2Captcha Capy timeout after {timeout}s")


# ── atbCAPTCHA ──────────────────────────────────────────────────────────────


def extract_atbcaptcha_params(page):
    """Extract atbCAPTCHA app_id from page."""
    try:
        app_id = page.evaluate(
            """() => {
            const script = document.querySelector('script[src*="aidigger"]');
            if (script) {
                const match = script.src.match(/app[_-]?id[=:]([^&"]+)/i);
                if (match) return match[1];
            }
            const el = document.querySelector('.atbcaptcha[data-app-id], [data-app-id]');
            if (el) return el.getAttribute('data-app-id');
            return null;
        }"""
        )
        return {"app_id": app_id, "pageurl": page.url}
    except Exception as e:
        print(f"Warning: Could not extract atbCAPTCHA params: {e}", file=sys.stderr)
        return None


def inject_atbcaptcha_solution(page, token):
    """Inject atbCAPTCHA solution token."""
    safe_token = _js_safe(token)
    page.evaluate(f"""() => {{
        const inputs = document.querySelectorAll('.atbcaptcha input[type="hidden"], input[name*="atbcaptcha"]');
        for (const el of inputs) {{
            el.value = {safe_token};
            el.dispatchEvent(new Event('change', {{ bubbles: true }}));
        }}
    }}""")


def solve_atbcaptcha_2captcha(api_key, app_id, pageurl, timeout=120):
    """Solve atbCAPTCHA via 2Captcha. Returns token string."""
    import requests as _requests

    print(f"  Submitting atbCAPTCHA to 2Captcha...", file=sys.stderr)
    params = {
        "key": api_key,
        "method": "atb_captcha",
        "app_id": app_id,
        "pageurl": pageurl,
        "json": 1,
    }
    resp = _requests.post(TWOCAPTCHA_API_URL, data=params).json()
    if resp.get("status") != 1:
        raise Exception(f"2Captcha atbCAPTCHA submit failed: {resp.get('request', 'Unknown')}")

    request_id = resp["request"]
    print(f"  Task ID: {request_id}", file=sys.stderr)

    time.sleep(10)

    start = time.time()
    while time.time() - start < timeout:
        time.sleep(5)
        check_params = {
            "key": api_key,
            "action": "get",
            "id": request_id,
            "json": 1,
        }
        resp = _requests.get(TWOCAPTCHA_RESULT_URL, params=check_params).json()
        if resp.get("status") == 1:
            elapsed = int(time.time() - start)
            print(f"  ✓ atbCAPTCHA solved in {elapsed}s", file=sys.stderr)
            return resp["request"]
        elif resp.get("request") == "CAPCHA_NOT_READY":
            continue
        else:
            raise Exception(f"2Captcha atbCAPTCHA error: {resp.get('request', 'Unknown')}")

    raise TimeoutError(f"2Captcha atbCAPTCHA timeout after {timeout}s")


# ── ALTCHA (proof-of-work, solved locally) ──────────────────────────────────


def solve_altcha_locally(page):
    """Solve ALTCHA proof-of-work CAPTCHA locally (no API needed)."""
    import hashlib

    challenge_data = page.evaluate(
        """() => {
        const widget = document.querySelector('altcha-widget, .altcha');
        if (!widget) return null;
        return {
            challenge: widget.getAttribute('challenge') || widget.dataset?.challenge,
            salt: widget.getAttribute('salt') || widget.dataset?.salt,
            algorithm: widget.getAttribute('algorithm') || 'SHA-256',
            maxnumber: parseInt(widget.getAttribute('maxnumber') || '1000000'),
        };
    }"""
    )
    if not challenge_data or not challenge_data.get("challenge"):
        return None

    algo = challenge_data.get("algorithm", "SHA-256")
    salt = challenge_data["salt"]
    challenge = challenge_data["challenge"]
    maxnumber = challenge_data.get("maxnumber", 1000000)

    print(f"  ALTCHA proof-of-work: algo={algo}, maxnumber={maxnumber}", file=sys.stderr)

    # Find number where hash(salt + number) matches challenge
    for n in range(maxnumber + 1):
        payload = f"{salt}{n}"
        if algo == "SHA-256":
            h = hashlib.sha256(payload.encode()).hexdigest()
        else:
            h = hashlib.sha512(payload.encode()).hexdigest()
        if h == challenge:
            solution = base64.b64encode(
                json.dumps(
                    {
                        "algorithm": algo,
                        "challenge": challenge,
                        "number": n,
                        "salt": salt,
                    }
                ).encode()
            ).decode()
            print(f"  ✓ ALTCHA solved locally (n={n})", file=sys.stderr)
            return solution

    print(f"  ALTCHA: no solution found in {maxnumber} iterations", file=sys.stderr)
    return None


def inject_altcha_solution(page, solution):
    """Inject ALTCHA proof-of-work solution."""
    safe_solution = _js_safe(solution)
    page.evaluate(f"""() => {{
        const inputs = document.querySelectorAll('input[name="altcha"], .altcha input[type="hidden"]');
        for (const el of inputs) {{
            el.value = {safe_solution};
            el.dispatchEvent(new Event('change', {{ bubbles: true }}));
        }}
        const widget = document.querySelector('altcha-widget, .altcha');
        if (widget && typeof widget.setValue === 'function') {{
            widget.setValue({safe_solution});
        }}
    }}""")


# ── Prosopo Procaptcha (click-based) ────────────────────────────────────────


def solve_procaptcha_click(page):
    """Solve Prosopo Procaptcha by clicking the widget."""
    widget = page.query_selector(".procaptcha, [data-procaptcha]")
    if widget:
        widget.click()
        print("  Clicked Procaptcha widget, waiting...", file=sys.stderr)
        time.sleep(5)
        # Check if it resolved
        still_present = page.query_selector(".procaptcha, [data-procaptcha]")
        if not still_present:
            print("  ✓ Procaptcha resolved via click", file=sys.stderr)
            return True
        # Try checking for token
        has_token = page.evaluate(
            """() => {
            const inputs = document.querySelectorAll('[data-procaptcha] input[type="hidden"], .procaptcha input[type="hidden"]');
            for (const el of inputs) {
                if (el.value && el.value.length > 10) return true;
            }
            return false;
        }"""
        )
        if has_token:
            print("  ✓ Procaptcha token found after click", file=sys.stderr)
            return True
    return False


def try_click_turnstile(page, timeout=5):
    """Try to click Cloudflare Turnstile checkbox directly. Returns True if resolved."""
    print("  Attempting ClickSolver for Turnstile...", file=sys.stderr)
    try:
        # Find the Turnstile iframe
        iframe = page.query_selector('iframe[src*="challenges.cloudflare.com"]')
        if not iframe:
            # Try shadow DOM
            iframe = page.evaluate(
                """() => {
                const cf = document.querySelector('cf-turnstile, .cf-turnstile');
                if (cf && cf.shadowRoot) {
                    return cf.shadowRoot.querySelector('iframe') !== null;
                }
                return false;
            }"""
            )
            if not iframe:
                print("  No Turnstile iframe found", file=sys.stderr)
                return False

        # Click inside the iframe — find the checkbox
        frame = iframe.content_frame()
        if frame:
            checkbox = frame.query_selector('input[type="checkbox"], .mark')
            if checkbox:
                checkbox.click()
                print("  Clicked Turnstile checkbox", file=sys.stderr)
            else:
                # Click center of iframe (common pattern)
                box = iframe.bounding_box()
                if box:
                    page.mouse.click(box["x"] + 15, box["y"] + 15)
                    print("  Clicked Turnstile iframe center", file=sys.stderr)
        else:
            # Fallback: click the iframe element directly
            box = iframe.bounding_box()
            if box:
                page.mouse.click(box["x"] + 15, box["y"] + 15)
                print("  Clicked Turnstile position", file=sys.stderr)

        # Wait for resolution
        start = time.time()
        while time.time() - start < timeout:
            time.sleep(1)
            captcha_type = detect_captcha(page)
            if captcha_type is None:
                elapsed = int(time.time() - start)
                print(f"  ✓ Turnstile click resolved in {elapsed}s", file=sys.stderr)
                return True

        print("  ClickSolver did not resolve Turnstile", file=sys.stderr)
        return False
    except Exception as e:
        print(f"  ClickSolver error: {e}", file=sys.stderr)
        return False


def _post_json(url, data):
    """POST JSON with requests (lazy import)."""
    import requests
    return requests.post(url, json=data)


def solve_image_captcha_2captcha(api_key, image_base64, timeout=120):
    """Solve classic image/text CAPTCHA via 2Captcha base64 method. Returns text string."""
    import requests as _requests

    print(f"  Submitting image CAPTCHA to 2Captcha...", file=sys.stderr)
    params = {
        "key": api_key,
        "method": "base64",
        "body": image_base64,
        "json": 1,
    }
    resp = _requests.post(TWOCAPTCHA_API_URL, data=params).json()
    if resp.get("status") != 1:
        raise Exception(f"2Captcha image submit failed: {resp.get('request', 'Unknown')}")

    request_id = resp["request"]
    print(f"  Task ID: {request_id}", file=sys.stderr)

    time.sleep(5)

    start = time.time()
    while time.time() - start < timeout:
        time.sleep(3)
        check_params = {
            "key": api_key,
            "action": "get",
            "id": request_id,
            "json": 1,
        }
        resp = _requests.get(TWOCAPTCHA_RESULT_URL, params=check_params).json()
        if resp.get("status") == 1:
            elapsed = int(time.time() - start)
            text = resp["request"]
            print(f"  ✓ Image CAPTCHA solved in {elapsed}s: \"{text}\"", file=sys.stderr)
            return text
        elif resp.get("request") == "CAPCHA_NOT_READY":
            continue
        else:
            raise Exception(f"2Captcha image error: {resp.get('request', 'Unknown')}")

    raise TimeoutError(f"2Captcha image timeout after {timeout}s")


# ── Main Browser Class ──────────────────────────────────────────────────────


class StealthBrowser:
    """
    CloakBrowser with automatic CAPTCHA detection and solving fallback.
    
    Usage:
        sb = StealthBrowser()
        page = sb.navigate("https://protected-site.com")
        # page is ready — CAPTCHAs handled automatically
        sb.close()
    """

    def __init__(self, headless=True, humanize=True, auto_solve=True, prefer="2captcha"):
        self.headless = headless
        self.humanize = humanize
        self.auto_solve = auto_solve
        self.prefer = prefer  # "capsolver" or "2captcha"
        self.browser = None
        self.page = None
        self.api_keys = get_api_keys()

    def start(self):
        """Launch CloakBrowser."""
        from cloakbrowser import launch

        print(f"Launching CloakBrowser (headless={self.headless}, humanize={self.humanize})...", file=sys.stderr)
        self.browser = launch(headless=self.headless, humanize=self.humanize)
        self.page = self.browser.new_page()
        return self.page

    def navigate(self, url, wait=3, max_retries=2):
        """
        Navigate to URL with automatic CAPTCHA handling.
        Handles gate CAPTCHAs: solves multiple CAPTCHAs in sequence if needed.
        Returns the page object ready for interaction.
        """
        if not self.browser:
            self.start()

        print(f"\n→ Navigating to: {url}", file=sys.stderr)
        self.page.goto(url, timeout=30000, wait_until="domcontentloaded")
        time.sleep(wait)

        # CAPTCHA solving loop — handles gate CAPTCHAs and multiple CAPTCHAs
        max_solves = 5  # Safety limit to prevent infinite loops
        last_fingerprint = None  # Track type+sitekey to detect rejected solves

        for solve_iter in range(max_solves):
            captcha_type = detect_captcha(self.page)

            if captcha_type is None:
                if solve_iter > 0:
                    print(f"  ✓ All CAPTCHAs cleared after {solve_iter} solve(s)", file=sys.stderr)
                else:
                    print("  ✓ No CAPTCHA detected — page ready", file=sys.stderr)
                return self.page

            if not self.auto_solve:
                print(f"  ⚠ CAPTCHA detected ({captcha_type}) but auto_solve=False", file=sys.stderr)
                return self.page

            # Extract sitekey to build a fingerprint — prevents burning credits
            # on server-rejected solves (same CAPTCHA reappears after submit)
            current_sitekey = self._extract_sitekey(captcha_type)
            fingerprint = f"{captcha_type}:{current_sitekey or ''}"

            if fingerprint == last_fingerprint:
                print(f"  ⚠ Same CAPTCHA detected after solve (type={captcha_type}, sitekey={current_sitekey})", file=sys.stderr)
                print(f"  ⚠ Server is likely rejecting tokens — stopping to avoid wasting credits", file=sys.stderr)
                return self.page

            print(f"  ⚠ CAPTCHA detected: {captcha_type} (solve {solve_iter + 1}/{max_solves})", file=sys.stderr)
            solved = self._solve_captcha(captcha_type)
            last_fingerprint = fingerprint

            if solved:
                # Check if token was applied (prevents re-solving same CAPTCHA)
                if _captcha_already_solved(self.page, captcha_type):
                    print(f"  ✓ {captcha_type} token applied", file=sys.stderr)
                else:
                    print(f"  ✓ {captcha_type} solve completed", file=sys.stderr)

                # Click submit/verify button ONLY for types that need it.
                # reCAPTCHA/Turnstile/hCaptcha use callback injection and
                # handle their own submission inside their solver methods.
                needs_submit_click = captcha_type in ("image", "geetest", "generic")
                if needs_submit_click:
                    time.sleep(0.5)
                    self._click_submit_button()

                # Wait for page to update / navigation / new CAPTCHA to appear
                print("  Waiting for page update...", file=sys.stderr)
                time.sleep(3)

                # Re-detect — might be a different CAPTCHA now (gate pattern)
                continue
            else:
                print(f"  ✗ Failed to solve {captcha_type}", file=sys.stderr)
                # Retry once with page reload
                if solve_iter == 0:
                    print("  Retrying with page reload...", file=sys.stderr)
                    self.page.goto(url, timeout=30000, wait_until="domcontentloaded")
                    time.sleep(wait)
                    last_fingerprint = None  # Reset — fresh page load
                    continue
                return self.page

        print(f"  ⚠ Reached max CAPTCHA solve limit ({max_solves})", file=sys.stderr)
        return self.page

    def _extract_sitekey(self, captcha_type):
        """Extract sitekey/identifier for a CAPTCHA type to build a dedup fingerprint."""
        try:
            if captcha_type in ("recaptcha", "recaptcha_v3"):
                params = extract_recaptcha_params(self.page)
                return params.get("sitekey") if params else None
            elif captcha_type == "hcaptcha":
                params = extract_hcaptcha_params(self.page)
                return params.get("sitekey") if params else None
            elif captcha_type in ("cloudflare", "cloudflare_interstitial"):
                params = extract_turnstile_params(self.page)
                return params.get("sitekey") if params else None
            elif captcha_type == "geetest":
                params = extract_geetest_params(self.page)
                return params.get("gt") if params else None
            elif captcha_type == "recaptcha_enterprise":
                params = extract_recaptcha_params(self.page)
                return params.get("sitekey") if params else None
            elif captcha_type == "funcaptcha":
                params = extract_funcaptcha_params(self.page)
                return params.get("public_key") if params else None
            elif captcha_type == "amazon_waf":
                params = extract_amazon_waf_params(self.page)
                return params.get("sitekey") if params else None
            elif captcha_type == "friendly_captcha":
                params = self.page.evaluate('document.querySelector(".frc-captcha, [data-sitekey].frc-captcha")?.getAttribute("data-sitekey") || document.querySelector("[data-sitekey]")?.getAttribute("data-sitekey")')
                return params
            elif captcha_type == "keycaptcha":
                params = extract_keycaptcha_params(self.page)
                return params.get("s_s_c_user_id") if params else None
            elif captcha_type == "datadome":
                params = extract_datadome_params(self.page)
                return params.get("captcha_url") if params else None
            elif captcha_type == "kasada":
                return self.page.url  # Kasada only needs pageurl
            elif captcha_type == "akamai":
                return self.page.url  # Akamai only needs pageurl
            elif captcha_type == "imperva":
                return self.page.url  # Imperva only needs pageurl
            elif captcha_type == "yandex":
                params = extract_yandex_params(self.page)
                return params.get("sitekey") if params else None
            elif captcha_type == "vk_captcha":
                params = extract_vk_captcha_params(self.page)
                return params.get("imgSrc") if params else None
            elif captcha_type == "tencent":
                params = extract_tencent_params(self.page)
                return params.get("app_id") if params else None
            elif captcha_type == "lemin":
                params = extract_lemin_params(self.page)
                return params.get("captcha_id") if params else None
            elif captcha_type == "mtcaptcha":
                params = extract_mtcaptcha_params(self.page)
                return params.get("sitekey") if params else None
            elif captcha_type == "cybersiara":
                params = extract_cybersiara_params(self.page)
                return params.get("master_url") if params else None
            elif captcha_type == "cutcaptcha":
                params = extract_cutcaptcha_params(self.page)
                return params.get("misery_key") if params else None
            elif captcha_type == "capy":
                params = extract_capy_params(self.page)
                return params.get("captchakey") if params else None
            elif captcha_type == "atbcaptcha":
                params = extract_atbcaptcha_params(self.page)
                return params.get("app_id") if params else None
            elif captcha_type in ("altcha", "procaptcha"):
                return self.page.url
            elif captcha_type in ("yidun", "alibaba", "binance", "temu", "captchafox", "huntcaptcha"):
                return self.page.url
        except Exception:
            pass
        return None

    def _solve_captcha(self, captcha_type):
        """Attempt to solve a detected CAPTCHA. Returns True if solved."""
        try:
            if captcha_type == "recaptcha":
                return self._solve_recaptcha()
            elif captcha_type == "recaptcha_v3":
                return self._solve_recaptcha_v3()
            elif captcha_type == "hcaptcha":
                return self._solve_hcaptcha()
            elif captcha_type == "geetest":
                return self._solve_geetest()
            elif captcha_type == "recaptcha_enterprise":
                return self._solve_recaptcha_enterprise()
            elif captcha_type == "funcaptcha":
                return self._solve_funcaptcha()
            elif captcha_type == "amazon_waf":
                return self._solve_amazon_waf()
            elif captcha_type == "friendly_captcha":
                return self._solve_friendly_captcha()
            elif captcha_type == "keycaptcha":
                return self._solve_keycaptcha()
            elif captcha_type == "datadome":
                return self._solve_datadome()
            elif captcha_type == "kasada":
                return self._solve_kasada()
            elif captcha_type == "akamai":
                return self._solve_akamai()
            elif captcha_type == "imperva":
                return self._solve_imperva()
            elif captcha_type == "yandex":
                return self._solve_yandex()
            elif captcha_type == "vk_captcha":
                return self._solve_vk_captcha()
            elif captcha_type == "tencent":
                return self._solve_tencent()
            elif captcha_type == "lemin":
                return self._solve_lemin()
            elif captcha_type == "mtcaptcha":
                return self._solve_mtcaptcha()
            elif captcha_type == "cybersiara":
                return self._solve_cybersiara()
            elif captcha_type == "cutcaptcha":
                return self._solve_cutcaptcha()
            elif captcha_type == "capy":
                return self._solve_capy()
            elif captcha_type == "atbcaptcha":
                return self._solve_atbcaptcha()
            elif captcha_type == "altcha":
                return self._solve_altcha()
            elif captcha_type == "procaptcha":
                return self._solve_procaptcha()
            elif captcha_type == "yidun":
                return self._solve_yidun()
            elif captcha_type == "alibaba":
                return self._solve_alibaba()
            elif captcha_type == "binance":
                return self._solve_binance()
            elif captcha_type == "temu":
                return self._solve_temu()
            elif captcha_type == "captchafox":
                return self._solve_captchafox()
            elif captcha_type == "huntcaptcha":
                return self._solve_huntcaptcha()
            elif captcha_type in ("cloudflare", "cloudflare_interstitial"):
                return self._solve_cloudflare()
            elif captcha_type == "image":
                return self._solve_image_captcha()
            elif captcha_type == "generic":
                # Try Cloudflare first (most common)
                return self._solve_cloudflare()
            else:
                print(f"  Unknown CAPTCHA type: {captcha_type}", file=sys.stderr)
                return False
        except Exception as e:
            print(f"  Solve error: {e}", file=sys.stderr)
            return False

    def _solve_recaptcha(self):
        """Solve reCAPTCHA v2."""
        params = extract_recaptcha_params(self.page)
        if not params or not params.get("sitekey"):
            print("  Could not extract reCAPTCHA sitekey", file=sys.stderr)
            return False

        print(f"  Sitekey: {params['sitekey']}", file=sys.stderr)

        token = None
        # Try preferred solver first, then fallback
        if self.prefer == "2captcha" and self.api_keys.get("2captcha"):
            try:
                token = solve_recaptcha_v2_2captcha(
                    self.api_keys["2captcha"],
                    params["sitekey"],
                    params["pageurl"],
                )
            except Exception as e:
                print(f"  2Captcha v2 failed: {e}", file=sys.stderr)
        if not token and self.api_keys.get("capsolver"):
            try:
                token = solve_recaptcha_v2_capsolver(
                    self.api_keys["capsolver"],
                    params["sitekey"],
                    params["pageurl"],
                )
            except Exception as e:
                print(f"  CapSolver v2 failed: {e}", file=sys.stderr)
        if not token and self.prefer != "2captcha" and self.api_keys.get("2captcha"):
            try:
                token = solve_recaptcha_v2_2captcha(
                    self.api_keys["2captcha"],
                    params["sitekey"],
                    params["pageurl"],
                )
            except Exception as e:
                print(f"  2Captcha v2 fallback failed: {e}", file=sys.stderr)

        if token:
            inject_recaptcha_token(self.page, token)
            # Wait for callback to trigger verification
            time.sleep(3)
            # Check if callback worked — if not, try clicking submit as fallback
            already_done = self.page.evaluate(
                """() => {
                const body = (document.body?.innerText || '').toLowerCase();
                if (body.includes('success') || body.includes('passed') || body.includes('verified')) return true;
                return false;
            }"""
            )
            if not already_done:
                self._click_submit_button()
            return True

        return False

    def _solve_recaptcha_v3(self):
        """Solve reCAPTCHA v3."""
        params = extract_recaptcha_params(self.page)
        if not params or not params.get("sitekey"):
            print("  Could not extract reCAPTCHA sitekey", file=sys.stderr)
            return False

        print(f"  Sitekey: {params['sitekey']} (v3)", file=sys.stderr)

        token = None
        if self.prefer == "2captcha" and self.api_keys.get("2captcha"):
            try:
                token = solve_recaptcha_v3_2captcha(
                    self.api_keys["2captcha"],
                    params["sitekey"],
                    params["pageurl"],
                )
            except Exception as e:
                print(f"  2Captcha v3 failed: {e}", file=sys.stderr)
        if not token and self.api_keys.get("capsolver"):
            try:
                token = solve_recaptcha_v3_capsolver(
                    self.api_keys["capsolver"],
                    params["sitekey"],
                    params["pageurl"],
                )
            except Exception as e:
                print(f"  CapSolver v3 failed: {e}", file=sys.stderr)
        if not token and self.api_keys.get("2captcha"):
            try:
                token = solve_recaptcha_v3_2captcha(
                    self.api_keys["2captcha"],
                    params["sitekey"],
                    params["pageurl"],
                )
            except Exception as e:
                print(f"  2Captcha v3 fallback failed: {e}", file=sys.stderr)

        if token:
            inject_recaptcha_token(self.page, token)
            time.sleep(1)
            self._try_submit_form()
            return True

        return False

    def _solve_hcaptcha(self):
        """Solve hCaptcha with fallback chain."""
        params = extract_hcaptcha_params(self.page)
        if not params or not params.get("sitekey"):
            print("  Could not extract hCaptcha sitekey", file=sys.stderr)
            return False

        print(f"  Sitekey: {params['sitekey']}", file=sys.stderr)

        token = None
        if self.prefer == "2captcha" and self.api_keys.get("2captcha"):
            try:
                token = solve_hcaptcha_2captcha(
                    self.api_keys["2captcha"],
                    params["sitekey"],
                    params["pageurl"],
                )
            except Exception as e:
                print(f"  2Captcha hCaptcha failed: {e}", file=sys.stderr)
        if not token and self.api_keys.get("capsolver"):
            try:
                token = solve_hcaptcha_capsolver(
                    self.api_keys["capsolver"],
                    params["sitekey"],
                    params["pageurl"],
                )
            except Exception as e:
                print(f"  CapSolver hCaptcha failed: {e}", file=sys.stderr)
        if not token and self.prefer != "2captcha" and self.api_keys.get("2captcha"):
            try:
                token = solve_hcaptcha_2captcha(
                    self.api_keys["2captcha"],
                    params["sitekey"],
                    params["pageurl"],
                )
            except Exception as e:
                print(f"  2Captcha hCaptcha fallback failed: {e}", file=sys.stderr)

        if token:
            inject_hcaptcha_token(self.page, token)
            time.sleep(1)
            self._try_submit_form()
            return True

        return False

    def _solve_cloudflare(self):
        """Solve Cloudflare Turnstile/challenge."""
        # Try ClickSolver immediately (free, fast)
        if try_click_turnstile(self.page, timeout=5):
            return True

        # Brief wait — CloakBrowser often passes Cloudflare
        print("  Waiting for Cloudflare challenge (CloakBrowser may auto-pass)...", file=sys.stderr)
        for i in range(2):  # Reduced from 4 to 2 (6s instead of 12s)
            time.sleep(3)
            captcha_type = detect_captcha(self.page)
            if captcha_type is None:
                print("  ✓ Cloudflare challenge passed automatically!", file=sys.stderr)
                return True

        # Try 2Captcha first (new default), then CapSolver
        params = extract_turnstile_params(self.page)
        if params and params.get("sitekey"):
            token = None
            if self.api_keys.get("2captcha"):
                print(f"  Attempting Turnstile via 2Captcha (sitekey: {params['sitekey']})...", file=sys.stderr)
                try:
                    token = solve_turnstile_2captcha(
                        self.api_keys["2captcha"],
                        params["sitekey"],
                        params["pageurl"],
                    )
                except Exception as e:
                    print(f"  2Captcha Turnstile failed: {e}", file=sys.stderr)
            if not token and self.api_keys.get("capsolver"):
                print(f"  Attempting Turnstile via CapSolver...", file=sys.stderr)
                try:
                    token = solve_turnstile_capsolver(
                        self.api_keys["capsolver"],
                        params["sitekey"],
                        params["pageurl"],
                    )
                except Exception as e:
                    print(f"  CapSolver Turnstile failed: {e}", file=sys.stderr)

            if token:
                inject_turnstile_token(self.page, token)
                time.sleep(2)
                self._try_submit_form()
                return True

        return False

    def _solve_geetest(self):
        """Solve GeeTest CAPTCHA."""
        params = extract_geetest_params(self.page)
        if not params or not params.get("gt"):
            print("  Could not extract GeeTest params", file=sys.stderr)
            return False

        print(f"  GeeTest gt: {params['gt']}", file=sys.stderr)

        token = None
        if self.api_keys.get("2captcha"):
            try:
                solution = solve_geetest_2captcha(
                    self.api_keys["2captcha"],
                    params["gt"],
                    params.get("challenge", ""),
                    params["pageurl"],
                    api_server=params.get("api_server", ""),
                )
                inject_geetest_solution(self.page, solution)
                time.sleep(1)
                self._try_submit_form()
                return True
            except Exception as e:
                print(f"  GeeTest solve failed: {e}", file=sys.stderr)

        return False

    def _solve_recaptcha_enterprise(self):
        """Solve reCAPTCHA Enterprise."""
        params = extract_recaptcha_params(self.page)
        if not params or not params.get("sitekey"):
            print("  Could not extract reCAPTCHA Enterprise sitekey", file=sys.stderr)
            return False

        print(f"  Sitekey: {params['sitekey']} (enterprise)", file=sys.stderr)

        token = None
        if self.prefer == "2captcha" and self.api_keys.get("2captcha"):
            try:
                token = solve_recaptcha_enterprise_2captcha(
                    self.api_keys["2captcha"],
                    params["sitekey"],
                    params["pageurl"],
                )
            except Exception as e:
                print(f"  2Captcha enterprise failed: {e}", file=sys.stderr)
        if not token and self.api_keys.get("capsolver"):
            try:
                token = solve_recaptcha_enterprise_capsolver(
                    self.api_keys["capsolver"],
                    params["sitekey"],
                    params["pageurl"],
                )
            except Exception as e:
                print(f"  CapSolver enterprise failed: {e}", file=sys.stderr)
        if not token and self.prefer != "2captcha" and self.api_keys.get("2captcha"):
            try:
                token = solve_recaptcha_enterprise_2captcha(
                    self.api_keys["2captcha"],
                    params["sitekey"],
                    params["pageurl"],
                )
            except Exception as e:
                print(f"  2Captcha enterprise fallback failed: {e}", file=sys.stderr)

        if token:
            inject_recaptcha_token(self.page, token)
            time.sleep(3)
            already_done = self.page.evaluate(
                """() => {
                const body = (document.body?.innerText || '').toLowerCase();
                if (body.includes('success') || body.includes('passed') || body.includes('verified')) return true;
                return false;
            }"""
            )
            if not already_done:
                self._click_submit_button()
            return True

        return False

    def _solve_funcaptcha(self):
        """Solve FunCaptcha / Arkose Labs."""
        params = extract_funcaptcha_params(self.page)
        if not params or not params.get("public_key"):
            print("  Could not extract FunCaptcha public key", file=sys.stderr)
            return False

        print(f"  Public key: {params['public_key']}", file=sys.stderr)

        token = None
        if self.prefer == "2captcha" and self.api_keys.get("2captcha"):
            try:
                token = solve_funcaptcha_2captcha(
                    self.api_keys["2captcha"],
                    params["public_key"],
                    params["pageurl"],
                    surl=params.get("surl"),
                )
            except Exception as e:
                print(f"  2Captcha FunCaptcha failed: {e}", file=sys.stderr)
        if not token and self.api_keys.get("capsolver"):
            try:
                token = solve_funcaptcha_capsolver(
                    self.api_keys["capsolver"],
                    params["public_key"],
                    params["pageurl"],
                    surl=params.get("surl"),
                )
            except Exception as e:
                print(f"  CapSolver FunCaptcha failed: {e}", file=sys.stderr)
        if not token and self.prefer != "2captcha" and self.api_keys.get("2captcha"):
            try:
                token = solve_funcaptcha_2captcha(
                    self.api_keys["2captcha"],
                    params["public_key"],
                    params["pageurl"],
                    surl=params.get("surl"),
                )
            except Exception as e:
                print(f"  2Captcha FunCaptcha fallback failed: {e}", file=sys.stderr)

        if token:
            inject_funcaptcha_token(self.page, token)
            time.sleep(1)
            self._try_submit_form()
            return True

        return False

    def _solve_amazon_waf(self):
        """Solve Amazon WAF CAPTCHA."""
        params = extract_amazon_waf_params(self.page)
        if not params:
            print("  Could not extract Amazon WAF params", file=sys.stderr)
            return False

        print(f"  Amazon WAF params extracted", file=sys.stderr)
        pageurl = self.page.url

        solution = None
        if self.prefer == "2captcha" and self.api_keys.get("2captcha"):
            try:
                solution = solve_amazon_waf_2captcha(
                    self.api_keys["2captcha"],
                    pageurl,
                    sitekey=params.get("sitekey"),
                    iv=params.get("iv", ""),
                    context=params.get("context", ""),
                    challenge_script=params.get("challenge_script", ""),
                    captcha_script=params.get("captcha_script", ""),
                )
            except Exception as e:
                print(f"  2Captcha Amazon WAF failed: {e}", file=sys.stderr)
        if not solution and self.api_keys.get("capsolver"):
            try:
                solution = solve_amazon_waf_capsolver(
                    self.api_keys["capsolver"],
                    pageurl,
                    iv=params.get("iv", ""),
                    context=params.get("context", ""),
                    challenge_script=params.get("challenge_script", ""),
                    captcha_script=params.get("captcha_script", ""),
                )
            except Exception as e:
                print(f"  CapSolver Amazon WAF failed: {e}", file=sys.stderr)
        if not solution and self.prefer != "2captcha" and self.api_keys.get("2captcha"):
            try:
                solution = solve_amazon_waf_2captcha(
                    self.api_keys["2captcha"],
                    pageurl,
                    sitekey=params.get("sitekey"),
                    iv=params.get("iv", ""),
                    context=params.get("context", ""),
                    challenge_script=params.get("challenge_script", ""),
                    captcha_script=params.get("captcha_script", ""),
                )
            except Exception as e:
                print(f"  2Captcha Amazon WAF fallback failed: {e}", file=sys.stderr)

        if solution:
            inject_amazon_waf_solution(self.page, solution)
            time.sleep(3)
            return True

        return False

    def _solve_friendly_captcha(self):
        """Solve Friendly Captcha."""
        sitekey = self.page.evaluate(
            """() => {
            const el = document.querySelector('.frc-captcha, [data-sitekey].frc-captcha');
            if (el) return el.getAttribute('data-sitekey');
            const generic = document.querySelector('[data-sitekey]');
            if (generic) return generic.getAttribute('data-sitekey');
            return null;
        }"""
        )
        if not sitekey:
            print("  Could not extract Friendly Captcha sitekey", file=sys.stderr)
            return False

        pageurl = self.page.url
        print(f"  Sitekey: {sitekey} (Friendly Captcha)", file=sys.stderr)

        token = None
        if self.prefer == "2captcha" and self.api_keys.get("2captcha"):
            try:
                token = solve_friendly_captcha_2captcha(
                    self.api_keys["2captcha"],
                    sitekey,
                    pageurl,
                )
            except Exception as e:
                print(f"  2Captcha Friendly Captcha failed: {e}", file=sys.stderr)
        if not token and self.api_keys.get("capsolver"):
            try:
                token = solve_friendly_captcha_capsolver(
                    self.api_keys["capsolver"],
                    sitekey,
                    pageurl,
                )
            except Exception as e:
                print(f"  CapSolver Friendly Captcha failed: {e}", file=sys.stderr)
        if not token and self.prefer != "2captcha" and self.api_keys.get("2captcha"):
            try:
                token = solve_friendly_captcha_2captcha(
                    self.api_keys["2captcha"],
                    sitekey,
                    pageurl,
                )
            except Exception as e:
                print(f"  2Captcha Friendly Captcha fallback failed: {e}", file=sys.stderr)

        if token:
            inject_friendly_captcha_solution(self.page, token)
            time.sleep(1)
            self._try_submit_form()
            return True

        return False

    def _solve_keycaptcha(self):
        """Solve KeyCaptcha."""
        params = extract_keycaptcha_params(self.page)
        if not params or not params.get("s_s_c_user_id"):
            print("  Could not extract KeyCaptcha params", file=sys.stderr)
            return False

        pageurl = self.page.url
        print(f"  KeyCaptcha user_id: {params['s_s_c_user_id']}", file=sys.stderr)

        solution = None
        if self.prefer == "2captcha" and self.api_keys.get("2captcha"):
            try:
                solution = solve_keycaptcha_2captcha(
                    self.api_keys["2captcha"],
                    pageurl,
                    user_id=params["s_s_c_user_id"],
                    session_id=params.get("s_s_c_session_id", ""),
                    web_server_sign=params.get("s_s_c_web_server_sign", ""),
                    web_server_sign2=params.get("s_s_c_web_server_sign2", ""),
                )
            except Exception as e:
                print(f"  2Captcha KeyCaptcha failed: {e}", file=sys.stderr)
        if not solution and self.api_keys.get("capsolver"):
            try:
                solution = solve_keycaptcha_capsolver(
                    self.api_keys["capsolver"],
                    pageurl,
                    user_id=params["s_s_c_user_id"],
                    session_id=params.get("s_s_c_session_id", ""),
                    web_server_sign=params.get("s_s_c_web_server_sign", ""),
                    web_server_sign2=params.get("s_s_c_web_server_sign2", ""),
                )
            except Exception as e:
                print(f"  CapSolver KeyCaptcha failed: {e}", file=sys.stderr)
        if not solution and self.prefer != "2captcha" and self.api_keys.get("2captcha"):
            try:
                solution = solve_keycaptcha_2captcha(
                    self.api_keys["2captcha"],
                    pageurl,
                    user_id=params["s_s_c_user_id"],
                    session_id=params.get("s_s_c_session_id", ""),
                    web_server_sign=params.get("s_s_c_web_server_sign", ""),
                    web_server_sign2=params.get("s_s_c_web_server_sign2", ""),
                )
            except Exception as e:
                print(f"  2Captcha KeyCaptcha fallback failed: {e}", file=sys.stderr)

        if solution:
            if isinstance(solution, str):
                inject_keycaptcha_solution(self.page, solution)
            else:
                # CapSolver returns a dict — extract JS code if available
                js_code = solution.get("code", solution.get("token", ""))
                if js_code:
                    inject_keycaptcha_solution(self.page, js_code)
            time.sleep(1)
            self._try_submit_form()
            return True

        return False

    def _solve_datadome(self):
        """Solve DataDome CAPTCHA."""
        params = extract_datadome_params(self.page)
        if not params or not params.get("captcha_url"):
            print("  Could not extract DataDome captcha_url", file=sys.stderr)
            return False

        print(f"  DataDome captcha_url: {params['captcha_url'][:80]}", file=sys.stderr)

        cookie_value = None
        # Try 2Captcha first (has DataDome method), then CapSolver
        if self.prefer == "2captcha" and self.api_keys.get("2captcha"):
            try:
                cookie_value = solve_datadome_2captcha(
                    self.api_keys["2captcha"],
                    params["pageurl"],
                    params["captcha_url"],
                )
            except Exception as e:
                print(f"  2Captcha DataDome failed: {e}", file=sys.stderr)
        if not cookie_value and self.api_keys.get("capsolver"):
            try:
                cookie_value = solve_datadome_capsolver(
                    self.api_keys["capsolver"],
                    params["pageurl"],
                    params["captcha_url"],
                )
            except Exception as e:
                print(f"  CapSolver DataDome failed: {e}", file=sys.stderr)
        if not cookie_value and self.prefer != "2captcha" and self.api_keys.get("2captcha"):
            try:
                cookie_value = solve_datadome_2captcha(
                    self.api_keys["2captcha"],
                    params["pageurl"],
                    params["captcha_url"],
                )
            except Exception as e:
                print(f"  2Captcha DataDome fallback failed: {e}", file=sys.stderr)

        if cookie_value:
            inject_datadome_solution(self.page, cookie_value)
            time.sleep(3)
            return True

        return False

    def _solve_kasada(self):
        """Solve Kasada CAPTCHA. CapSolver only (no 2Captcha method)."""
        if not self.api_keys.get("capsolver"):
            print("  No CapSolver API key for Kasada (2Captcha not supported)", file=sys.stderr)
            return False

        pageurl = self.page.url
        print(f"  Kasada challenge on: {pageurl[:80]}", file=sys.stderr)

        try:
            solution = solve_kasada_capsolver(
                self.api_keys["capsolver"],
                pageurl,
            )
        except Exception as e:
            print(f"  CapSolver Kasada failed: {e}", file=sys.stderr)
            return False

        if solution:
            inject_kasada_solution(self.page, solution)
            time.sleep(3)
            return True

        return False

    def _solve_akamai(self):
        """Solve Akamai BMP CAPTCHA. CapSolver only (no 2Captcha method)."""
        if not self.api_keys.get("capsolver"):
            print("  No CapSolver API key for Akamai (2Captcha not supported)", file=sys.stderr)
            return False

        pageurl = self.page.url
        print(f"  Akamai challenge on: {pageurl[:80]}", file=sys.stderr)

        try:
            solution = solve_akamai_capsolver(
                self.api_keys["capsolver"],
                pageurl,
            )
        except Exception as e:
            print(f"  CapSolver Akamai failed: {e}", file=sys.stderr)
            return False

        if solution:
            inject_akamai_solution(self.page, solution)
            time.sleep(3)
            return True

        return False

    def _solve_imperva(self):
        """Solve Imperva/Incapsula CAPTCHA. CapSolver only (no 2Captcha method)."""
        if not self.api_keys.get("capsolver"):
            print("  No CapSolver API key for Imperva (2Captcha not supported)", file=sys.stderr)
            return False

        pageurl = self.page.url
        print(f"  Imperva challenge on: {pageurl[:80]}", file=sys.stderr)

        try:
            solution = solve_imperva_capsolver(
                self.api_keys["capsolver"],
                pageurl,
            )
        except Exception as e:
            print(f"  CapSolver Imperva failed: {e}", file=sys.stderr)
            return False

        if solution:
            inject_imperva_solution(self.page, solution)
            time.sleep(3)
            return True

        return False

    def _solve_yandex(self):
        """Solve Yandex SmartCaptcha. 2Captcha only."""
        if not self.api_keys.get("2captcha"):
            print("  No 2Captcha API key for Yandex SmartCaptcha", file=sys.stderr)
            return False

        params = extract_yandex_params(self.page)
        if not params or not params.get("sitekey"):
            print("  Could not extract Yandex SmartCaptcha sitekey", file=sys.stderr)
            return False

        print(f"  Yandex sitekey: {params['sitekey']}", file=sys.stderr)

        try:
            token = solve_yandex_2captcha(
                self.api_keys["2captcha"],
                params["sitekey"],
                params["pageurl"],
            )
        except Exception as e:
            print(f"  2Captcha Yandex failed: {e}", file=sys.stderr)
            return False

        if token:
            inject_yandex_solution(self.page, token)
            time.sleep(2)
            self._try_submit_form()
            return True

        return False

    def _solve_vk_captcha(self):
        """Solve VK Captcha. Image-based via 2Captcha."""
        if not self.api_keys.get("2captcha"):
            print("  No 2Captcha API key for VK Captcha", file=sys.stderr)
            return False

        params = extract_vk_captcha_params(self.page)
        if not params or not params.get("imgSrc"):
            print("  Could not extract VK Captcha image", file=sys.stderr)
            return False

        print(f"  VK Captcha image: {params['imgSrc'][:80]}", file=sys.stderr)

        # Download image and send as base64
        try:
            img_el = self.page.query_selector(f'img[src*="vk.com/captcha"], img[src*="captcha.vk"]')
            if not img_el:
                print("  Could not locate VK Captcha image element", file=sys.stderr)
                return False
            screenshot_bytes = img_el.screenshot(type="png")
            image_b64 = base64.b64encode(screenshot_bytes).decode("utf-8")
        except Exception as e:
            print(f"  Failed to screenshot VK Captcha: {e}", file=sys.stderr)
            return False

        try:
            text = solve_image_captcha_2captcha(self.api_keys["2captcha"], image_b64)
        except Exception as e:
            print(f"  VK Captcha solve failed: {e}", file=sys.stderr)
            return False

        if text and params.get("inputSelector"):
            inject_vk_captcha_solution(self.page, text, params["inputSelector"])
            time.sleep(1)
            self._try_submit_form()
            return True

        return False

    def _solve_tencent(self):
        """Solve Tencent Captcha. 2Captcha only."""
        if not self.api_keys.get("2captcha"):
            print("  No 2Captcha API key for Tencent Captcha", file=sys.stderr)
            return False

        params = extract_tencent_params(self.page)
        if not params or not params.get("app_id"):
            print("  Could not extract Tencent Captcha app_id", file=sys.stderr)
            return False

        print(f"  Tencent app_id: {params['app_id']}", file=sys.stderr)

        try:
            ticket = solve_tencent_2captcha(
                self.api_keys["2captcha"],
                params["app_id"],
                params["pageurl"],
            )
        except Exception as e:
            print(f"  2Captcha Tencent failed: {e}", file=sys.stderr)
            return False

        if ticket:
            inject_tencent_solution(self.page, ticket)
            time.sleep(2)
            return True

        return False

    def _solve_lemin(self):
        """Solve Lemin CAPTCHA. 2Captcha + CapSolver."""
        params = extract_lemin_params(self.page)
        if not params or not params.get("captcha_id"):
            print("  Could not extract Lemin captcha_id", file=sys.stderr)
            return False

        print(f"  Lemin captcha_id: {params['captcha_id']}", file=sys.stderr)

        answer = None
        if self.prefer == "2captcha" and self.api_keys.get("2captcha"):
            try:
                answer = solve_lemin_2captcha(
                    self.api_keys["2captcha"],
                    params["captcha_id"],
                    params.get("div_id", "lemin-captcha"),
                    params["pageurl"],
                )
            except Exception as e:
                print(f"  2Captcha Lemin failed: {e}", file=sys.stderr)
        if not answer and self.api_keys.get("capsolver"):
            try:
                answer = solve_lemin_capsolver(
                    self.api_keys["capsolver"],
                    params["captcha_id"],
                    params["pageurl"],
                )
            except Exception as e:
                print(f"  CapSolver Lemin failed: {e}", file=sys.stderr)
        if not answer and self.prefer != "2captcha" and self.api_keys.get("2captcha"):
            try:
                answer = solve_lemin_2captcha(
                    self.api_keys["2captcha"],
                    params["captcha_id"],
                    params.get("div_id", "lemin-captcha"),
                    params["pageurl"],
                )
            except Exception as e:
                print(f"  2Captcha Lemin fallback failed: {e}", file=sys.stderr)

        if answer:
            inject_lemin_solution(self.page, answer)
            time.sleep(2)
            self._try_submit_form()
            return True

        return False

    def _solve_mtcaptcha(self):
        """Solve MTCaptcha. 2Captcha only."""
        if not self.api_keys.get("2captcha"):
            print("  No 2Captcha API key for MTCaptcha", file=sys.stderr)
            return False

        params = extract_mtcaptcha_params(self.page)
        if not params or not params.get("sitekey"):
            print("  Could not extract MTCaptcha sitekey", file=sys.stderr)
            return False

        print(f"  MTCaptcha sitekey: {params['sitekey']}", file=sys.stderr)

        try:
            token = solve_mtcaptcha_2captcha(
                self.api_keys["2captcha"],
                params["sitekey"],
                params["pageurl"],
            )
        except Exception as e:
            print(f"  2Captcha MTCaptcha failed: {e}", file=sys.stderr)
            return False

        if token:
            inject_mtcaptcha_solution(self.page, token)
            time.sleep(2)
            self._try_submit_form()
            return True

        return False

    def _solve_cybersiara(self):
        """Solve CyberSiARA. 2Captcha only."""
        if not self.api_keys.get("2captcha"):
            print("  No 2Captcha API key for CyberSiARA", file=sys.stderr)
            return False

        params = extract_cybersiara_params(self.page)
        if not params or not params.get("master_url"):
            print("  Could not extract CyberSiARA master_url", file=sys.stderr)
            return False

        print(f"  CyberSiARA master_url: {params['master_url'][:80]}", file=sys.stderr)

        try:
            token = solve_cybersiara_2captcha(
                self.api_keys["2captcha"],
                params["master_url"],
                params["pageurl"],
            )
        except Exception as e:
            print(f"  2Captcha CyberSiARA failed: {e}", file=sys.stderr)
            return False

        if token:
            inject_cybersiara_solution(self.page, token)
            time.sleep(2)
            self._try_submit_form()
            return True

        return False

    def _solve_cutcaptcha(self):
        """Solve Cutcaptcha. 2Captcha only."""
        if not self.api_keys.get("2captcha"):
            print("  No 2Captcha API key for Cutcaptcha", file=sys.stderr)
            return False

        params = extract_cutcaptcha_params(self.page)
        if not params or not params.get("misery_key"):
            print("  Could not extract Cutcaptcha misery_key", file=sys.stderr)
            return False

        print(f"  Cutcaptcha misery_key: {params['misery_key']}", file=sys.stderr)

        try:
            token = solve_cutcaptcha_2captcha(
                self.api_keys["2captcha"],
                params["misery_key"],
                params.get("api_key", ""),
                params["pageurl"],
            )
        except Exception as e:
            print(f"  2Captcha Cutcaptcha failed: {e}", file=sys.stderr)
            return False

        if token:
            inject_cutcaptcha_solution(self.page, token)
            time.sleep(2)
            self._try_submit_form()
            return True

        return False

    def _solve_capy(self):
        """Solve Capy CAPTCHA. 2Captcha only."""
        if not self.api_keys.get("2captcha"):
            print("  No 2Captcha API key for Capy CAPTCHA", file=sys.stderr)
            return False

        params = extract_capy_params(self.page)
        if not params or not params.get("captchakey"):
            print("  Could not extract Capy captchakey", file=sys.stderr)
            return False

        print(f"  Capy captchakey: {params['captchakey']}", file=sys.stderr)

        try:
            result = solve_capy_2captcha(
                self.api_keys["2captcha"],
                params["captchakey"],
                params["pageurl"],
            )
        except Exception as e:
            print(f"  2Captcha Capy failed: {e}", file=sys.stderr)
            return False

        if result:
            # Result may be a string with captchakey:challengekey or just a token
            if isinstance(result, dict):
                inject_capy_solution(
                    self.page,
                    result.get("captchakey", ""),
                    result.get("challengekey", ""),
                )
            else:
                inject_capy_solution(self.page, str(result), "")
            time.sleep(2)
            self._try_submit_form()
            return True

        return False

    def _solve_atbcaptcha(self):
        """Solve atbCAPTCHA. 2Captcha only."""
        if not self.api_keys.get("2captcha"):
            print("  No 2Captcha API key for atbCAPTCHA", file=sys.stderr)
            return False

        params = extract_atbcaptcha_params(self.page)
        if not params or not params.get("app_id"):
            print("  Could not extract atbCAPTCHA app_id", file=sys.stderr)
            return False

        print(f"  atbCAPTCHA app_id: {params['app_id']}", file=sys.stderr)

        try:
            token = solve_atbcaptcha_2captcha(
                self.api_keys["2captcha"],
                params["app_id"],
                params["pageurl"],
            )
        except Exception as e:
            print(f"  2Captcha atbCAPTCHA failed: {e}", file=sys.stderr)
            return False

        if token:
            inject_atbcaptcha_solution(self.page, token)
            time.sleep(2)
            self._try_submit_form()
            return True

        return False

    def _solve_altcha(self):
        """Solve ALTCHA proof-of-work locally (no API needed)."""
        print("  ALTCHA detected — solving locally (proof-of-work)...", file=sys.stderr)

        solution = solve_altcha_locally(self.page)
        if solution:
            inject_altcha_solution(self.page, solution)
            time.sleep(1)
            self._try_submit_form()
            return True

        print("  ALTCHA local solve failed", file=sys.stderr)
        return False

    def _solve_procaptcha(self):
        """Solve Prosopo Procaptcha via click interaction."""
        print("  Procaptcha detected — attempting click solve...", file=sys.stderr)

        if solve_procaptcha_click(self.page):
            time.sleep(1)
            return True

        print("  Procaptcha click solve failed", file=sys.stderr)
        return False

    def _solve_yidun(self):
        """Yidun/NECaptcha — stub, not yet fully supported."""
        print("  ⚠ Yidun/NECaptcha detected but not yet fully supported", file=sys.stderr)
        return False

    def _solve_alibaba(self):
        """Alibaba Cloud Captcha — stub, not yet fully supported."""
        print("  ⚠ Alibaba Cloud Captcha detected but not yet fully supported", file=sys.stderr)
        return False

    def _solve_binance(self):
        """Binance Captcha — stub, not yet fully supported."""
        print("  ⚠ Binance Captcha detected but not yet fully supported", file=sys.stderr)
        return False

    def _solve_temu(self):
        """Temu Captcha — stub, not yet fully supported."""
        print("  ⚠ Temu Captcha detected but not yet fully supported", file=sys.stderr)
        return False

    def _solve_captchafox(self):
        """CaptchaFox — stub, not yet fully supported."""
        print("  ⚠ CaptchaFox detected but not yet fully supported", file=sys.stderr)
        return False

    def _solve_huntcaptcha(self):
        """Hunt Captcha — stub, not yet fully supported."""
        print("  ⚠ Hunt Captcha detected but not yet fully supported", file=sys.stderr)
        return False

    def _solve_image_captcha(self):
        """Solve classic image/text CAPTCHA."""
        if not self.api_keys.get("2captcha"):
            print("  No 2Captcha API key for image CAPTCHA", file=sys.stderr)
            return False

        # Find the CAPTCHA image and nearby input
        info = self.page.evaluate(
            """() => {
            const imgs = document.querySelectorAll('img');
            for (const img of imgs) {
                const src = (img.src || '').toLowerCase();
                if (src.endsWith('.svg')) continue;  // Skip SVGs (logos, icons)
                if (src.includes('captcha') || src.includes('capcha') || src.includes('securimage')
                    || src.includes('captch') || src.includes('simplecaptcha')) {
                    // Find the input field
                    const form = img.closest('form');
                    let input = null;
                    if (form) {
                        // Look for text inputs with captcha-related names first
                        const inputs = form.querySelectorAll('input[type="text"]');
                        for (const inp of inputs) {
                            const name = (inp.name || '').toLowerCase();
                            const id = (inp.id || '').toLowerCase();
                            const placeholder = (inp.placeholder || '').toLowerCase();
                            if (name.includes('captcha') || name.includes('capcha') || name.includes('answer')
                                || name.includes('code') || id.includes('captcha') || placeholder.includes('captcha')) {
                                input = { selector: `#${inp.id}`, name: inp.name };
                                break;
                            }
                        }
                        // Fall back to first text input in form
                        if (!input && inputs.length > 0) {
                            const inp = inputs[0];
                            input = inp.id ? { selector: `#${inp.id}`, name: inp.name }
                                           : { selector: `input[name="${inp.name}"]`, name: inp.name };
                        }
                    }
                    return {
                        imgSelector: `img[src="${img.src}"]`,
                        input: input,
                        src: img.src
                    };
                }
            }
            return null;
        }"""
        )

        if not info or not info.get("input"):
            print("  Could not find image CAPTCHA or input field", file=sys.stderr)
            return False

        print(f"  Image CAPTCHA found: {info['src'][:80]}", file=sys.stderr)

        # Fill any empty required fields in the same form so submission doesn't fail
        self._fill_required_fields()

        # Screenshot the image element as base64
        try:
            # Use partial match on filename — exact URL match fails with encoding/query param differences
            import re
            src_filename = re.search(r'/([^/?#]+?)(?:\.[^./?#]+)?(?:\?|#|$)', info["src"])
            if src_filename and src_filename.group(1):
                img_el = self.page.query_selector(f'img[src*="{src_filename.group(1)}"]')
            else:
                img_el = self.page.query_selector(f'img[src="{info["src"]}"]')
            if not img_el:
                print("  Could not locate image element", file=sys.stderr)
                return False
            screenshot_bytes = img_el.screenshot(type="png")
            import base64
            image_b64 = base64.b64encode(screenshot_bytes).decode("utf-8")
        except Exception as e:
            print(f"  Failed to screenshot CAPTCHA image: {e}", file=sys.stderr)
            # Fallback: try fetching the image src directly
            try:
                import requests as _requests
                resp = _requests.get(info["src"], timeout=10)
                if resp.status_code == 200:
                    import base64
                    image_b64 = base64.b64encode(resp.content).decode("utf-8")
                else:
                    return False
            except Exception as e2:
                print(f"  Failed to fetch CAPTCHA image: {e2}", file=sys.stderr)
                return False

        # Solve via 2Captcha
        try:
            text = solve_image_captcha_2captcha(self.api_keys["2captcha"], image_b64)
        except Exception as e:
            print(f"  Image CAPTCHA solve failed: {e}", file=sys.stderr)
            return False

        # Fill the input field
        input_sel = info["input"]["selector"]
        try:
            self.page.fill(input_sel, text)
            print(f"  Filled CAPTCHA answer: \"{text}\"", file=sys.stderr)
            time.sleep(0.5)
            # Don't click submit here — navigate() handles it for image type
            return True
        except Exception as e:
            print(f"  Failed to fill input: {e}", file=sys.stderr)
            return False

    def _fill_required_fields(self):
        """Fill empty required input/textarea fields in the CAPTCHA form with placeholder text."""
        try:
            filled = self.page.evaluate(
                """() => {
                const results = [];
                // Find the form containing a CAPTCHA image or input
                const captchaImg = document.querySelector('img[src*="captcha"], img[src*="capcha"], img[src*="securimage"]');
                const form = captchaImg ? captchaImg.closest('form') : document.querySelector('form');
                if (!form) return results;

                // Fill empty required text inputs (skip the CAPTCHA answer field)
                const fields = form.querySelectorAll('input[type="text"], input[type="email"], input[type="url"], input[type="tel"], textarea');
                const captchaNames = ['captcha', 'capcha', 'securimage', 'answer', 'code', 'captcha_code'];
                for (const field of fields) {
                    const name = (field.name || '').toLowerCase();
                    const id = (field.id || '').toLowerCase();
                    const isCaptchaField = captchaNames.some(c => name.includes(c) || id.includes(c));
                    if (isCaptchaField) continue;
                    if (field.value && field.value.trim().length > 0) continue;
                    // Skip hidden, disabled, readonly fields
                    if (field.type === 'hidden' || field.disabled || field.readOnly) continue;

                    // Determine placeholder value based on input type
                    let val = 'test';
                    if (field.type === 'email') val = 'test@example.com';
                    else if (field.type === 'url') val = 'https://example.com';
                    else if (field.type === 'tel') val = '1234567890';
                    else if (field.tagName === 'TEXTAREA') val = 'Test message.';
                    else if (name.includes('name')) val = 'Test';
                    else if (name.includes('email') || name.includes('mail')) val = 'test@example.com';

                    field.value = val;
                    field.dispatchEvent(new Event('input', { bubbles: true }));
                    field.dispatchEvent(new Event('change', { bubbles: true }));
                    results.push(name || id);
                }
                return results;
            }"""
            )
            if filled:
                print(f"  Filled required fields: {', '.join(filled)}", file=sys.stderr)
        except Exception as e:
            print(f"  Required field fill error: {e}", file=sys.stderr)

    def _try_submit_form(self):
        """Try to click submit/verify button on the page."""
        self._click_submit_button()

    def _click_submit_button(self):
        """Find and click ONE submit/verify button near a CAPTCHA widget.
        Conservative: only clicks if a clear match is found, skips Reset/Cancel/etc.
        """
        try:
            clicked = self.page.evaluate(
                """() => {
                const NEGATIVE = ['reset', 'cancel', 'back', 'clear', 'skip', 'close', 'dismiss', 'retry', 'reload', 'refresh', 'new'];

                // Only look for buttons INSIDE the form that contains the CAPTCHA
                const recaptchaDiv = document.querySelector('.g-recaptcha, [data-sitekey]');
                const hcaptchaDiv = document.querySelector('.h-captcha, .cf-turnstile');
                const captchaContainer = recaptchaDiv || hcaptchaDiv;
                const form = captchaContainer ? captchaContainer.closest('form') : null;

                // Candidate buttons: submit buttons inside the CAPTCHA form, or on the page
                let candidates = [];
                if (form) {
                    candidates = Array.from(form.querySelectorAll('button, input[type="submit"], input[type="button"]'));
                } else {
                    candidates = Array.from(document.querySelectorAll('button, input[type="submit"], input[type="button"]'));
                }

                // Filter out negative keywords
                candidates = candidates.filter(btn => {
                    const text = (btn.textContent || btn.value || '').trim().toLowerCase();
                    return text.length > 0 && !NEGATIVE.some(neg => text.includes(neg));
                });

                if (candidates.length === 0) return null;

                // Priority: exact match on common verify keywords
                const PRIORITY = ['check', 'verify', 'submit', 'send', 'validate', 'confirm'];
                for (const keyword of PRIORITY) {
                    const match = candidates.find(btn => {
                        const text = (btn.textContent || btn.value || '').trim().toLowerCase();
                        return text === keyword;
                    });
                    if (match) { match.click(); return 'exact: ' + keyword; }
                }

                // Next: starts with keyword
                for (const keyword of PRIORITY) {
                    const match = candidates.find(btn => {
                        const text = (btn.textContent || btn.value || '').trim().toLowerCase();
                        return text.startsWith(keyword + ' ') || text.startsWith(keyword + '\u2026');
                    });
                    if (match) { match.click(); return 'starts-with: ' + keyword; }
                }

                // Last resort: first candidate that is a submit button
                const submitBtn = candidates.find(btn =>
                    btn.type === 'submit' || btn.tagName === 'INPUT'
                );
                if (submitBtn) { submitBtn.click(); return 'submit-button'; }

                return null;
            }"""
            )
            if clicked:
                print(f"  Clicked button ({clicked})", file=sys.stderr)
            else:
                print("  No suitable submit button found", file=sys.stderr)
        except Exception as e:
            print(f"  Submit button click error: {e}", file=sys.stderr)

    def get_page(self):
        """Get the current page."""
        return self.page

    def close(self):
        """Close the browser."""
        if self.browser:
            self.browser.close()
            self.browser = None
            self.page = None


# ── CLI ─────────────────────────────────────────────────────────────────────


def main():
    parser = argparse.ArgumentParser(description="Stealth browser with CAPTCHA solving fallback")
    parser.add_argument("--url", required=True, help="URL to navigate to")
    parser.add_argument("--headless", action="store_true", default=True, help="Run headless (default: True)")
    parser.add_argument("--no-headless", action="store_true", help="Run with visible browser")
    parser.add_argument("--humanize", action="store_true", default=True, help="Enable human-like behavior (default: True)")
    parser.add_argument("--no-humanize", action="store_true", help="Disable human-like behavior")
    parser.add_argument("--solve-captcha", action="store_true", default=True, help="Auto-solve CAPTCHAs (default: True)")
    parser.add_argument("--no-solve", action="store_true", help="Don't auto-solve CAPTCHAs")
    parser.add_argument("--prefer", choices=["capsolver", "2captcha"], default="2captcha", help="Preferred solver")
    parser.add_argument("--wait", type=int, default=3, help="Seconds to wait after page load")
    parser.add_argument("--output", choices=["html", "text", "title", "detect"], default="title",
                        help="What to output after loading")

    args = parser.parse_args()

    headless = not args.no_headless
    humanize = not args.no_humanize
    auto_solve = not args.no_solve

    sb = StealthBrowser(
        headless=headless,
        humanize=humanize,
        auto_solve=auto_solve,
        prefer=args.prefer,
    )

    try:
        page = sb.navigate(args.url, wait=args.wait)

        if args.output == "html":
            print(page.content())
        elif args.output == "text":
            print(page.inner_text("body"))
        elif args.output == "title":
            print(page.title())
        elif args.output == "detect":
            captcha_type = detect_captcha(page)
            print(f"CAPTCHA: {captcha_type or 'NONE'}")
            print(f"Title: {page.title()}")

    finally:
        sb.close()


if __name__ == "__main__":
    main()
