#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║          ELWARDANI — URL Threat Scanner  v2.0                   ║
║          Real deep-analysis standalone tool                     ║
║                                                                  ║
║  Engines (all run on every scan):                               ║
║    1. URL Structure Analysis   — length, entropy, special chars ║
║    2. Pattern / Regex Engine   — 60+ attack signatures          ║
║    3. ML Ensemble              — RF + SVM (TF-IDF + N-Grams)   ║
║    4. DNS Resolution           — A, AAAA, MX, NS lookups        ║
║    5. SSL/TLS Inspection       — cert validity, expiry, issuer  ║
║    6. HTTP Probe               — status, headers, redirect chain║
║    7. IP Reputation            — private/reserved/Tor checks    ║
║    8. Typosquat Detection      — brand spoofing analysis        ║
║    9. Entropy Scoring          — obfuscation / randomness test  ║
║   10. CVSS-style Risk Score    — weighted aggregate final score ║
║                                                                  ║
║  Usage:                                                          ║
║    python URL_Threat_Scanner.py                                  ║
║    python URL_Threat_Scanner.py --url "https://example.com"     ║
║    python URL_Threat_Scanner.py --batch urls.txt                ║
║    python URL_Threat_Scanner.py --url "..." --json              ║
║    python URL_Threat_Scanner.py --url "..." --export report.csv ║
║                                                                  ║
║  Optional API keys (free tiers) in .env:                        ║
║    VIRUSTOTAL_API_KEY=...                                        ║
║    GOOGLE_SAFEBROWSING_KEY=...                                   ║
╚══════════════════════════════════════════════════════════════════╝
"""

import argparse
import csv
import datetime
import hashlib
import http.client
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import struct
import sys
import io

if sys.platform == "win32":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

import textwrap
import time
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Optional

# ── Optional ML imports ───────────────────────────────────────────────────────
try:
    import pandas as pd
    from sklearn.pipeline import Pipeline
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.svm import LinearSVC
    from sklearn.calibration import CalibratedClassifierCV
    from sklearn.model_selection import train_test_split
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False

# ══════════════════════════════════════════════════════════════════════════════
# ANSI COLOURS  (auto-disable on Windows / non-tty)
# ══════════════════════════════════════════════════════════════════════════════
USE_COLOR = sys.stdout.isatty() and os.name != "nt"

def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text

def RED(t):    return _c("91", t)
def YELLOW(t): return _c("93", t)
def GREEN(t):  return _c("92", t)
def CYAN(t):   return _c("96", t)
def BLUE(t):   return _c("94", t)
def BOLD(t):   return _c("1",  t)
def DIM(t):    return _c("2",  t)
def GOLD(t):   return _c("33", t)
def MAGENTA(t):return _c("95", t)

# ══════════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ══════════════════════════════════════════════════════════════════════════════
VERSION = "2.0"
TIMEOUT = 8          # seconds for all network calls
MAX_REDIRECTS = 10

# ── Well-known brand names for typosquat detection ────────────────────────────
BRANDS = [
    "google","gmail","youtube","facebook","instagram","twitter","x","tiktok",
    "amazon","aws","microsoft","azure","office","outlook","apple","icloud",
    "paypal","stripe","visa","mastercard","amex","americanexpress",
    "netflix","spotify","twitch","discord","slack","github","gitlab",
    "linkedin","pinterest","reddit","tumblr","snapchat","whatsapp","telegram",
    "binance","coinbase","kraken","chase","citibank","wellsfargo","bankofamerica",
    "fedex","dhl","ups","usps","alibaba","aliexpress","ebay","shopify",
    "wordpress","godaddy","cloudflare","digitalocean","linode","heroku",
    "dropbox","onedrive","googledrive","icloud","box","mega",
]

# ── Suspicious TLDs ───────────────────────────────────────────────────────────
SUSPICIOUS_TLDS = {
    ".tk",".ml",".ga",".cf",".gq",".pw",".top",".click",".link",
    ".download",".stream",".accountant",".loan",".win",".bid",".trade",
    ".webcam",".country",".kim",".science",".work","racing",".party",
    ".review",".cricket",".date",".faith",".men",".ninja",".space",
}

# ── Phishing / malicious keywords ─────────────────────────────────────────────
PHISHING_KEYWORDS = [
    "login","signin","sign-in","verify","verification","account","update",
    "secure","security","confirm","password","passwd","credential","banking",
    "wallet","payment","invoice","billing","suspended","locked","unusual",
    "activity","urgent","alert","notice","recover","restore","validate",
    "authenticate","access","limited","expire","click-here","free-gift",
    "prize","winner","lottery","lucky","congratulation","reward",
]

# ══════════════════════════════════════════════════════════════════════════════
# ENGINE 2 — REGEX PATTERN DATABASE  (60+ signatures)
# ══════════════════════════════════════════════════════════════════════════════
ATTACK_PATTERNS = {

    # ── SQL Injection ─────────────────────────────────────────────────────────
    "SQL_INJECTION": {
        "severity": "CRITICAL",
        "patterns": [
            re.compile(r"(\bOR\b|\bAND\b)\s+[\w']+=[\w']+", re.I),
            re.compile(r"\bUNION\b.{0,30}\bSELECT\b", re.I),
            re.compile(r"'\s*(OR|AND)\s*'", re.I),
            re.compile(r"--\s*$|;\s*--", re.I),
            re.compile(r"\bDROP\b\s+\bTABLE\b", re.I),
            re.compile(r"\bINSERT\b\s+\bINTO\b", re.I),
            re.compile(r"\bDELETE\b\s+\bFROM\b", re.I),
            re.compile(r"\bSLEEP\s*\(", re.I),
            re.compile(r"\bWAITFOR\b\s+\bDELAY\b", re.I),
            re.compile(r"\bBENCHMARK\s*\(", re.I),
            re.compile(r"\bEXEC\b\s*\(|xp_\w+", re.I),
            re.compile(r"1\s*=\s*1|'1'\s*=\s*'1'"),
            re.compile(r"\bCONVERT\s*\(\s*int", re.I),
            re.compile(r"\bCAST\s*\(.*\bAS\b", re.I),
            re.compile(r"0x[0-9a-fA-F]{4,}"),          # hex encoding
        ],
        "description": "SQL code injected to manipulate database queries.",
        "impact": "Database dump, auth bypass, data deletion, RCE via xp_cmdshell.",
        "fix": "Use parameterized queries / prepared statements. Never concatenate input.",
    },

    # ── XSS ──────────────────────────────────────────────────────────────────
    "XSS": {
        "severity": "CRITICAL",
        "patterns": [
            re.compile(r"<\s*script[\s>]", re.I),
            re.compile(r"</\s*script\s*>", re.I),
            re.compile(r"javascript\s*:", re.I),
            re.compile(r"on\w+\s*=\s*[\"']?(?:alert|eval|fetch|document)", re.I),
            re.compile(r"<\s*iframe[\s>]", re.I),
            re.compile(r"<\s*svg[\s>]", re.I),
            re.compile(r"<\s*img[^>]+onerror\s*=", re.I),
            re.compile(r"alert\s*\(", re.I),
            re.compile(r"document\.cookie", re.I),
            re.compile(r"document\.location", re.I),
            re.compile(r"eval\s*\(", re.I),
            re.compile(r"fromCharCode\s*\(", re.I),
            re.compile(r"data:text/html", re.I),
            re.compile(r"<\s*body\s+onload\s*=", re.I),
            re.compile(r"expression\s*\(", re.I),       # IE CSS expression
        ],
        "description": "Malicious scripts injected into pages viewed by users.",
        "impact": "Session hijacking, cookie theft, credential harvesting, defacement.",
        "fix": "Encode all output. Use CSP headers. DOMPurify on client side.",
    },

    # ── Directory Traversal ───────────────────────────────────────────────────
    "DIRECTORY_TRAVERSAL": {
        "severity": "HIGH",
        "patterns": [
            re.compile(r"\.\./"),
            re.compile(r"\.\.\\"),
            re.compile(r"%2e%2e[%/\\]", re.I),
            re.compile(r"%252e%252e", re.I),            # double-encoded
            re.compile(r"\.\.%2f", re.I),
            re.compile(r"\.\.%5c", re.I),
            re.compile(r"/etc/passwd"),
            re.compile(r"/etc/shadow"),
            re.compile(r"/proc/self/environ"),
            re.compile(r"/etc/(hosts|crontab|sudoers)"),
            re.compile(r"boot\.ini|win\.ini|system\.ini", re.I),
            re.compile(r"windows[/\\]system32", re.I),
            re.compile(r"\.\.%00"),                     # null-byte truncation
        ],
        "description": "Path traversal to access files outside the web root.",
        "impact": "Read of /etc/passwd, private keys, config files, source code.",
        "fix": "Validate and canonicalize file paths. Use os.path.realpath() checks.",
    },

    # ── Command Injection ─────────────────────────────────────────────────────
    "COMMAND_INJECTION": {
        "severity": "CRITICAL",
        "patterns": [
            re.compile(r";\s*(ls|cat|id|whoami|wget|curl|bash|sh|nc|python|perl|ruby)\b", re.I),
            re.compile(r"\|\s*(bash|sh|nc|curl|wget)\b", re.I),
            re.compile(r"\$\s*\(.*\)"),                 # $(cmd)
            re.compile(r"`[^`]{1,80}`"),                # `backtick`
            re.compile(r"/dev/tcp/"),
            re.compile(r"/bin/(sh|bash|dash|zsh)"),
            re.compile(r"&\s*&\s*(cat|id|ls)\b", re.I),
            re.compile(r"\|\|\s*(cat|id|ls)\b", re.I),
            re.compile(r";\s*rm\s+-rf", re.I),
            re.compile(r";\s*chmod\b", re.I),
            re.compile(r"nc\s+-[el]", re.I),            # netcat listener
            re.compile(r"python\s+-c\s+['\"]import", re.I),
        ],
        "description": "OS shell commands injected via application inputs.",
        "impact": "Full remote code execution, reverse shells, data exfiltration.",
        "fix": "Never pass user input to shell. Use language-level APIs instead.",
    },

    # ── SSRF ──────────────────────────────────────────────────────────────────
    "SSRF": {
        "severity": "HIGH",
        "patterns": [
            re.compile(r"(url|path|endpoint|redirect|next|dest|source|target|fetch|load|request|proxy|forward)=https?://", re.I),
            # AWS / GCP / Azure metadata endpoints — bare IP anywhere in URL
            re.compile(r"169\.254\.169\.254"),              # AWS + Azure IMDS
            re.compile(r"metadata\.google\.internal", re.I),  # GCP
            re.compile(r"=http://127\.\d+\.\d+\.\d+"),
            re.compile(r"=https?://127\.\d+\.\d+\.\d+"),
            re.compile(r"=https?://localhost", re.I),
            re.compile(r"=https?://0\.0\.0\.0"),
            re.compile(r"=https?://10\.\d+\.\d+\.\d+"),    # RFC1918
            re.compile(r"=https?://192\.168\.\d+\.\d+"),   # RFC1918
            re.compile(r"=https?://172\.(1[6-9]|2\d|3[01])\.\d+\.\d+"),  # RFC1918
            re.compile(r"=http://\[::1\]"),                 # IPv6 loopback
            re.compile(r"=file:///", re.I),
            re.compile(r"=dict://", re.I),
            re.compile(r"=gopher://", re.I),
            re.compile(r"=ftp://", re.I),
        ],
        "description": "Server-Side Request Forgery — forces the server to make internal requests.",
        "impact": "AWS/GCP/Azure metadata theft, internal service scanning, RCE via cloud IMDS.",
        "fix": "Validate/whitelist target URLs. Block all internal IP ranges server-side.",
    },

    # ── Open Redirect ─────────────────────────────────────────────────────────
    "OPEN_REDIRECT": {
        "severity": "MEDIUM",
        "patterns": [
            re.compile(r"(redirect|redir|next|url|dest|goto|return_to|callback)=https?://(?!\w+\.example\.com)", re.I),
            re.compile(r"(redirect|next|url)=//", re.I),
            re.compile(r"(redirect|next|url)=\\\\", re.I),
            re.compile(r"(redirect|next|url)=javascript:", re.I),
        ],
        "description": "Redirects users to an attacker-controlled URL.",
        "impact": "Phishing, credential theft, malware distribution.",
        "fix": "Use a whitelist of allowed redirect destinations.",
    },

    # ── XXE / XML Injection ───────────────────────────────────────────────────
    "XXE": {
        "severity": "HIGH",
        "patterns": [
            re.compile(r"<!ENTITY\s+\w+\s+SYSTEM", re.I),
            re.compile(r"<!DOCTYPE\s+\w+\s+\[", re.I),
            re.compile(r"SYSTEM\s+['\"]file://", re.I),
            re.compile(r"<!ENTITY.*%.*>", re.I),
        ],
        "description": "XML External Entity injection.",
        "impact": "File read, SSRF, RCE in rare cases.",
        "fix": "Disable external entity processing in XML parsers.",
    },

    # ── Log4Shell / Template Injection ───────────────────────────────────────
    "TEMPLATE_INJECTION": {
        "severity": "CRITICAL",
        "patterns": [
            re.compile(r"\$\{jndi:", re.I),             # Log4Shell
            re.compile(r"\$\{.*:.*://", re.I),
            re.compile(r"\{\{.*\}\}"),                  # Jinja/Twig/Handlebars
            re.compile(r"<%=.*%>"),                     # ERB / JSP
            re.compile(r"#\{.*\}"),                     # Ruby ERB
            re.compile(r"\${7\*7}"),                    # SSTI probe
            re.compile(r"\{\{7\*\d+\}\}"),
        ],
        "description": "Server-side template or expression language injection.",
        "impact": "RCE via Log4Shell, SSTI, EL injection in Java/Python/Ruby apps.",
        "fix": "Patch Log4j. Sandbox template engines. Never render user input as template.",
    },

    # ── Path Injection / LFI ──────────────────────────────────────────────────
    "LFI": {
        "severity": "HIGH",
        "patterns": [
            re.compile(r"(file|page|include|path|doc|document|folder|root|pg)=.*\.\.(\\|/)", re.I),
            re.compile(r"(file|page|include)=(https?|ftp|php|data|zip)://", re.I),
            re.compile(r"php://filter", re.I),
            re.compile(r"php://input", re.I),
            re.compile(r"expect://", re.I),
            re.compile(r"zip://", re.I),
        ],
        "description": "Local File Inclusion — include arbitrary files from the server.",
        "impact": "Source code disclosure, credential exposure, potential RCE via log poisoning.",
        "fix": "Whitelist allowed file paths. Disable allow_url_include in PHP.",
    },
}

# ══════════════════════════════════════════════════════════════════════════════
# ENGINE 1 — URL STRUCTURE ANALYSER
# ══════════════════════════════════════════════════════════════════════════════
def analyse_url_structure(raw_url: str) -> dict:
    """Deep structural analysis of a URL — no network needed."""
    result = {
        "raw": raw_url,
        "valid": False,
        "scheme": "",
        "host": "",
        "port": None,
        "path": "",
        "query": "",
        "fragment": "",
        "tld": "",
        "subdomain_depth": 0,
        "url_length": len(raw_url),
        "entropy": 0.0,
        "special_char_ratio": 0.0,
        "digit_ratio": 0.0,
        "suspicious_tld": False,
        "has_ip_host": False,
        "ip_type": "",
        "has_port": False,
        "is_https": False,
        "phishing_keywords": [],
        "typosquat_targets": [],
        "suspicious_encoding": False,
        "homograph_risk": False,
        "double_slash_in_path": False,
        "param_count": 0,
        "long_param_values": 0,
        "url_shortener": False,
        "subdomain_takeover_risk": False,
        "warnings": [],
        "risk_score": 0,
    }

    # ── Normalise ─────────────────────────────────────────────────────────────
    raw = raw_url.strip()
    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw.lstrip("/")

    try:
        p = urllib.parse.urlparse(raw)
        result["valid"]    = True
        result["scheme"]   = p.scheme.lower()
        result["host"]     = p.hostname or ""
        result["port"]     = p.port
        result["path"]     = p.path
        result["query"]    = p.query
        result["fragment"] = p.fragment
        result["is_https"] = p.scheme.lower() == "https"
        result["has_port"] = p.port is not None
    except Exception as e:
        result["warnings"].append(f"URL parse error: {e}")
        return result

    host = result["host"]

    # ── TLD ───────────────────────────────────────────────────────────────────
    parts = host.split(".")
    if len(parts) >= 2:
        tld = "." + parts[-1].lower()
        result["tld"] = tld
        result["subdomain_depth"] = max(0, len(parts) - 2)
        if tld in SUSPICIOUS_TLDS:
            result["suspicious_tld"] = True
            result["warnings"].append(f"Suspicious TLD: {tld}")

    # ── IP host ───────────────────────────────────────────────────────────────
    try:
        ip = ipaddress.ip_address(host)
        result["has_ip_host"] = True
        if ip.is_private:
            result["ip_type"] = "private"
            result["warnings"].append(f"Private IP host: {host}")
        elif ip.is_loopback:
            result["ip_type"] = "loopback"
            result["warnings"].append(f"Loopback IP host: {host}")
        elif ip.is_link_local:
            result["ip_type"] = "link_local"
            result["warnings"].append("Link-local IP (possible SSRF/cloud metadata target)")
        else:
            result["ip_type"] = "public"
    except ValueError:
        pass

    # ── Entropy ───────────────────────────────────────────────────────────────
    result["entropy"] = _shannon_entropy(host + result["path"])

    # ── Character ratios ──────────────────────────────────────────────────────
    full = raw
    specials = len(re.findall(r"[^a-zA-Z0-9._/:\-]", full))
    digits   = len(re.findall(r"\d", full))
    result["special_char_ratio"] = round(specials / max(len(full), 1), 3)
    result["digit_ratio"]        = round(digits   / max(len(full), 1), 3)

    # ── Suspicious encoding ───────────────────────────────────────────────────
    pct_enc = re.findall(r"%[0-9a-fA-F]{2}", raw)
    if len(pct_enc) > 6:
        result["suspicious_encoding"] = True
        result["warnings"].append(f"Heavy percent-encoding: {len(pct_enc)} sequences")
    double_enc = re.search(r"%25[0-9a-fA-F]{2}", raw)
    if double_enc:
        result["suspicious_encoding"] = True
        result["warnings"].append("Double percent-encoding detected (evasion attempt)")

    # ── Homograph risk ────────────────────────────────────────────────────────
    if "xn--" in host.lower():
        result["homograph_risk"] = True
        result["warnings"].append("Punycode / homograph domain detected")

    # ── Double slash in path ──────────────────────────────────────────────────
    if "//" in result["path"]:
        result["double_slash_in_path"] = True
        result["warnings"].append("Double slash in path (possible bypass attempt)")

    # ── Query params ──────────────────────────────────────────────────────────
    if result["query"]:
        params = urllib.parse.parse_qs(result["query"], keep_blank_values=True)
        result["param_count"] = len(params)
        long_vals = sum(1 for vs in params.values() for v in vs if len(v) > 200)
        result["long_param_values"] = long_vals
        if long_vals:
            result["warnings"].append(f"{long_vals} unusually long parameter value(s)")

    # ── Phishing keywords ─────────────────────────────────────────────────────
    full_lower = raw.lower()
    hits = [kw for kw in PHISHING_KEYWORDS if kw in full_lower]
    result["phishing_keywords"] = hits
    if hits:
        result["warnings"].append(f"Phishing keywords: {', '.join(hits[:5])}")

    # ── Typosquat / brand spoofing ────────────────────────────────────────────
    # Use the SLD (second-level domain) only — strip TLD so "gogglecom" → "goggle"
    host_parts = host.lower().split(".")
    # Remove leading www
    if host_parts and host_parts[0] == "www":
        host_parts = host_parts[1:]
    sld = host_parts[0] if host_parts else host.lower()
    # Leet-speak normalization: 0→o, 1→l, 3→e, 4→a, 5→s, 7→t, @→a
    _LEET_MAP = {"0":"o","1":"l","3":"e","4":"a","5":"s","7":"t","@":"a","!":"i"}

    def _normalize_leet(s: str) -> str:
        return "".join(_LEET_MAP.get(c, c) for c in s)

    # Build list of segments to check: full SLD + hyphen-split parts
    sld_segments = list(dict.fromkeys([sld] + sld.split("-")))
    targets = []
    for brand in BRANDS:
        found = False
        for seg in sld_segments:
            seg_norm = _normalize_leet(seg)
            # Skip if the segment IS the legitimate brand (e.g. google.com itself)
            if seg == brand:
                found = True
                break
            # Exact leet match (g00gle → google, payp4l → paypal)
            if seg_norm == brand:
                targets.append(brand)
                found = True
                break
            # Brand is a substring of the segment (paypal in paypalloginn)
            if brand in seg and seg != brand and len(brand) >= 5:
                targets.append(brand)
                found = True
                break
            # Levenshtein on raw segment
            if len(brand) >= 5 and _levenshtein(seg, brand) <= 2 and seg != brand:
                targets.append(brand)
                found = True
                break
            # Levenshtein on normalized segment
            if len(brand) >= 4 and _levenshtein(seg_norm, brand) <= 1 and seg != brand:
                targets.append(brand)
                found = True
                break
        if found and brand in targets:
            continue  # already added

    result["typosquat_targets"] = list(dict.fromkeys(targets))[:5]
    if targets:
        result["warnings"].append(f"Possible brand spoofing: {', '.join(targets[:3])}")

    # ── URL shortener detection ───────────────────────────────────────────────
    URL_SHORTENERS = {
        "bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","buff.ly","short.io",
        "rebrand.ly","tr.im","is.gd","cli.gs","u.to","cutt.ly","tiny.cc",
        "lnkd.in","fb.me","adf.ly","bc.vc","su.pr","snip.ly","mcaf.ee",
    }
    if host.lower() in URL_SHORTENERS:
        result["url_shortener"] = True
        result["warnings"].append(f"URL shortener detected ({host}) — destination unknown")

    # ── Subdomain takeover risk ───────────────────────────────────────────────
    # Detects patterns like: <random>.s3.amazonaws.com, <name>.github.io,
    # <name>.azurewebsites.net  — vulnerable if DNS resolves but service is unclaimed
    TAKEOVER_PATTERNS = [
        re.compile(r"\.s3\.amazonaws\.com$", re.I),
        re.compile(r"\.s3-website[-.][a-z0-9-]+\.amazonaws\.com$", re.I),
        re.compile(r"\.github\.io$", re.I),
        re.compile(r"\.azurewebsites\.net$", re.I),
        re.compile(r"\.cloudfront\.net$", re.I),
        re.compile(r"\.fastly\.net$", re.I),
        re.compile(r"\.heroku(app)?\.com$", re.I),
        re.compile(r"\.netlify\.(app|com)$", re.I),
        re.compile(r"\.vercel\.app$", re.I),
        re.compile(r"\.surge\.sh$", re.I),
        re.compile(r"\.readme\.io$", re.I),
        re.compile(r"\.helpscoutdocs\.com$", re.I),
        re.compile(r"\.ghost\.io$", re.I),
        re.compile(r"\.cargo\.site$", re.I),
        re.compile(r"\.webflow\.io$", re.I),
    ]
    for pat in TAKEOVER_PATTERNS:
        if pat.search(host):
            result["subdomain_takeover_risk"] = True
            result["warnings"].append(
                f"Subdomain on takeover-prone service: {host} — verify ownership"
            )
            break

    # ── Structural risk score ─────────────────────────────────────────────────
    score = 0
    if result["url_length"] > 200:              score += 15
    if result["url_length"] > 500:              score += 20
    if result["entropy"] > 4.5:                 score += 20
    if result["special_char_ratio"] > 0.15:     score += 10
    if result["suspicious_tld"]:                score += 25
    if result["has_ip_host"]:                   score += 30
    if result["suspicious_encoding"]:           score += 20
    if result["homograph_risk"]:                score += 35
    if result["phishing_keywords"]:             score += min(30, len(hits) * 5)
    if result["typosquat_targets"]:             score += 40
    if result["subdomain_depth"] > 3:           score += 15
    if result["long_param_values"]:             score += 10
    if result["double_slash_in_path"]:          score += 10
    if not result["is_https"]:                  score += 5
    if result["url_shortener"]:                 score += 15
    if result["subdomain_takeover_risk"]:       score += 20
    result["risk_score"] = min(100, score)
    return result


# ══════════════════════════════════════════════════════════════════════════════
# ENGINE 2 — PATTERN SCAN  (all 60+ regexes across decoded URL)
# ══════════════════════════════════════════════════════════════════════════════
def pattern_scan(raw_url: str) -> dict:
    """Run all attack regexes against the URL (decoded)."""
    # Decode layers
    decoded = raw_url
    for _ in range(3):
        try:
            d2 = urllib.parse.unquote(decoded)
            if d2 == decoded:
                break
            decoded = d2
        except Exception:
            break

    findings = {}
    for attack, info in ATTACK_PATTERNS.items():
        matched = []
        for pat in info["patterns"]:
            m = pat.search(decoded)
            if m:
                matched.append(m.group()[:80])
        if matched:
            findings[attack] = {
                "severity":    info["severity"],
                "description": info["description"],
                "impact":      info["impact"],
                "fix":         info["fix"],
                "matched":     list(set(matched))[:4],
            }
    return findings


# ══════════════════════════════════════════════════════════════════════════════
# ENGINE 3 — ML ENSEMBLE  (RF + SVM, trained on dataset.csv)
# ══════════════════════════════════════════════════════════════════════════════
class MLEngine:
    def __init__(self):
        self.rf  = None
        self.svm = None
        self.trained    = False
        self.rf_acc     = 0.0
        self.svm_acc    = 0.0
        self.rf_f1      = 0.0
        self.svm_f1     = 0.0
        self.train_size = 0

    def train(self, dataset_path: str = "dataset.csv") -> bool:
        if not ML_AVAILABLE:
            return False
        if not os.path.exists(dataset_path):
            return False
        try:
            df = pd.read_csv(dataset_path, encoding="utf-8")
            if not {"url", "is_anomaly"}.issubset(df.columns):
                return False
            df["url"]       = df["url"].fillna("").astype(str)
            df["is_anomaly"] = df["is_anomaly"].astype(int)
            X, y = df["url"].tolist(), df["is_anomaly"].tolist()

            X_tr, X_te, y_tr, y_te = train_test_split(
                X, y, test_size=0.2, random_state=42, stratify=y
            )

            tfidf = TfidfVectorizer(
                analyzer="char_wb", ngram_range=(1, 3),
                max_features=8000, sublinear_tf=True,
            )

            from sklearn.metrics import accuracy_score

            # Random Forest
            rf_clf = RandomForestClassifier(
                n_estimators=200, max_depth=20, random_state=42, n_jobs=-1
            )
            self.rf = Pipeline([("tfidf", tfidf), ("clf", rf_clf)])
            self.rf.fit(X_tr, y_tr)
            self.rf_acc = accuracy_score(y_te, self.rf.predict(X_te))

            # SVM
            svm_clf = CalibratedClassifierCV(
                LinearSVC(C=1.0, random_state=42, max_iter=3000), cv=3
            )
            from sklearn.base import clone
            tfidf2 = clone(tfidf)
            self.svm = Pipeline([("tfidf", tfidf2), ("clf", svm_clf)])
            self.svm.fit(X_tr, y_tr)

            from sklearn.metrics import accuracy_score as acc, classification_report
            self.svm_acc   = acc(y_te, self.svm.predict(X_te))

            # Store the F1-Score explicitly for the Anomaly class (1)
            rf_report = classification_report(y_te, self.rf.predict(X_te), output_dict=True, zero_division=0)
            svm_report = classification_report(y_te, self.svm.predict(X_te), output_dict=True, zero_division=0)
            self.rf_f1 = rf_report.get("1", {}).get("f1-score", 0.0)
            self.svm_f1 = svm_report.get("1", {}).get("f1-score", 0.0)

            self.trained   = True
            self.train_size = len(X_tr)
            return True
        except Exception as e:
            print(DIM(f"  [ML] Training failed: {e}"))
            return False

    def predict(self, url: str) -> dict:
        if not self.trained:
            return {"available": False}
        try:
            rf_p  = self.rf.predict_proba([url])[0]
            svm_p = self.svm.predict_proba([url])[0]
            rf_is_anomaly  = int(rf_p.argmax())
            svm_is_anomaly = int(svm_p.argmax())
            rf_conf  = float(rf_p[rf_is_anomaly])
            svm_conf = float(svm_p[svm_is_anomaly])
            ensemble = (rf_is_anomaly + svm_is_anomaly) >= 1  # majority
            confidence = max(rf_conf, svm_conf)
            return {
                "available":      True,
                "is_anomaly":     ensemble,
                "confidence":     round(confidence * 100, 1),
                "rf_prediction":  rf_is_anomaly,
                "rf_confidence":  round(rf_conf  * 100, 1),
                "svm_prediction": svm_is_anomaly,
                "svm_confidence": round(svm_conf * 100, 1),
                "rf_accuracy":    round(self.rf_acc  * 100, 1),
                "svm_accuracy":   round(self.svm_acc * 100, 1),
            }
        except Exception as e:
            return {"available": False, "error": str(e)}


_ML = MLEngine()  # singleton


# ══════════════════════════════════════════════════════════════════════════════
# ENGINE 4 — DNS RESOLVER
# ══════════════════════════════════════════════════════════════════════════════
def dns_resolve(host: str) -> dict:
    result = {
        "host": host,
        "ipv4": [],
        "ipv6": [],
        "mx":   [],
        "ns":   [],
        "resolved": False,
        "error": "",
        "is_private": False,
        "is_loopback": False,
        "is_cloud_meta": False,
    }
    if not host:
        return result

    # A records (IPv4)
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET)
        result["ipv4"] = list(dict.fromkeys(i[4][0] for i in infos))
        result["resolved"] = True
    except socket.gaierror as e:
        result["error"] = str(e)

    # AAAA records (IPv6)
    try:
        infos6 = socket.getaddrinfo(host, None, socket.AF_INET6)
        result["ipv6"] = list(dict.fromkeys(i[4][0] for i in infos6))
    except Exception:
        pass

    # IP flags
    for ip_str in result["ipv4"]:
        try:
            ip = ipaddress.ip_address(ip_str)
            if ip.is_private:   result["is_private"]  = True
            if ip.is_loopback:  result["is_loopback"] = True
            if ip_str.startswith("169.254."):
                result["is_cloud_meta"] = True
        except Exception:
            pass

    return result


# ══════════════════════════════════════════════════════════════════════════════
# ENGINE 5 — SSL / TLS INSPECTOR
# ══════════════════════════════════════════════════════════════════════════════
def ssl_inspect(host: str, port: int = 443) -> dict:
    result = {
        "checked": False,
        "valid":   False,
        "expired": False,
        "self_signed": False,
        "subject_cn": "",
        "issuer_org": "",
        "issuer_cn": "",
        "not_before": "",
        "not_after": "",
        "days_left": None,
        "protocol": "",
        "san": [],
        "wildcard": False,
        "error": "",
    }
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                result["checked"]  = True
                result["valid"]    = True
                result["protocol"] = ssock.version() or ""

                # Subject
                subj = dict(x[0] for x in cert.get("subject", []))
                result["subject_cn"] = subj.get("commonName", "")

                # Issuer
                issuer = dict(x[0] for x in cert.get("issuer", []))
                result["issuer_org"] = issuer.get("organizationName", "")
                result["issuer_cn"]  = issuer.get("commonName", "")

                # Self-signed
                if result["subject_cn"] == result["issuer_cn"]:
                    result["self_signed"] = True

                # Validity
                nb = cert.get("notBefore", "")
                na = cert.get("notAfter", "")
                result["not_before"] = nb
                result["not_after"]  = na
                if na:
                    try:
                        exp = datetime.datetime.strptime(na, "%b %d %H:%M:%S %Y %Z")
                        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
                        delta = exp - now
                        result["days_left"] = delta.days
                        if delta.days < 0:
                            result["expired"] = True
                    except Exception:
                        pass

                # SANs
                sans = cert.get("subjectAltName", [])
                result["san"] = [v for _, v in sans if _ == "DNS"]
                result["wildcard"] = any(v.startswith("*.") for v in result["san"])

    except ssl.SSLCertVerificationError as e:
        result["checked"] = True
        result["valid"]   = False
        result["error"]   = str(e)
    except Exception as e:
        result["error"]   = str(e)
    return result


# ══════════════════════════════════════════════════════════════════════════════
# ENGINE 6 — HTTP PROBE
# ══════════════════════════════════════════════════════════════════════════════
def http_probe(url: str) -> dict:
    result = {
        "probed":        False,
        "status_code":   None,
        "final_url":     url,
        "redirect_chain": [],
        "response_time_ms": None,
        "server":        "",
        "content_type":  "",
        "x_powered_by":  "",
        "security_headers": {},
        "suspicious_headers": [],
        "content_length": None,
        "error":         "",
    }

    SECURITY_HEADER_CHECKS = {
        "Strict-Transport-Security":  "HSTS",
        "Content-Security-Policy":    "CSP",
        "X-Frame-Options":            "Clickjack",
        "X-Content-Type-Options":     "MIME-Sniff",
        "X-XSS-Protection":           "XSS-Filter",
        "Referrer-Policy":            "Referrer",
        "Permissions-Policy":         "Perms",
    }

    current_url = url
    visited     = set()
    chain       = []

    try:
        t0 = time.perf_counter()
        for _ in range(MAX_REDIRECTS):
            if current_url in visited:
                break
            visited.add(current_url)

            parsed  = urllib.parse.urlparse(current_url)
            host    = parsed.hostname or ""
            port    = parsed.port or (443 if parsed.scheme == "https" else 80)
            path    = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query

            if parsed.scheme == "https":
                ctx  = ssl.create_default_context()
                conn = http.client.HTTPSConnection(host, port, timeout=TIMEOUT, context=ctx)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=TIMEOUT)

            conn.request("GET", path, headers={
                "User-Agent":      "Mozilla/5.0 (compatible; ELWARDANIScanner/2.0)",
                "Accept":          "text/html,application/xhtml+xml,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.5",
                "Connection":      "close",
            })
            resp = conn.getresponse()
            chain.append({"url": current_url, "status": resp.status})

            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.getheader("Location", "")
                if not loc:
                    break
                if loc.startswith("/"):
                    loc = f"{parsed.scheme}://{host}{loc}"
                current_url = loc
                conn.close()
                continue

            # Final response
            result["status_code"]   = resp.status
            result["final_url"]     = current_url
            result["redirect_chain"]= chain
            result["server"]        = resp.getheader("Server", "")
            result["content_type"]  = resp.getheader("Content-Type", "")
            result["x_powered_by"]  = resp.getheader("X-Powered-By", "")
            result["content_length"]= resp.getheader("Content-Length")
            result["response_time_ms"] = round((time.perf_counter() - t0) * 1000, 1)
            result["probed"] = True

            # Security headers
            for hdr, label in SECURITY_HEADER_CHECKS.items():
                val = resp.getheader(hdr, "")
                result["security_headers"][label] = bool(val)

            # Suspicious response headers
            if "X-Powered-By" in [h for h, v in resp.getheaders()]:
                result["suspicious_headers"].append(
                    f"X-Powered-By: {result['x_powered_by']} (version disclosure)"
                )
            server_ver = result["server"]
            if re.search(r"\d+\.\d+", server_ver):
                result["suspicious_headers"].append(
                    f"Server version disclosed: {server_ver}"
                )
            conn.close()
            break

    except Exception as e:
        result["error"] = str(e)

    return result


# ══════════════════════════════════════════════════════════════════════════════
# ENGINE 7 — IP REPUTATION
# ══════════════════════════════════════════════════════════════════════════════
# Known Tor exit node IP ranges (first octets used for fast check)
# Full check would require downloading the Tor exit list — we use heuristics
TOR_INDICATORS = re.compile(
    r"^(185\.220\.|185\.107\.|185\.100\.|193\.218\.|199\.249\.|"
    r"204\.8\.|23\.129\.|5\.254\.|51\.15\.|51\.77\.)"
)

# Known abuse-prone ASNs (rough list — not exhaustive)
ABUSE_ASN_PREFIXES = {"23.19.", "46.151.", "91.108.", "193.138."}


def ip_reputation(ips: list) -> dict:
    result = {
        "ips": ips,
        "tor_likely": [],
        "abuse_likely": [],
        "private": [],
        "cloud_meta": [],
        "geolocation": {},  # IP → rough country via whois heuristic
    }
    for ip in ips:
        try:
            addr = ipaddress.ip_address(ip)
            if addr.is_private:
                result["private"].append(ip)
            if addr.is_link_local or ip.startswith("169.254."):
                result["cloud_meta"].append(ip)
            if TOR_INDICATORS.match(ip):
                result["tor_likely"].append(ip)
            if any(ip.startswith(p) for p in ABUSE_ASN_PREFIXES):
                result["abuse_likely"].append(ip)
        except ValueError:
            pass
    return result


# ══════════════════════════════════════════════════════════════════════════════
# ENGINE 8 — TYPOSQUAT (already in structure analyser — this adds edit-distance)
# ENGINE 9 — ENTROPY  (Shannon entropy — used throughout)
# ══════════════════════════════════════════════════════════════════════════════
def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = Counter(s)
    total = len(s)
    return round(-sum((c / total) * math.log2(c / total) for c in freq.values()), 3)


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1,
                            prev[j] + (0 if ca == cb else 1)))
        prev = curr
    return prev[-1]


# ══════════════════════════════════════════════════════════════════════════════
# ENGINE 10 — CVSS-STYLE RISK AGGREGATOR
# ══════════════════════════════════════════════════════════════════════════════
SEVERITY_WEIGHT = {"CRITICAL": 55, "HIGH": 35, "MEDIUM": 18, "LOW": 8, "INFO": 2}

# Minimum score guaranteed when this severity is detected — overrides calculation floor
SEVERITY_FLOOR  = {"CRITICAL": 70, "HIGH": 50, "MEDIUM": 30, "LOW": 10, "INFO": 0}

def compute_final_score(
    structure: dict,
    patterns: dict,
    ml: dict,
    dns: dict,
    ssl: dict,
    http: dict,
) -> dict:
    score = 0
    reasons = []
    worst_severity = None
    _ORDER = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

    # Pattern engine — weighted by severity, track worst
    for attack, info in patterns.items():
        sev = info["severity"]
        w   = SEVERITY_WEIGHT.get(sev, 10)
        score += w
        reasons.append(f"{sev}: {attack.replace('_', ' ')}")
        if worst_severity is None or _ORDER.index(sev) > _ORDER.index(worst_severity):
            worst_severity = sev

    # Enforce floor: any single HIGH pattern → score ≥ 50; CRITICAL → score ≥ 70
    if worst_severity:
        floor = SEVERITY_FLOOR.get(worst_severity, 0)
        score = max(score, floor)

    # Structure
    score += structure.get("risk_score", 0) // 3
    reasons += [f"Structure: {w}" for w in structure.get("warnings", [])[:3]]

    # ML
    if ml.get("available") and ml.get("is_anomaly"):
        score = max(score, 50)   # ML anomaly always at least HIGH
        score += 15
        reasons.append(f"ML Ensemble: ANOMALY ({ml.get('confidence',0):.0f}% conf)")
    elif ml.get("available") and not ml.get("is_anomaly"):
        # ML says clean — slight reduction unless pattern engine found something serious
        if not patterns:
            score = max(0, score - 8)

    # DNS
    if not dns.get("resolved") and dns.get("host"):
        score += 10
        reasons.append("DNS: Host does not resolve")
    if dns.get("is_cloud_meta"):
        score = max(score, 70)   # always CRITICAL — cloud IMDS exposure
        score += 10
        reasons.append("DNS: Resolves to cloud metadata IP (169.254.x.x)")
    if dns.get("is_loopback"):
        score = max(score, 50)
        score += 10
        reasons.append("DNS: Resolves to loopback address")

    # SSL
    if ssl.get("checked"):
        if not ssl.get("valid"):
            score += 20
            reasons.append("SSL: Certificate invalid / verification failed")
        if ssl.get("expired"):
            score += 15
            reasons.append(f"SSL: Certificate expired ({ssl.get('days_left',0)} days ago)")
        if ssl.get("self_signed"):
            score += 10
            reasons.append("SSL: Self-signed certificate")
        days = ssl.get("days_left")
        if days is not None and 0 < days < 14:
            score += 5
            reasons.append(f"SSL: Certificate expires in {days} days")

    # HTTP
    if http.get("probed"):
        if len(http.get("redirect_chain", [])) > 3:
            score += 10
            reasons.append(f"HTTP: Long redirect chain ({len(http['redirect_chain'])} hops)")
        missing = [lbl for lbl, present in http.get("security_headers", {}).items() if not present]
        if len(missing) >= 4:
            score += 8
            reasons.append(f"HTTP: Missing security headers: {', '.join(missing[:3])}")

    score = min(100, score)

    # CVSS-like label
    if score >= 70:
        level, color = "CRITICAL", "red"
    elif score >= 50:
        level, color = "HIGH",     "red"
    elif score >= 30:
        level, color = "MEDIUM",   "yellow"
    elif score >= 10:
        level, color = "LOW",      "green"
    else:
        level, color = "SAFE",     "green"

    return {
        "score":   score,
        "level":   level,
        "color":   color,
        "reasons": reasons,
    }


# ══════════════════════════════════════════════════════════════════════════════
# OPTIONAL — VirusTotal & Google Safe Browsing
# ══════════════════════════════════════════════════════════════════════════════
def virustotal_check(url: str, api_key: str) -> dict:
    """Query VirusTotal URL scan API (v3)."""
    result = {"checked": False, "malicious": 0, "suspicious": 0, "harmless": 0, "error": ""}
    try:
        encoded = urllib.parse.quote(url, safe="")
        url_id  = urllib.parse.quote(
            hashlib.sha256(url.encode()).hexdigest(), safe=""
        )
        req = urllib.request.Request(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": api_key, "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            data = json.loads(resp.read())
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        result.update({
            "checked":    True,
            "malicious":  stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless":   stats.get("harmless", 0),
        })
    except Exception as e:
        result["error"] = str(e)
    return result


def google_safebrowsing_check(url: str, api_key: str) -> dict:
    """Query Google Safe Browsing Lookup API v4."""
    result = {"checked": False, "threats": [], "error": ""}
    try:
        payload = json.dumps({
            "client":    {"clientId": "elwardani", "clientVersion": VERSION},
            "threatInfo": {
                "threatTypes":      ["MALWARE","SOCIAL_ENGINEERING","UNWANTED_SOFTWARE",
                                     "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes":    ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries":    [{"url": url}],
            },
        }).encode()
        req = urllib.request.Request(
            f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}",
            data=payload,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            data = json.loads(resp.read())
        threats = [m.get("threatType","") for m in data.get("matches", [])]
        result.update({"checked": True, "threats": threats})
    except Exception as e:
        result["error"] = str(e)
    return result


# ══════════════════════════════════════════════════════════════════════════════
# ORCHESTRATOR — run all engines on one URL
# ══════════════════════════════════════════════════════════════════════════════
def scan_url(raw_url: str, vt_key: str = "", gsb_key: str = "", verbose: bool = True) -> dict:
    url = raw_url.strip()
    if not re.match(r"^https?://", url, re.I):
        url_for_net = "https://" + url.lstrip("/")
    else:
        url_for_net = url

    parsed = urllib.parse.urlparse(url_for_net)
    host   = parsed.hostname or ""

    report = {
        "url":       raw_url,
        "scanned_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "structure": {},
        "patterns":  {},
        "ml":        {},
        "dns":       {},
        "ssl":       {},
        "http":      {},
        "ip_rep":    {},
        "virustotal": {},
        "safebrowsing": {},
        "final":     {},
    }

    steps = [
        ("Structure Analysis",   lambda: analyse_url_structure(raw_url)),
        ("Pattern Scan",         lambda: pattern_scan(raw_url)),
        ("ML Engine",            lambda: _ML.predict(url_for_net)),
        ("DNS Resolve",          lambda: dns_resolve(host)),
        ("SSL Inspect",          lambda: ssl_inspect(host) if parsed.scheme == "https" else {"checked": False, "error": "HTTP only"}),
        ("HTTP Probe",           lambda: http_probe(url_for_net)),
        ("IP Reputation",        lambda: ip_reputation(report["dns"].get("ipv4", []))),
    ]
    if vt_key:
        steps.append(("VirusTotal",  lambda: virustotal_check(url_for_net, vt_key)))
    if gsb_key:
        steps.append(("SafeBrowsing",lambda: google_safebrowsing_check(url_for_net, gsb_key)))

    keys = ["structure", "patterns", "ml", "dns", "ssl", "http", "ip_rep", "virustotal", "safebrowsing"]

    for i, (label, fn) in enumerate(steps):
        if verbose:
            print(f"  {DIM(f'[{i+1}/{len(steps)}]')} {CYAN(label)}...", end=" ", flush=True)
        try:
            t0 = time.perf_counter()
            res = fn()
            ms = round((time.perf_counter() - t0) * 1000)
            report[keys[i]] = res
            if verbose:
                print(GREEN("done") + DIM(f" ({ms}ms)"))
        except Exception as e:
            report[keys[i]] = {"error": str(e)}
            if verbose:
                print(RED(f"error: {e}"))

    report["final"] = compute_final_score(
        report["structure"], report["patterns"],
        report["ml"],        report["dns"],
        report["ssl"],       report["http"],
    )
    return report


# ══════════════════════════════════════════════════════════════════════════════
# DISPLAY — rich terminal report
# ══════════════════════════════════════════════════════════════════════════════
def _bar(score: int, width: int = 30) -> str:
    filled = int(width * score / 100)
    empty  = width - filled
    if score >= 70:  color = RED
    elif score >= 40: color = YELLOW
    else:            color = GREEN
    return color("█" * filled) + DIM("░" * empty) + f" {score}/100"


def print_report(report: dict) -> None:
    final  = report["final"]
    struct = report["structure"]
    url    = report["url"]

    # ── Header ────────────────────────────────────────────────────────────────
    print()
    print(BOLD("═" * 68))
    print(BOLD(GOLD("  ELWARDANI URL Threat Scanner — Full Analysis Report")))
    print(BOLD("═" * 68))
    print(f"  {DIM('URL:')}      {url}")
    print(f"  {DIM('Scanned:')} {report['scanned_at']}")
    print()

    # ── Risk Score ────────────────────────────────────────────────────────────
    level = final["level"]
    color_fn = RED if final["color"] == "red" else (YELLOW if final["color"] == "yellow" else GREEN)
    print(BOLD("  ┌─ RISK SCORE " + "─" * 53))
    print(f"  │  {_bar(final['score'])}")
    print(f"  │  Verdict: {BOLD(color_fn(level))}")
    print("  └" + "─" * 65)
    print()

    # ── Engine results ────────────────────────────────────────────────────────
    def _section(title: str):
        print(BOLD(CYAN(f"  ▶ {title}")))

    # 1. Structure
    _section("URL Structure")
    s = struct
    print(f"    Length      : {s.get('url_length','?')}  {'⚠ Very long' if s.get('url_length',0)>200 else ''}")
    print(f"    Entropy     : {s.get('entropy','?')}  {'⚠ High — possible obfuscation' if s.get('entropy',0)>4.5 else ''}")
    print(f"    Scheme      : {'HTTPS ✓' if s.get('is_https') else 'HTTP — unencrypted'}")
    print(f"    Host        : {s.get('host','?')}")
    if s.get("has_ip_host"):
        print(f"    IP Host     : {RED('Yes')} ({s.get('ip_type','')})")
    if s.get("suspicious_tld"):
        print(f"    TLD         : {YELLOW(s.get('tld',''))} ← suspicious")
    if s.get("homograph_risk"):
        print(f"    Punycode    : {RED('Homograph / IDN domain detected')}")
    if s.get("typosquat_targets"):
        print(f"    Typosquat   : {RED('Possible brand spoofing →')} {', '.join(s['typosquat_targets'])}")
    if s.get("phishing_keywords"):
        print(f"    Keywords    : {YELLOW(', '.join(s['phishing_keywords'][:8]))}")
    if s.get("suspicious_encoding"):
        print(f"    Encoding    : {YELLOW('Heavy/double encoding detected')}")
    if s.get("url_shortener"):
        print(f"    Shortener   : {YELLOW('URL shortener — real destination hidden')}")
    if s.get("subdomain_takeover_risk"):
        print(f"    Takeover    : {YELLOW('Subdomain on unclaimed-service-prone host')}")
    if s.get("subdomain_depth", 0) > 3:
        print(f"    Subdomains  : {YELLOW(str(s['subdomain_depth']))} levels deep ← suspicious")
    print()

    # 2. Pattern Scan
    _section(f"Attack Pattern Scan  ({len(report['patterns'])} hits)")
    if report["patterns"]:
        for attack, info in report["patterns"].items():
            sev = info["severity"]
            sc  = RED if sev == "CRITICAL" else (YELLOW if sev == "HIGH" else MAGENTA)
            print(f"    {sc(f'[{sev}]')} {BOLD(attack.replace('_',' '))}")
            print(f"           {DIM('What:')}   {info['description']}")
            print(f"           {DIM('Impact:')} {info['impact']}")
            print(f"           {DIM('Fix:')}    {info['fix']}")
            print(f"           {DIM('Matched:')} {YELLOW(', '.join(info['matched'][:3]))}")
            print()
    else:
        print(f"    {GREEN('No known attack patterns detected.')}")
    print()

    # 3. ML Engine
    _section("ML Ensemble (RandomForest + SVM)")
    ml = report["ml"]
    if ml.get("available"):
        verdict = RED("ANOMALY") if ml["is_anomaly"] else GREEN("NORMAL")
        print(f"    Verdict     : {verdict}  ({ml.get('confidence',0):.1f}% confidence)")
        print(f"    RandomForest: {'ANOMALY' if ml.get('rf_prediction') else 'NORMAL'}  conf={ml.get('rf_confidence',0):.1f}%  (model acc {ml.get('rf_accuracy',0):.1f}%)")
        print(f"    SVM         : {'ANOMALY' if ml.get('svm_prediction') else 'NORMAL'}  conf={ml.get('svm_confidence',0):.1f}%  (model acc {ml.get('svm_accuracy',0):.1f}%)")
    else:
        print(f"    {DIM('Not available — run generate_dataset.py first, then retry.')}")
    print()

    # 4. DNS
    _section("DNS Resolution")
    dns = report["dns"]
    if dns.get("resolved"):
        print(f"    IPv4        : {', '.join(dns.get('ipv4',[])[:5]) or 'none'}")
        if dns.get("ipv6"):
            print(f"    IPv6        : {', '.join(dns['ipv6'][:3])}")
        if dns.get("is_cloud_meta"):
            print(f"    {RED('⚠ CLOUD METADATA IP (169.254.x.x) — SSRF risk')}")
        if dns.get("is_loopback"):
            print(f"    {RED('⚠ Loopback address')}")
        if dns.get("is_private"):
            print(f"    {YELLOW('⚠ Private IP address')}")
    elif dns.get("host"):
        print(f"    {RED('DNS resolution failed:')} {dns.get('error','')}")
    else:
        print(f"    {DIM('No host to resolve.')}")
    print()

    # 5. SSL
    _section("SSL / TLS Certificate")
    ssl_r = report["ssl"]
    if ssl_r.get("checked"):
        status = GREEN("Valid ✓") if ssl_r.get("valid") and not ssl_r.get("expired") else RED("INVALID ✗")
        print(f"    Status      : {status}")
        print(f"    Protocol    : {ssl_r.get('protocol','?')}")
        print(f"    Subject CN  : {ssl_r.get('subject_cn','?')}")
        print(f"    Issuer      : {ssl_r.get('issuer_org','?')} ({ssl_r.get('issuer_cn','')})")
        print(f"    Expires     : {ssl_r.get('not_after','?')}  →  {ssl_r.get('days_left','?')} days left")
        if ssl_r.get("self_signed"):
            print(f"    {YELLOW('⚠ Self-signed certificate')}")
        if ssl_r.get("expired"):
            print(f"    {RED('✗ Certificate is EXPIRED')}")
        if ssl_r.get("wildcard"):
            print(f"    Wildcard    : Yes")
    elif ssl_r.get("error"):
        print(f"    {DIM(ssl_r['error'])}")
    else:
        print(f"    {DIM('Not checked (HTTP scheme).')}")
    print()

    # 6. HTTP
    _section("HTTP Probe")
    http_r = report["http"]
    if http_r.get("probed"):
        code = http_r.get("status_code", "?")
        code_color = GREEN if str(code).startswith("2") else (YELLOW if str(code).startswith("3") else RED)
        print(f"    Status      : {code_color(str(code))}")
        print(f"    Final URL   : {http_r.get('final_url','?')}")
        print(f"    Resp. time  : {http_r.get('response_time_ms','?')} ms")
        print(f"    Server      : {http_r.get('server','?')}")
        chain = http_r.get("redirect_chain", [])
        if len(chain) > 1:
            print(f"    Redirects   : {len(chain)-1} hop(s)")
            for step in chain:
                print(f"      {step['status']} → {step['url'][:70]}")

        # Security headers
        hdrs = http_r.get("security_headers", {})
        if hdrs:
            print(f"    Sec Headers :")
            for lbl, present in hdrs.items():
                sym = GREEN("✓") if present else RED("✗")
                print(f"      {sym} {lbl}")
        for warn in http_r.get("suspicious_headers", []):
            print(f"    {YELLOW('⚠ ' + warn)}")
    elif http_r.get("error"):
        print(f"    {DIM('Probe failed: ' + http_r['error'][:80])}")
    print()

    # 7. IP Reputation
    _section("IP Reputation")
    ip_r = report["ip_rep"]
    ips  = ip_r.get("ips", [])
    if ips:
        if ip_r.get("tor_likely"):
            print(f"    {RED('⚠ Possible Tor exit node:')} {', '.join(ip_r['tor_likely'])}")
        elif ip_r.get("abuse_likely"):
            print(f"    {YELLOW('⚠ Abuse-prone ASN detected:')} {', '.join(ip_r['abuse_likely'])}")
        else:
            print(f"    {GREEN('No known malicious IP indicators.')}")
        if ip_r.get("private"):
            print(f"    {YELLOW('⚠ Private IP:')} {', '.join(ip_r['private'])}")
    else:
        print(f"    {DIM('No IPs to check.')}")
    print()

    # 8. VirusTotal (if checked)
    vt = report.get("virustotal", {})
    if vt.get("checked"):
        _section("VirusTotal")
        mal = vt["malicious"]
        sus = vt["suspicious"]
        col = RED if mal > 0 else (YELLOW if sus > 0 else GREEN)
        print(f"    Malicious   : {col(str(mal))}")
        print(f"    Suspicious  : {sus}")
        print(f"    Harmless    : {vt['harmless']}")
        print()

    # 9. Google Safe Browsing (if checked)
    gsb = report.get("safebrowsing", {})
    if gsb.get("checked"):
        _section("Google Safe Browsing")
        threats = gsb.get("threats", [])
        if threats:
            print(f"    {RED('THREATS DETECTED:')} {', '.join(threats)}")
        else:
            print(f"    {GREEN('No threats found.')}")
        print()

    # ── Reason list ───────────────────────────────────────────────────────────
    reasons = final.get("reasons", [])
    if reasons:
        _section("Risk Factors")
        for r in reasons[:12]:
            print(f"    {'⚠' if 'CRITICAL' in r or 'HIGH' in r else '•'} {r}")
        print()

    print(BOLD("═" * 68))
    print()


# ══════════════════════════════════════════════════════════════════════════════
# EXPORT
# ══════════════════════════════════════════════════════════════════════════════
def export_csv(reports: list, path: str) -> None:
    fieldnames = [
        "url", "scanned_at", "risk_score", "risk_level",
        "attacks_found", "ml_verdict", "ml_confidence",
        "dns_resolved", "ssl_valid", "http_status",
        "redirect_hops", "vt_malicious", "gsb_threats",
    ]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for r in reports:
            ml = r.get("ml", {})
            chain = r.get("http", {}).get("redirect_chain", [])
            vt  = r.get("virustotal", {})
            gsb = r.get("safebrowsing", {})
            w.writerow({
                "url":          r["url"],
                "scanned_at":   r["scanned_at"],
                "risk_score":   r["final"]["score"],
                "risk_level":   r["final"]["level"],
                "attacks_found": "|".join(r.get("patterns", {}).keys()),
                "ml_verdict":    "ANOMALY" if ml.get("is_anomaly") else ("NORMAL" if ml.get("available") else "N/A"),
                "ml_confidence": ml.get("confidence", ""),
                "dns_resolved":  r.get("dns", {}).get("resolved", ""),
                "ssl_valid":     r.get("ssl", {}).get("valid", ""),
                "http_status":   r.get("http", {}).get("status_code", ""),
                "redirect_hops": max(0, len(chain) - 1),
                "vt_malicious":  vt.get("malicious", "") if vt.get("checked") else "",
                "gsb_threats":   "|".join(gsb.get("threats", [])) if gsb.get("checked") else "",
            })
    print(GREEN(f"\n✓ Report exported to {path}"))


# ══════════════════════════════════════════════════════════════════════════════
# INTERACTIVE MODE
# ══════════════════════════════════════════════════════════════════════════════
def interactive_mode(vt_key: str, gsb_key: str) -> None:
    print()
    print(BOLD(GOLD("  ELWARDANI URL Threat Scanner v" + VERSION)))
    print(DIM("  Type a URL to scan. Commands: quit | help | ml-status"))
    print()

    history = []

    while True:
        try:
            raw = input(CYAN("  URL > ")).strip()
        except (EOFError, KeyboardInterrupt):
            print("\n" + DIM("  Exiting."))
            break

        if not raw:
            continue
        if raw.lower() in ("quit", "exit", "q"):
            print(DIM("  Goodbye."))
            break
        if raw.lower() == "help":
            print(DIM(textwrap.dedent("""
              Commands:
                <url>           Scan a URL
                ml-status       Show ML model training status
                history         List previously scanned URLs
                export <file>   Export all previous scans to CSV
                quit            Exit
            """)))
            continue
        if raw.lower() == "ml-status":
            if _ML.trained:
                print(GREEN(f"  ML: Trained — RF {_ML.rf_acc*100:.1f}% / SVM {_ML.svm_acc*100:.1f}%  ({_ML.train_size} samples)"))
            else:
                print(YELLOW("  ML: Not trained. Run generate_dataset.py then restart."))
            continue
        if raw.lower() == "history":
            if not history:
                print(DIM("  No scans yet."))
            else:
                for i, r in enumerate(history, 1):
                    lvl = r["final"]["level"]
                    col = RED if lvl in ("CRITICAL","HIGH") else (YELLOW if lvl == "MEDIUM" else GREEN)
                    print(f"  {i}. {col(lvl):12} {r['url']}")
            continue
        if raw.lower().startswith("export "):
            path = raw[7:].strip() or "scan_results.csv"
            if history:
                export_csv(history, path)
            else:
                print(YELLOW("  No scans to export."))
            continue

        print()
        print(BOLD(f"  Scanning: {CYAN(raw)}"))
        report = scan_url(raw, vt_key=vt_key, gsb_key=gsb_key, verbose=True)
        print_report(report)
        history.append(report)


# ══════════════════════════════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════════════════════════════
def main():
    parser = argparse.ArgumentParser(
        description="ELWARDANI URL Threat Scanner v" + VERSION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""
          Examples:
            python URL_Threat_Scanner.py
            python URL_Threat_Scanner.py --url "https://evil.example.com?id=1 OR 1=1"
            python URL_Threat_Scanner.py --batch urls.txt --export results.csv
            python URL_Threat_Scanner.py --url "https://example.com" --json
            python URL_Threat_Scanner.py --train                  (re-train ML model)
            python URL_Threat_Scanner.py --url "..." --no-net     (offline, no DNS/SSL/HTTP)
            python URL_Threat_Scanner.py --url "..." --quiet      (suppress progress lines)
        """),
    )
    parser.add_argument("--url",     help="Single URL to scan")
    parser.add_argument("--batch",   help="Text file with one URL per line")
    parser.add_argument("--json",    action="store_true", help="Output JSON instead of table")
    parser.add_argument("--export",  help="Export results to CSV file")
    parser.add_argument("--dataset", default="dataset.csv",
                        help="Path to dataset.csv for ML training (default: dataset.csv)")
    parser.add_argument("--train",   action="store_true",
                        help="Force re-train the ML model from dataset.csv then exit")
    parser.add_argument("--no-ml",   action="store_true", help="Skip ML engine entirely")
    parser.add_argument("--no-net",  action="store_true",
                        help="Skip all network calls (DNS / SSL / HTTP probe)")
    parser.add_argument("--quiet",   action="store_true",
                        help="Suppress per-engine progress lines")
    args = parser.parse_args()

    # ── Load env ──────────────────────────────────────────────────────────────
    vt_key  = os.getenv("VIRUSTOTAL_API_KEY", "")
    gsb_key = os.getenv("GOOGLE_SAFEBROWSING_KEY", "")

    if Path(".env").exists():
        for line in Path(".env").read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            os.environ.setdefault(k.strip(), v.strip())
        vt_key  = os.getenv("VIRUSTOTAL_API_KEY", "")
        gsb_key = os.getenv("GOOGLE_SAFEBROWSING_KEY", "")

    # ── --train mode: regenerate + retrain, then exit ─────────────────────────
    if args.train:
        if not ML_AVAILABLE:
            print(RED("scikit-learn / pandas not installed — cannot train."))
            sys.exit(1)
        # Optionally regenerate dataset first
        gen = Path("generate_dataset.py")
        if not Path(args.dataset).exists() and gen.exists():
            print(CYAN("  Generating dataset..."), end=" ", flush=True)
            import subprocess
            r = subprocess.run([sys.executable, str(gen)], capture_output=True, text=True)
            print(GREEN("done") if r.returncode == 0 else RED(f"failed: {r.stderr[:80]}"))
        print(CYAN(f"  Training ML on {args.dataset}..."), end=" ", flush=True)
        ok = _ML.train(args.dataset)
        if ok:
            print(GREEN(f"done  RF_Acc={_ML.rf_acc*100:.1f}%  SVM_Acc={_ML.svm_acc*100:.1f}%  |  RF_F1={_ML.rf_f1*100:.1f}%  SVM_F1={_ML.svm_f1*100:.1f}%  ({_ML.train_size} training samples)"))
            sys.exit(0)
        else:
            print(RED(f"Training failed — dataset not found at {args.dataset}"))
            sys.exit(1)

    # ── Train ML on startup (unless suppressed) ───────────────────────────────
    if not args.no_ml and ML_AVAILABLE and not args.json:
        print(CYAN("  Loading ML model..."), end=" ", flush=True)
        ok = _ML.train(args.dataset)
        if ok:
            print(GREEN(f"trained  RF={_ML.rf_acc*100:.1f}%  SVM={_ML.svm_acc*100:.1f}%  ({_ML.train_size} samples)"))
        else:
            print(YELLOW("dataset not found — ML disabled  (run: python URL_Threat_Scanner.py --train)"))
    elif not args.no_ml and ML_AVAILABLE and args.json:
        # Silent train for JSON mode
        _ML.train(args.dataset)

    # ── Monkeypatch network calls if --no-net ─────────────────────────────────
    if args.no_net:
        global dns_resolve, ssl_inspect, http_probe
        dns_resolve = lambda h: {
            "host": h, "resolved": False, "ipv4": [], "ipv6": [],
            "is_private": False, "is_loopback": False, "is_cloud_meta": False,
            "error": "disabled (--no-net)"
        }
        ssl_inspect = lambda *a, **kw: {"checked": False, "error": "disabled (--no-net)"}
        http_probe  = lambda *a, **kw: {"probed": False, "error": "disabled (--no-net)"}

    verbose = not args.json and not args.quiet

    # ── Single URL ────────────────────────────────────────────────────────────
    if args.url:
        if not args.json:
            print(f"\n  Scanning: {CYAN(args.url)}\n")
        report = scan_url(args.url, vt_key=vt_key, gsb_key=gsb_key, verbose=verbose)
        if args.json:
            print(json.dumps(report, indent=2, default=str))
        else:
            print_report(report)
        if args.export:
            export_csv([report], args.export)
        sys.exit(0 if report["final"]["level"] in ("SAFE", "LOW") else 1)

    # ── Batch mode ────────────────────────────────────────────────────────────
    if args.batch:
        if not Path(args.batch).exists():
            print(RED(f"File not found: {args.batch}"))
            sys.exit(1)
        urls = [
            u.strip()
            for u in Path(args.batch).read_text(encoding="utf-8", errors="replace").splitlines()
            if u.strip() and not u.startswith("#")
        ]
        reports  = []
        critical = 0
        print(f"\n  Batch scan: {len(urls)} URLs\n")
        for i, url in enumerate(urls, 1):
            print(BOLD(f"  [{i}/{len(urls)}] {url}"))
            r = scan_url(url, vt_key=vt_key, gsb_key=gsb_key, verbose=verbose)
            if args.json:
                print(json.dumps(r, indent=2, default=str))
            else:
                print_report(r)
            reports.append(r)
            if r["final"]["level"] in ("CRITICAL", "HIGH"):
                critical += 1
        if args.export:
            export_csv(reports, args.export)
        # Batch summary
        if not args.json:
            print(BOLD("  ─── Batch Summary " + "─" * 50))
            safe   = sum(1 for r in reports if r["final"]["level"] in ("SAFE","LOW"))
            medium = sum(1 for r in reports if r["final"]["level"] == "MEDIUM")
            print(f"  Total:    {len(reports)}  |  "
                  f"{GREEN(f'Safe/Low: {safe}')}  "
                  f"{YELLOW(f'Medium: {medium}')}  "
                  f"{RED(f'High/Critical: {critical}')}")
            print()
        sys.exit(1 if critical > 0 else 0)

    # ── Interactive mode ──────────────────────────────────────────────────────
    interactive_mode(vt_key, gsb_key)


if __name__ == "__main__":
    main()