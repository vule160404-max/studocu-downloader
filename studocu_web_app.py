import asyncio
import base64
import hashlib
import hmac
import io
import json
import logging
import os
import re
import secrets
import smtplib
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import asynccontextmanager
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import uvicorn
from docx import Document
from docx.shared import Inches, Pt
from fastapi import FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, HTMLResponse
from playwright.async_api import Browser, BrowserContext, async_playwright
from pydantic import BaseModel

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("studocu-web")

BASE_DIR = Path(__file__).resolve().parent
COOKIES_POOL_DIR = BASE_DIR / "cookie_pool"
CACHE_DIR = BASE_DIR / "pdf_cache"
DATA_DIR = BASE_DIR / "data"
persistent_cookie_dir = DATA_DIR / "cookie_pool"
DEFAULT_COOKIES_FILE = BASE_DIR / "cookies.json"
DB_PATH = DATA_DIR / "studocu_vault.db"
SECRET_KEY_FILE = DATA_DIR / ".secret_key"
GAS_TEMPLATE_FILE = BASE_DIR / "google_apps_script_cake.gs"

COOKIES_POOL_DIR.mkdir(parents=True, exist_ok=True)
CACHE_DIR.mkdir(parents=True, exist_ok=True)
DATA_DIR.mkdir(parents=True, exist_ok=True)
persistent_cookie_dir.mkdir(parents=True, exist_ok=True)

MAX_CONCURRENT_JOBS = int(os.environ.get("STUDOCU_MAX_CONCURRENCY", "2"))
CACHE_TTL_SECONDS = int(os.environ.get("STUDOCU_CACHE_TTL", str(24 * 3600)))

# Giới hạn số tiền nạp hợp lệ cho mỗi giao dịch (1.000đ -> 50.000.000đ) để chống lỗi số học
MIN_TOPUP_VND = 1_000
MAX_TOPUP_VND = 50_000_000


def get_or_create_master_secret() -> str:
    env_secret = os.environ.get("STUDOCU_MASTER_SECRET", "").strip()
    if env_secret:
        return env_secret
    if SECRET_KEY_FILE.exists():
        saved = SECRET_KEY_FILE.read_text(encoding="utf-8").strip()
        if len(saved) >= 32:
            return saved
    generated = secrets.token_hex(32)
    SECRET_KEY_FILE.write_text(generated, encoding="utf-8")
    return generated


MASTER_SECRET = get_or_create_master_secret()
SESSION_COOKIE_NAME = "sdu_vault_session"
SESSION_TTL_SECONDS = 7 * 24 * 3600  # 7 ngày
RESET_TOKEN_TTL_SECONDS = 30 * 60    # 30 phút

_RATE_LIMIT_STORE: dict[str, list[float]] = {}


def get_client_ip(request: Request) -> str:
    """Lấy đúng địa chỉ IP thật của người dùng khi chạy qua đám mây (Railway / Cloudflare)."""
    xff = request.headers.get("x-forwarded-for", "").strip()
    if xff:
        return xff.split(",")[0].strip()
    cf_ip = request.headers.get("cf-connecting-ip", "").strip()
    if cf_ip:
        return cf_ip
    return request.client.host if request.client else "unknown"


def get_public_base_url(request: Request) -> str:
    """Đảm bảo đường dẫn gửi trong email luôn dùng giao thức bảo mật https:// khi chạy trên mạng."""
    proto = request.headers.get("x-forwarded-proto", "").strip() or request.url.scheme
    host = request.headers.get("x-forwarded-host", "").strip() or request.headers.get("host", "").strip()
    if host:
        scheme = "https" if ("railway.app" in host or "onrender.com" in host or proto == "https") else proto
        return f"{scheme}://{host}"
    return str(request.base_url).rstrip("/")


def check_rate_limit(bucket_key: str, max_requests: int, window_seconds: int) -> None:
    now = time.time()
    if len(_RATE_LIMIT_STORE) > 5000:
        _RATE_LIMIT_STORE.clear()
    timestamps = _RATE_LIMIT_STORE.get(bucket_key, [])
    timestamps = [ts for ts in timestamps if now - ts < window_seconds]
    if len(timestamps) >= max_requests:
        raise HTTPException(
            status_code=429,
            detail=f"Bạn thao tác quá nhanh. Vui lòng đợi {window_seconds} giây rồi thử lại.",
        )
    timestamps.append(now)
    _RATE_LIMIT_STORE[bucket_key] = timestamps


def hash_password(password: str, salt_hex: str | None = None) -> str:
    if not salt_hex:
        salt_hex = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt_hex),
        310_000,
    )
    return f"pbkdf2_sha256$310000${salt_hex}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algo, iterations_str, salt_hex, hash_hex = stored_hash.split("$")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            bytes.fromhex(salt_hex),
            int(iterations_str),
        )
        return hmac.compare_digest(dk.hex(), hash_hex)
    except Exception:
        return False


def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), timeout=30.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=15000;")
    return conn


def init_database() -> None:
    conn = get_db_connection()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                deposit_code TEXT NOT NULL UNIQUE,
                balance_vnd INTEGER NOT NULL DEFAULT 0 CHECK (balance_vnd >= 0),
                total_deposited_vnd INTEGER NOT NULL DEFAULT 0,
                is_admin INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                csrf_token TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                ip_address TEXT,
                created_at INTEGER NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS password_resets (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS wallet_transactions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                tx_type TEXT NOT NULL,
                amount_vnd INTEGER NOT NULL,
                balance_after_vnd INTEGER NOT NULL,
                reference_id TEXT UNIQUE,
                description TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS user_downloads (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                doc_id TEXT NOT NULL,
                doc_url TEXT NOT NULL,
                doc_title TEXT NOT NULL,
                detected_format TEXT NOT NULL,
                pages INTEGER NOT NULL DEFAULT 0,
                cost_vnd INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                UNIQUE(user_id, doc_id),
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS system_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS bank_sync_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                status TEXT NOT NULL,
                deposit_code TEXT,
                amount_vnd INTEGER NOT NULL DEFAULT 0,
                detail TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            """
        )

        default_webhook_secret = os.environ.get("CAKE_WEBHOOK_SECRET", "").strip() or secrets.token_hex(20)
        defaults = {
            "cake_bank_bin": os.environ.get("CAKE_BANK_BIN", "546034"),
            "cake_bank_name": os.environ.get("CAKE_BANK_NAME", "CAKE by VPBank"),
            "cake_account_no": os.environ.get("CAKE_ACCOUNT_NO", "0987654321"),
            "cake_account_name": os.environ.get("CAKE_ACCOUNT_NAME", "CHU TAI KHOAN CAKE"),
            "download_price_vnd": os.environ.get("DOWNLOAD_PRICE_VND", "5000"),
            "webhook_secret": default_webhook_secret,
            "gas_mailer_url": os.environ.get("GAS_MAILER_URL", ""),
            "smtp_host": os.environ.get("SMTP_HOST", "smtp.gmail.com"),
            "smtp_port": os.environ.get("SMTP_PORT", "587"),
            "smtp_user": os.environ.get("SMTP_USER", ""),
            "smtp_pass": os.environ.get("SMTP_PASS", ""),
        }
        for k, v in defaults.items():
            conn.execute(
                "INSERT OR IGNORE INTO system_settings (key, value) VALUES (?, ?)",
                (k, str(v)),
            )
    finally:
        conn.close()


def record_bank_sync_log(status: str, deposit_code: str, amount_vnd: int, detail: str) -> None:
    conn = get_db_connection()
    try:
        conn.execute(
            "INSERT INTO bank_sync_logs (status, deposit_code, amount_vnd, detail, created_at) VALUES (?, ?, ?, ?, ?)",
            (status, deposit_code or "", int(amount_vnd or 0), detail[:300], int(time.time())),
        )
        conn.execute("DELETE FROM bank_sync_logs WHERE id NOT IN (SELECT id FROM bank_sync_logs ORDER BY id DESC LIMIT 50)")
    except Exception:
        pass
    finally:
        conn.close()


def get_all_settings() -> dict[str, str]:
    conn = get_db_connection()
    try:
        rows = conn.execute("SELECT key, value FROM system_settings").fetchall()
        return {r["key"]: r["value"] for r in rows}
    finally:
        conn.close()


def update_settings(updates: dict[str, str]) -> None:
    conn = get_db_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        for k, v in updates.items():
            conn.execute(
                "INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (k, str(v).strip()),
            )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def create_user_session(user_id: int, ip_address: str) -> tuple[str, str]:
    raw_token = secrets.token_urlsafe(36)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    csrf_token = secrets.token_hex(20)
    now = int(time.time())
    expires_at = now + SESSION_TTL_SECONDS

    conn = get_db_connection()
    try:
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
        conn.execute(
            "INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (token_hash, user_id, csrf_token, expires_at, ip_address, now),
        )
    finally:
        conn.close()
    return raw_token, csrf_token


def get_current_user(request: Request) -> dict[str, Any]:
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        raise HTTPException(status_code=401, detail="Vui lòng đăng nhập hoặc đăng ký tài khoản để tiếp tục.")
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    now = int(time.time())

    conn = get_db_connection()
    try:
        row = conn.execute(
            """
            SELECT u.id, u.username, u.email, u.deposit_code, u.balance_vnd,
                   u.total_deposited_vnd, u.is_admin, u.created_at, s.csrf_token
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ? AND s.expires_at > ?
            """,
            (token_hash, now),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=401, detail="Phiên đăng nhập đã hết hạn, vui lòng đăng nhập lại.")
        return dict(row)
    finally:
        conn.close()


def verify_csrf(request: Request, user: dict[str, Any]) -> None:
    header_csrf = request.headers.get("X-CSRF-Token", "").strip()
    if not header_csrf or not hmac.compare_digest(header_csrf, user["csrf_token"]):
        raise HTTPException(status_code=403, detail="Phiên làm việc đã thay đổi. Vui lòng tải lại trang web (F5) rồi thử lại.")


def send_password_reset_email(to_email: str, username: str, reset_link: str) -> tuple[bool, str]:
    cfg = get_all_settings()
    gas_mailer_url = cfg.get("gas_mailer_url", "").strip()
    webhook_secret = cfg.get("webhook_secret", "").strip()

    if gas_mailer_url and gas_mailer_url.startswith("https://script.google.com/"):
        try:
            payload = json.dumps(
                {
                    "secret": webhook_secret,
                    "action": "send_reset_email",
                    "to_email": to_email,
                    "username": username,
                    "reset_link": reset_link,
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                gas_mailer_url,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                resp.read()
                return True, "google_apps_script"
        except Exception as exc:
            logger.warning("Gửi mail qua Google Script chưa thành công: %s", exc)

    smtp_user = cfg.get("smtp_user", "").strip()
    smtp_pass = cfg.get("smtp_pass", "").strip()
    smtp_host = cfg.get("smtp_host", "smtp.gmail.com").strip()
    smtp_port = int(cfg.get("smtp_port", "587") or 587)

    if smtp_user and smtp_pass:
        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = "[Studocu Downloader 2027] Đặt lại mật khẩu của bạn"
            msg["From"] = smtp_user
            msg["To"] = to_email
            html_content = f"""
            <div style="font-family:Arial,sans-serif;max-width:540px;margin:0 auto;padding:24px;border:1px solid #e2e8f0;border-radius:12px;">
                <h2 style="color:#0061F2;margin-top:0;">Khôi phục mật khẩu</h2>
                <p>Xin chào <b>{username}</b>,</p>
                <p>Bạn vừa yêu cầu đặt lại mật khẩu. Nhấn vào nút bên dưới để tạo mật khẩu mới (có hiệu lực trong 30 phút):</p>
                <p style="margin:24px 0;">
                    <a href="{reset_link}" style="background:#0061F2;color:#fff;padding:12px 22px;text-decoration:none;border-radius:8px;font-weight:bold;display:inline-block;">
                        Đổi mật khẩu mới
                    </a>
                </p>
                <p style="font-size:12px;color:#64748b;">Hoặc mở đường dẫn: {reset_link}</p>
            </div>
            """
            msg.attach(MIMEText(html_content, "html", "utf-8"))
            with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as server:
                server.starttls()
                server.login(smtp_user, smtp_pass)
                server.sendmail(smtp_user, [to_email], msg.as_string())
            return True, "smtp"
        except Exception as exc:
            logger.error("Lỗi gửi thư: %s", exc)
            return False, "error"

    return False, "not_configured"


def credit_user_wallet_atomic(
    deposit_code: str,
    amount_vnd: int,
    bank_tx_id: str,
    description: str,
) -> dict[str, Any]:
    if amount_vnd < MIN_TOPUP_VND or amount_vnd > MAX_TOPUP_VND:
        raise ValueError(f"Số tiền nạp phải từ {MIN_TOPUP_VND:,}đ đến {MAX_TOPUP_VND:,}đ.")

    # Chuẩn hóa mã nạp tiền (ví dụ khách gõ "SDU 1001" hoặc "sdu1001" đều chuẩn thành "SDU1001")
    m_code = re.search(r"(SDU)\s*([0-9]{4,10})", deposit_code.strip(), re.IGNORECASE)
    clean_code = f"SDU{m_code.group(2)}" if m_code else deposit_code.strip().upper()
    clean_tx_id = bank_tx_id.strip()
    now = int(time.time())

    conn = get_db_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")

        existing_tx = conn.execute(
            "SELECT id, user_id, amount_vnd, balance_after_vnd FROM wallet_transactions WHERE reference_id = ?",
            (clean_tx_id,),
        ).fetchone()
        if existing_tx:
            conn.execute("ROLLBACK")
            return {
                "ok": True,
                "status": "already_processed",
                "tx_id": existing_tx["id"],
                "deposit_code": clean_code,
                "amount_vnd": existing_tx["amount_vnd"],
                "balance_after_vnd": existing_tx["balance_after_vnd"],
            }

        user_row = conn.execute(
            "SELECT id, username, email, balance_vnd FROM users WHERE UPPER(deposit_code) = ?",
            (clean_code,),
        ).fetchone()
        if not user_row:
            conn.execute("ROLLBACK")
            raise LookupError(f"Không tìm thấy tài khoản nào có mã nạp tiền {clean_code}")

        new_balance = int(user_row["balance_vnd"]) + int(amount_vnd)

        conn.execute(
            "UPDATE users SET balance_vnd = ?, total_deposited_vnd = total_deposited_vnd + ? WHERE id = ?",
            (new_balance, int(amount_vnd), user_row["id"]),
        )
        cur = conn.execute(
            """
            INSERT INTO wallet_transactions
            (user_id, tx_type, amount_vnd, balance_after_vnd, reference_id, description, created_at)
            VALUES (?, 'DEPOSIT_CAKE', ?, ?, ?, ?, ?)
            """,
            (
                user_row["id"],
                int(amount_vnd),
                new_balance,
                clean_tx_id,
                description,
                now,
            ),
        )
        conn.execute("COMMIT")
        return {
            "ok": True,
            "status": "credited",
            "tx_id": cur.lastrowid,
            "user_id": user_row["id"],
            "username": user_row["username"],
            "deposit_code": clean_code,
            "amount_vnd": int(amount_vnd),
            "balance_after_vnd": new_balance,
        }
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    finally:
        conn.close()


# ==============================================================================
# 2. BỘ TẢI TÀI LIỆU STUDOCU
# ==============================================================================

INSPECT_AND_CLEAN_JS = """
(capturedPfHtmlList) => {
    document.querySelectorAll('*').forEach(el => {
        const cs = window.getComputedStyle(el);
        if (cs.filter && cs.filter.includes('blur')) {
            el.style.setProperty('filter', 'none', 'important');
            el.style.setProperty('-webkit-filter', 'none', 'important');
        }
        if (cs.userSelect === 'none') {
            el.style.setProperty('user-select', 'text', 'important');
        }
    });

    const rawHtml = document.documentElement.innerHTML;
    let detectedFormat = 'pdf';
    if (
        /originalFilename["']?\\s*:\\s*["'][^"']+\\.docx?["']/i.test(rawHtml) ||
        /fileExtension["']?\\s*:\\s*["']docx?["']/i.test(rawHtml) ||
        /\\.docx\\b/i.test(document.title)
    ) {
        detectedFormat = 'docx';
    }

    const docTitle = (
        document.querySelector('h1')?.innerText ||
        document.title.replace(/\\s*-\\s*Studocu.*$/i, '') ||
        'Studocu_Document'
    ).trim();

    const livePf = document.querySelector('#page-container .pf') || document.querySelector('.pf');
    let intrinsicW = 612;
    let intrinsicH = 792;
    if (livePf) {
        const cs = window.getComputedStyle(livePf);
        intrinsicW = Math.ceil(parseFloat(cs.width)) || 612;
        intrinsicH = Math.ceil(parseFloat(cs.height)) || 792;
    }

    const tempHolder = document.createElement('div');
    if (Array.isArray(capturedPfHtmlList) && capturedPfHtmlList.length > 0) {
        capturedPfHtmlList.forEach(html => {
            if (html) {
                const wrapper = document.createElement('div');
                wrapper.innerHTML = html;
                const pf = wrapper.querySelector('.pf') || wrapper.firstElementChild;
                if (pf) tempHolder.appendChild(pf);
            }
        });
    } else {
        document.querySelectorAll('#page-container .pf').forEach(pf => {
            tempHolder.appendChild(pf.cloneNode(true));
        });
    }

    const pfNodes = Array.from(tempHolder.querySelectorAll('.pf'));
    if (pfNodes.length === 0) {
        return {
            title: docTitle,
            detected_format: detectedFormat,
            pages: 0,
            blurred: 0,
            width: intrinsicW,
            height: intrinsicH,
            page_texts: []
        };
    }

    const blurredCount = Array.from(tempHolder.querySelectorAll('img.bi, img'))
        .filter(img => img.src && img.src.includes('blurred')).length;

    const pageTexts = pfNodes.map((node, idx) => {
        const lines = [];
        const textDivs = node.querySelectorAll('.t');
        if (textDivs.length > 0) {
            textDivs.forEach(t => {
                const txt = (t.innerText || '').trim();
                if (txt) lines.push(txt);
            });
        } else {
            const fallback = (node.innerText || '').trim();
            if (fallback) lines.push(fallback);
        }
        return {
            page_number: idx + 1,
            text: lines.join('\\n')
        };
    });

    const origPc = document.getElementById('page-container');
    if (origPc) origPc.id = 'orig-page-container-hidden';

    const oldRoot = document.getElementById('studocu-clean-print-root');
    if (oldRoot) oldRoot.remove();

    Array.from(document.body.children).forEach(child => {
        child.style.setProperty('display', 'none', 'important');
    });

    const cleanWrapper = document.createElement('div');
    cleanWrapper.id = 'studocu-clean-print-root';
    cleanWrapper.className = 'p2hv';

    const cleanPc = document.createElement('div');
    cleanPc.id = 'page-container';

    pfNodes.forEach(node => {
        node.querySelectorAll(
            '[class*="banner"], [class*="paywall"], [class*="overlay"], [id*="paywall"], button, nav, header, footer'
        ).forEach(el => el.remove());
        node.style.margin = '0';
        node.style.boxShadow = 'none';
        node.style.border = 'none';
        cleanPc.appendChild(node);
    });

    cleanWrapper.appendChild(cleanPc);
    document.body.style.margin = '0';
    document.body.style.padding = '0';
    document.body.style.background = '#ffffff';
    document.body.appendChild(cleanWrapper);

    const style = document.createElement('style');
    style.innerHTML = `
        @page {
            size: ${intrinsicW}px ${intrinsicH}px;
            margin: 0px;
        }
        html, body {
            margin: 0 !important;
            padding: 0 !important;
            width: ${intrinsicW}px !important;
            background: #ffffff !important;
            -webkit-print-color-adjust: exact !important;
            print-color-adjust: exact !important;
        }
        body > *:not(#studocu-clean-print-root) {
            display: none !important;
        }
        #studocu-clean-print-root {
            display: block !important;
            width: ${intrinsicW}px !important;
            margin: 0 !important;
            padding: 0 !important;
            background: #ffffff !important;
        }
        #studocu-clean-print-root #page-container {
            display: block !important;
            width: ${intrinsicW}px !important;
            height: auto !important;
            margin: 0 !important;
            padding: 0 !important;
            overflow: visible !important;
            background: transparent !important;
        }
        #studocu-clean-print-root .pf {
            margin: 0 !important;
            box-shadow: none !important;
            border: none !important;
            overflow: hidden !important;
            page-break-after: always !important;
            break-after: page !important;
            page-break-inside: avoid !important;
            break-inside: avoid !important;
        }
        #studocu-clean-print-root .pf:last-child {
            page-break-after: auto !important;
            break-after: auto !important;
        }
    `;
    document.head.appendChild(style);

    return {
        title: docTitle,
        detected_format: detectedFormat,
        pages: pfNodes.length,
        blurred: blurredCount,
        width: intrinsicW,
        height: intrinsicH,
        page_texts: pageTexts
    };
}
"""


def parse_flexible_cookies(raw_input: str, default_domain: str = ".studocu.vn") -> list[dict[str, Any]]:
    text = raw_input.strip()
    if not text:
        return []

    if text.startswith("{") or text.startswith("["):
        data = json.loads(text)
        if isinstance(data, dict) and "hotcleaner.com" in str(data.get("url", "")):
            raise ValueError(
                "Dữ liệu phiên đăng nhập này đang bị khóa mật khẩu. Vui lòng tắt mật khẩu khi xuất dữ liệu hoặc sao chép trực tiếp từ trình duyệt."
            )
        if isinstance(data, dict) and "cookies" in data and isinstance(data["cookies"], list):
            return normalize_cookies(data["cookies"])
        if isinstance(data, list):
            return normalize_cookies(data)
        raise ValueError("Dữ liệu tài khoản Studocu không đúng định dạng.")

    if text.lower().startswith("cookie:"):
        text = text.split(":", 1)[1].strip()

    pairs = [p.strip() for p in text.split(";") if "=" in p]
    if not pairs:
        raise ValueError("Không nhận diện được dữ liệu phiên đăng nhập Studocu.")

    raw_list: list[dict[str, Any]] = []
    for pair in pairs:
        k, v = pair.split("=", 1)
        k, v = k.strip(), v.strip()
        if not k:
            continue
        raw_list.append({"name": k, "value": v, "domain": default_domain, "path": "/"})
        raw_list.append({"name": k, "value": v, "domain": ".studocu.com", "path": "/"})
    return normalize_cookies(raw_list)


def normalize_cookies(raw_cookies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    normalized: list[dict[str, Any]] = []
    for c in raw_cookies:
        if not isinstance(c, dict):
            continue
        if "name" not in c or "value" not in c or "domain" not in c:
            continue
        item: dict[str, Any] = {
            "name": str(c["name"]),
            "value": str(c["value"]),
            "domain": str(c["domain"]),
            "path": str(c.get("path", "/")),
            "httpOnly": bool(c.get("httpOnly", False)),
            "secure": bool(c.get("secure", True)),
        }
        same_site = str(c.get("sameSite", "")).capitalize()
        if same_site in ("Strict", "Lax", "None"):
            item["sameSite"] = same_site
        if c.get("expirationDate"):
            try:
                item["expires"] = float(c["expirationDate"])
            except (TypeError, ValueError):
                pass
        elif isinstance(c.get("expires"), (int, float)):
            item["expires"] = float(c["expires"])
        normalized.append(item)
    return normalized


def build_docx_from_pages(
    title: str,
    page_texts: list[dict[str, Any]],
    page_screenshots: list[bytes],
    out_docx_path: Path,
) -> None:
    doc = Document()
    for section in doc.sections:
        section.top_margin = Inches(0.4)
        section.bottom_margin = Inches(0.4)
        section.left_margin = Inches(0.4)
        section.right_margin = Inches(0.4)

    heading = doc.add_heading(title, level=1)
    heading.style.font.size = Pt(16)

    total = max(len(page_texts), len(page_screenshots))
    for idx in range(total):
        if idx > 0:
            doc.add_page_break()

        if idx < len(page_screenshots) and page_screenshots[idx]:
            img_stream = io.BytesIO(page_screenshots[idx])
            doc.add_picture(img_stream, width=Inches(7.2))

        if idx < len(page_texts):
            raw_text = (page_texts[idx].get("text") or "").strip()
            if raw_text:
                p = doc.add_paragraph()
                run = p.add_run(raw_text)
                run.font.size = Pt(10.5)

    doc.save(str(out_docx_path))


class ResilientBrowserEngine:
    def __init__(self) -> None:
        self._playwright = None
        self._browser: Browser | None = None
        self._lock = asyncio.Lock()
        self._semaphore = asyncio.Semaphore(MAX_CONCURRENT_JOBS)
        self._cookie_idx = 0
        self.total_exported = 0
        self.total_cache_hits = 0

    async def ensure_browser(self) -> Browser:
        async with self._lock:
            if self._browser is None or not self._browser.is_connected():
                logger.info("Khởi động trình duyệt tải tài liệu...")
                if self._playwright is None:
                    self._playwright = await async_playwright().start()
                use_headless = os.environ.get("STUDOCU_FORCE_HEADLESS", "0") == "1"
                launch_args = [
                    "--disable-dev-shm-usage",
                    "--no-sandbox",
                    "--disable-gpu",
                    "--disable-blink-features=AutomationControlled",
                    "--window-position=-32000,-32000",
                    "--window-size=1440,1080",
                ]
                try:
                    self._browser = await self._playwright.chromium.launch(
                        headless=use_headless,
                        args=launch_args,
                    )
                except Exception as exc:
                    if "Executable doesn't exist" in str(exc):
                        subprocess.run(
                            [sys.executable, "-m", "playwright", "install", "chromium"],
                            check=True,
                        )
                        self._browser = await self._playwright.chromium.launch(
                            headless=use_headless,
                            args=launch_args,
                        )
                    else:
                        raise
            return self._browser

    async def shutdown(self) -> None:
        async with self._lock:
            if self._browser:
                try:
                    await asyncio.wait_for(self._browser.close(), timeout=5)
                except Exception:
                    pass
                self._browser = None
            if self._playwright:
                try:
                    await asyncio.wait_for(self._playwright.stop(), timeout=5)
                except Exception:
                    pass
                self._playwright = None

    async def force_restart_browser(self) -> None:
        """Khởi động lại trình duyệt nếu bị treo sau khi hệ thống nhàn rỗi lâu."""
        async with self._lock:
            logger.warning("Phát hiện trình duyệt bị treo hoặc ngắt kết nối — đang tự động khởi động lại...")
            if self._browser:
                try:
                    await asyncio.wait_for(self._browser.close(), timeout=4)
                except Exception:
                    pass
                self._browser = None

    def list_cookie_sources(self) -> list[Path]:
        sources: list[Path] = []
        if DEFAULT_COOKIES_FILE.exists():
            sources.append(DEFAULT_COOKIES_FILE)
        # Đọc cả trong ổ cứng lưu trữ vĩnh viễn /app/data/cookie_pool và thư mục mặc định
        seen_names: set[str] = set()
        for folder in (persistent_cookie_dir, COOKIES_POOL_DIR):
            for p in sorted(folder.glob("*.json")):
                if p.name not in seen_names:
                    seen_names.add(p.name)
                    sources.append(p)
        return sources

    def describe_cookie_sources(self) -> list[dict[str, Any]]:
        now = time.time()
        result: list[dict[str, Any]] = []
        for p in self.list_cookie_sources():
            try:
                raw = json.loads(p.read_text(encoding="utf-8"))
                cookies = normalize_cookies(raw) if isinstance(raw, list) else []
                cf_exp = None
                for c in cookies:
                    if c.get("name") == "cf_clearance" and c.get("expires"):
                        cf_exp = float(c["expires"])
                        break
                cf_expired = bool(cf_exp is not None and cf_exp > 0 and cf_exp < now)
                result.append(
                    {
                        "name": p.name,
                        "cookie_count": len(cookies),
                        "updated_at": int(p.stat().st_mtime),
                        "persistent": str(p.parent.resolve()) == str(persistent_cookie_dir.resolve()),
                        "needs_refresh": cf_expired,
                    }
                )
            except Exception:
                result.append(
                    {
                        "name": p.name,
                        "cookie_count": 0,
                        "updated_at": int(p.stat().st_mtime) if p.exists() else 0,
                        "persistent": False,
                        "needs_refresh": True,
                    }
                )
        return result

    def pick_next_server_cookies(self) -> tuple[str, list[dict[str, Any]]]:
        sources = self.list_cookie_sources()
        if not sources:
            return ("none", [])
        idx = self._cookie_idx % len(sources)
        self._cookie_idx += 1
        chosen = sources[idx]
        try:
            raw = json.loads(chosen.read_text(encoding="utf-8"))
            return (chosen.name, normalize_cookies(raw))
        except Exception as exc:
            logger.warning("Không đọc được file tài khoản %s: %s", chosen, exc)
            return ("invalid", [])

    @staticmethod
    def get_doc_id(url: str, has_valid_cookie: bool) -> str:
        m = re.search(r"/document/[^/]+/[^/]+/[^/]+/(\d+)", url)
        doc_key = m.group(1) if m else hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
        mode = "auth" if has_valid_cookie else "guest"
        return f"studocu_{doc_key}_{mode}"

    def cleanup_expired_cache(self) -> int:
        now = time.time()
        removed = 0
        for f in CACHE_DIR.glob("studocu_*"):
            try:
                if now - f.stat().st_mtime > CACHE_TTL_SECONDS:
                    f.unlink(missing_ok=True)
                    removed += 1
            except Exception:
                pass
        return removed


engine = ResilientBrowserEngine()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_database()
    if os.environ.get("SKIP_BROWSER_STARTUP", "0") != "1":
        await engine.ensure_browser()
    yield
    await engine.shutdown()


app = FastAPI(title="Studocu Downloader 2027", lifespan=lifespan)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


# ==============================================================================
# 3. ĐĂNG KÝ, ĐĂNG NHẬP, QUÊN MẬT KHẨU & VÍ TIỀN
# ==============================================================================

class RegisterRequest(BaseModel):
    email: str
    username: str
    password: str
    confirm_password: str


class LoginRequest(BaseModel):
    identifier: str
    password: str


class ForgotPasswordRequest(BaseModel):
    email: str


class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str
    confirm_password: str


class PreviewRequest(BaseModel):
    url: str
    cookies_json: str | None = None
    force_refresh: bool = False


class CookiePoolUploadRequest(BaseModel):
    account_label: str
    cookies_json: str


class AdminBankSettingsRequest(BaseModel):
    cake_bank_bin: str = "546034"
    cake_bank_name: str = "CAKE by VPBank"
    cake_account_no: str
    cake_account_name: str
    download_price_vnd: int
    gas_mailer_url: str = ""
    smtp_user: str = ""
    smtp_pass: str = ""


class AdminManualTopupRequest(BaseModel):
    deposit_code: str
    amount_vnd: int
    note: str = "Cộng số dư trực tiếp"


def set_auth_cookie(request: Request, response: Response, raw_token: str) -> None:
    is_https = (
        request.headers.get("x-forwarded-proto", "").lower() == "https"
        or request.url.scheme == "https"
    )
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        secure=is_https,
        samesite="lax",
        path="/",
    )


@app.post("/api/auth/register")
async def api_register(req: RegisterRequest, request: Request, response: Response):
    client_ip = get_client_ip(request)
    check_rate_limit(f"register:{client_ip}", max_requests=8, window_seconds=60)

    email = req.email.strip().lower()
    username = req.username.strip()

    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
        raise HTTPException(status_code=400, detail="Địa chỉ email không hợp lệ.")
    if not re.match(r"^[a-zA-Z0-9_.-]{3,28}$", username):
        raise HTTPException(
            status_code=400,
            detail="Tên đăng nhập cần từ 3 đến 28 ký tự (chỉ dùng chữ cái không dấu, chữ số hoặc dấu gạch dưới).",
        )
    if len(req.password) < 6:
        raise HTTPException(status_code=400, detail="Mật khẩu cần có ít nhất 6 ký tự.")
    if req.password != req.confirm_password:
        raise HTTPException(status_code=400, detail="Mật khẩu nhập lại không khớp.")

    pw_hash = hash_password(req.password)
    now = int(time.time())
    temp_code = "TMP_" + secrets.token_hex(6).upper()

    conn = get_db_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        dup = conn.execute(
            "SELECT username, email FROM users WHERE email = ? OR username = ?",
            (email, username),
        ).fetchone()
        if dup:
            conn.execute("ROLLBACK")
            if dup["email"].lower() == email:
                raise HTTPException(status_code=400, detail="Email này đã được sử dụng.")
            raise HTTPException(status_code=400, detail="Tên đăng nhập này đã có người dùng.")

        total_users = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"]
        is_admin = 1 if total_users == 0 else 0

        cur = conn.execute(
            """
            INSERT INTO users (username, email, password_hash, deposit_code, balance_vnd, total_deposited_vnd, is_admin, created_at)
            VALUES (?, ?, ?, ?, 0, 0, ?, ?)
            """,
            (username, email, pw_hash, temp_code, is_admin, now),
        )
        user_id = cur.lastrowid
        deposit_code = f"SDU{1000 + user_id}"
        conn.execute("UPDATE users SET deposit_code = ? WHERE id = ?", (deposit_code, user_id))
        conn.execute("COMMIT")
    except HTTPException:
        raise
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise HTTPException(status_code=500, detail="Không thể tạo tài khoản lúc này. Vui lòng thử lại.")
    finally:
        conn.close()

    raw_token, csrf_token = create_user_session(user_id, client_ip)
    set_auth_cookie(request, response, raw_token)
    return {
        "ok": True,
        "message": "Đăng ký tài khoản thành công!",
        "csrf_token": csrf_token,
        "user": {
            "id": user_id,
            "username": username,
            "email": email,
            "deposit_code": deposit_code,
            "balance_vnd": 0,
            "is_admin": bool(is_admin),
        },
    }


@app.post("/api/auth/login")
async def api_login(req: LoginRequest, request: Request, response: Response):
    client_ip = get_client_ip(request)
    check_rate_limit(f"login:{client_ip}", max_requests=10, window_seconds=60)

    ident = req.identifier.strip()
    conn = get_db_connection()
    try:
        user_row = conn.execute(
            "SELECT * FROM users WHERE email = ? OR username = ?",
            (ident.lower(), ident),
        ).fetchone()
    finally:
        conn.close()

    if not user_row or not verify_password(req.password, user_row["password_hash"]):
        raise HTTPException(status_code=401, detail="Tên đăng nhập hoặc mật khẩu chưa đúng.")

    raw_token, csrf_token = create_user_session(user_row["id"], client_ip)
    set_auth_cookie(request, response, raw_token)
    return {
        "ok": True,
        "message": "Đăng nhập thành công!",
        "csrf_token": csrf_token,
        "user": {
            "id": user_row["id"],
            "username": user_row["username"],
            "email": user_row["email"],
            "deposit_code": user_row["deposit_code"],
            "balance_vnd": user_row["balance_vnd"],
            "is_admin": bool(user_row["is_admin"]),
        },
    }


@app.post("/api/auth/logout")
async def api_logout(request: Request, response: Response):
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if raw_token:
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        conn = get_db_connection()
        try:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
        finally:
            conn.close()
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return {"ok": True}


@app.post("/api/auth/forgot-password")
async def api_forgot_password(req: ForgotPasswordRequest, request: Request):
    client_ip = get_client_ip(request)
    check_rate_limit(f"forgot:{client_ip}", max_requests=5, window_seconds=60)

    email = req.email.strip().lower()
    conn = get_db_connection()
    try:
        user_row = conn.execute("SELECT id, username, email FROM users WHERE email = ?", (email,)).fetchone()
        if not user_row:
            return {
                "ok": True,
                "message": "Nếu email này đã đăng ký, đường dẫn đặt lại mật khẩu đã được gửi tới hộp thư của bạn.",
            }

        raw_reset_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_reset_token.encode("utf-8")).hexdigest()
        now = int(time.time())
        expires_at = now + RESET_TOKEN_TTL_SECONDS

        conn.execute("DELETE FROM password_resets WHERE user_id = ? OR expires_at < ?", (user_row["id"], now))
        conn.execute(
            "INSERT INTO password_resets (token_hash, user_id, expires_at, used, created_at) VALUES (?, ?, ?, 0, ?)",
            (token_hash, user_row["id"], expires_at, now),
        )
    finally:
        conn.close()

    base_url = get_public_base_url(request)
    reset_link = f"{base_url}/?reset_token={raw_reset_token}"
    sent_ok, delivery_method = send_password_reset_email(user_row["email"], user_row["username"], reset_link)

    # Bảo mật: Chỉ trả trực tiếp link khôi phục trên màn hình nếu đang chạy thử trên máy cá nhân (localhost)
    is_localhost = any(h in base_url for h in ("127.0.0.1", "localhost"))

    resp_data: dict[str, Any] = {
        "ok": True,
        "delivery_method": delivery_method,
        "message": (
            "Đã gửi đường dẫn đổi mật khẩu về email của bạn. Vui lòng kiểm tra hộp thư đến hoặc thư rác."
            if sent_ok
            else (
                "Đã tạo đường dẫn đổi mật khẩu bên dưới."
                if is_localhost
                else "Hệ thống gửi thư đang được bảo trì. Vui lòng liên hệ quản trị viên để được hỗ trợ đặt lại mật khẩu."
            )
        ),
    }
    if not sent_ok and is_localhost:
        resp_data["dev_reset_link"] = reset_link
    return resp_data


@app.post("/api/auth/reset-password")
async def api_reset_password(req: ResetPasswordRequest, request: Request):
    client_ip = get_client_ip(request)
    check_rate_limit(f"reset:{client_ip}", max_requests=6, window_seconds=60)

    if len(req.new_password) < 6:
        raise HTTPException(status_code=400, detail="Mật khẩu mới cần có ít nhất 6 ký tự.")
    if req.new_password != req.confirm_password:
        raise HTTPException(status_code=400, detail="Mật khẩu mới nhập lại không khớp.")

    token_hash = hashlib.sha256(req.token.strip().encode("utf-8")).hexdigest()
    now = int(time.time())

    conn = get_db_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT token_hash, user_id, expires_at, used FROM password_resets WHERE token_hash = ?",
            (token_hash,),
        ).fetchone()
        if not row or row["used"] == 1 or row["expires_at"] < now:
            conn.execute("ROLLBACK")
            raise HTTPException(
                status_code=400,
                detail="Đường dẫn đổi mật khẩu đã hết hạn hoặc đã được sử dụng. Vui lòng yêu cầu gửi lại.",
            )

        new_hash = hash_password(req.new_password)
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, row["user_id"]))
        conn.execute("UPDATE password_resets SET used = 1 WHERE token_hash = ?", (token_hash,))
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (row["user_id"],))
        conn.execute("COMMIT")
    except HTTPException:
        raise
    except Exception:
        conn.execute("ROLLBACK")
        raise HTTPException(status_code=500, detail="Không thể đổi mật khẩu lúc này. Vui lòng thử lại.")
    finally:
        conn.close()

    return {"ok": True, "message": "Đổi mật khẩu thành công! Bạn có thể đăng nhập ngay bây giờ."}


@app.get("/api/auth/me")
async def api_auth_me(request: Request):
    user = get_current_user(request)
    cfg = get_all_settings()
    price_vnd = int(cfg.get("download_price_vnd", "5000") or 5000)

    conn = get_db_connection()
    try:
        tx_rows = conn.execute(
            """
            SELECT id, tx_type, amount_vnd, balance_after_vnd, reference_id, description, created_at
            FROM wallet_transactions
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 25
            """,
            (user["id"],),
        ).fetchall()

        dl_rows = conn.execute(
            """
            SELECT doc_id, doc_url, doc_title, detected_format, pages, cost_vnd, created_at
            FROM user_downloads
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 25
            """,
            (user["id"],),
        ).fetchall()
    finally:
        conn.close()

    bank_bin = cfg.get("cake_bank_bin", "546034")
    acc_no = cfg.get("cake_account_no", "0987654321")
    acc_name = cfg.get("cake_account_name", "CHU TAI KHOAN CAKE")
    deposit_code = user["deposit_code"]

    qr_url = (
        f"https://img.vietqr.io/image/{bank_bin}-{acc_no}-compact2.png"
        f"?addInfo={urllib.parse.quote(deposit_code)}&accountName={urllib.parse.quote(acc_name)}"
    )

    return {
        "ok": True,
        "csrf_token": user["csrf_token"],
        "user": {
            "id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "deposit_code": deposit_code,
            "balance_vnd": user["balance_vnd"],
            "total_deposited_vnd": user["total_deposited_vnd"],
            "is_admin": bool(user["is_admin"]),
        },
        "payment_config": {
            "bank_bin": bank_bin,
            "bank_name": cfg.get("cake_bank_name", "CAKE by VPBank"),
            "account_no": acc_no,
            "account_name": acc_name,
            "deposit_code": deposit_code,
            "qr_url": qr_url,
            "download_price_vnd": price_vnd,
        },
        "transactions": [dict(r) for r in tx_rows],
        "downloads": [dict(r) for r in dl_rows],
    }


# ==============================================================================
# 4. NHẬN THÔNG BÁO CHUYỂN KHOẢN TỰ ĐỘNG TỪ NGÂN HÀNG CAKE & QUẢN LÝ
# ==============================================================================

@app.post("/api/webhook/cake-gas")
async def api_webhook_cake_gas(
    request: Request,
    x_cake_timestamp: str | None = Header(default=None),
    x_cake_signature: str | None = Header(default=None),
    x_webhook_secret: str | None = Header(default=None),
):
    client_ip = get_client_ip(request)
    check_rate_limit(f"webhook:{client_ip}", max_requests=60, window_seconds=60)

    raw_bytes = await request.body()
    raw_str = raw_bytes.decode("utf-8", errors="replace")
    cfg = get_all_settings()
    secret = cfg.get("webhook_secret", "").strip()

    if not secret:
        raise HTTPException(status_code=500, detail="Chưa khởi tạo mã kết nối.")

    verified = False
    if x_cake_timestamp and x_cake_signature:
        try:
            ts_int = int(x_cake_timestamp)
            if abs(int(time.time()) - ts_int) <= 900:
                expected_sig = hmac.new(
                    secret.encode("utf-8"),
                    f"{x_cake_timestamp}.{raw_str}".encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest()
                if hmac.compare_digest(expected_sig.lower(), x_cake_signature.strip().lower()):
                    verified = True
        except Exception:
            verified = False

    if not verified and x_webhook_secret:
        if hmac.compare_digest(x_webhook_secret.strip(), secret):
            verified = True

    if not verified:
        record_bank_sync_log("SAI_MA_BAO_MAT", "", 0, f"Mã kết nối trong Google Script chưa khớp với trang Quản lý (IP: {client_ip})")
        raise HTTPException(status_code=403, detail="Mã kết nối tự động không khớp.")

    try:
        payload = json.loads(raw_str)
    except Exception:
        record_bank_sync_log("LOI_DU_LIEU", "", 0, "Dữ liệu gửi về không đúng định dạng")
        raise HTTPException(status_code=400, detail="Dữ liệu không hợp lệ.")

    raw_code = str(payload.get("deposit_code", "")).strip()
    content_text = str(payload.get("content", "")).strip()

    deposit_code = ""
    for candidate in (raw_code, content_text):
        m = re.search(r"(SDU)\s*([0-9]{4,10})", candidate, re.IGNORECASE)
        if m:
            deposit_code = f"SDU{m.group(2)}"
            break

    if not deposit_code:
        record_bank_sync_log("KHONG_CO_MA_NAP", "", 0, f"Không tìm thấy mã SDU... trong nội dung: {content_text[:120]}")
        raise HTTPException(status_code=400, detail="Không tìm thấy mã nạp tiền trong nội dung chuyển khoản.")

    try:
        raw_amount = str(payload.get("amount", "0")).replace(",", "").replace(".", "").strip()
        amount_vnd = int(raw_amount)
    except (TypeError, ValueError):
        record_bank_sync_log("SAI_SO_TIEN", deposit_code, 0, "Không đọc được số tiền chuyển khoản")
        raise HTTPException(status_code=400, detail="Số tiền giao dịch không hợp lệ.")

    if amount_vnd < MIN_TOPUP_VND or amount_vnd > MAX_TOPUP_VND:
        record_bank_sync_log("SO_TIEN_KHONG_HOP_LE", deposit_code, amount_vnd, f"Số tiền {amount_vnd}đ nằm ngoài phạm vi cho phép")
        raise HTTPException(status_code=400, detail=f"Số tiền nạp cần từ {MIN_TOPUP_VND:,}đ trở lên.")

    bank_tx_id = str(payload.get("bank_tx_id", "")).strip()
    if not bank_tx_id:
        bank_tx_id = "CAKE_" + hashlib.sha256(raw_bytes).hexdigest()[:24]

    try:
        result = credit_user_wallet_atomic(
            deposit_code=deposit_code,
            amount_vnd=amount_vnd,
            bank_tx_id=bank_tx_id,
            description="Nạp tiền qua ngân hàng Cake",
        )
        if result.get("status") == "credited":
            record_bank_sync_log(
                "THANH_CONG",
                deposit_code,
                amount_vnd,
                f"Đã cộng +{amount_vnd:,}đ vào tài khoản {result.get('username')} (Mã: {deposit_code})",
            )
        else:
            record_bank_sync_log(
                "DA_CONG_TRUOC_DO",
                deposit_code,
                amount_vnd,
                f"Giao dịch này đã được cộng tiền trước đó (Mã: {deposit_code})",
            )
        return result
    except LookupError as exc:
        record_bank_sync_log("KHONG_TIM_THAY_KHACH", deposit_code, amount_vnd, str(exc))
        raise HTTPException(status_code=404, detail=str(exc))
    except Exception as exc:
        record_bank_sync_log("LOI_HE_THONG", deposit_code, amount_vnd, str(exc))
        raise HTTPException(status_code=500, detail="Lỗi xử lý giao dịch.")


@app.get("/api/admin/config")
async def api_admin_get_config(request: Request):
    user = get_current_user(request)
    if not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Chỉ quản trị viên mới có quyền truy cập mục này.")
    cfg = get_all_settings()

    conn = get_db_connection()
    try:
        users_rows = conn.execute(
            """
            SELECT id, username, email, deposit_code, balance_vnd, total_deposited_vnd, created_at
            FROM users
            ORDER BY id DESC
            LIMIT 50
            """
        ).fetchall()
        logs_rows = conn.execute(
            """
            SELECT id, status, deposit_code, amount_vnd, detail, created_at
            FROM bank_sync_logs
            ORDER BY id DESC
            LIMIT 25
            """
        ).fetchall()
    finally:
        conn.close()

    public_settings = {
        "cake_bank_bin": cfg.get("cake_bank_bin", "546034"),
        "cake_bank_name": cfg.get("cake_bank_name", "CAKE by VPBank"),
        "cake_account_no": cfg.get("cake_account_no", ""),
        "cake_account_name": cfg.get("cake_account_name", ""),
        "download_price_vnd": cfg.get("download_price_vnd", "5000"),
        "gas_mailer_url": cfg.get("gas_mailer_url", ""),
        "webhook_secret": cfg.get("webhook_secret", ""),
        "cookie_pool_count": len(engine.list_cookie_sources()),
    }
    return {
        "ok": True,
        "settings": public_settings,
        "cookie_accounts": engine.describe_cookie_sources(),
        "users": [dict(r) for r in users_rows],
        "bank_logs": [dict(r) for r in logs_rows],
    }


@app.post("/api/admin/config")
async def api_admin_save_config(req: AdminBankSettingsRequest, request: Request):
    user = get_current_user(request)
    if not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Chỉ quản trị viên mới có quyền thay đổi cài đặt.")
    verify_csrf(request, user)

    if req.download_price_vnd < 0 or req.download_price_vnd > 10_000_000:
        raise HTTPException(status_code=400, detail="Giá tải mỗi tài liệu không hợp lệ.")

    update_settings(
        {
            "cake_bank_bin": req.cake_bank_bin.strip() or "546034",
            "cake_bank_name": req.cake_bank_name.strip() or "CAKE by VPBank",
            "cake_account_no": req.cake_account_no.strip(),
            "cake_account_name": req.cake_account_name.strip().upper(),
            "download_price_vnd": str(req.download_price_vnd),
            "gas_mailer_url": req.gas_mailer_url.strip(),
        }
    )
    return {"ok": True, "message": "Đã lưu thông tin ngân hàng Cake và phí tải tài liệu!"}


@app.post("/api/admin/manual-topup")
async def api_admin_manual_topup(req: AdminManualTopupRequest, request: Request):
    user = get_current_user(request)
    if not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Chỉ quản trị viên mới có quyền cộng tiền.")
    verify_csrf(request, user)

    tx_id = f"ADMIN_{int(time.time())}_{secrets.token_hex(4)}"
    try:
        res = credit_user_wallet_atomic(
            deposit_code=req.deposit_code,
            amount_vnd=req.amount_vnd,
            bank_tx_id=tx_id,
            description=req.note.strip() or "Quản trị viên cộng tiền",
        )
        record_bank_sync_log(
            "CONG_THU_CONG",
            res["deposit_code"],
            req.amount_vnd,
            f"Quản trị viên đã cộng +{req.amount_vnd:,}đ cho tài khoản {res['username']} ({res['deposit_code']})",
        )
        return res
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


# ==============================================================================
# 5. TẢI TÀI LIỆU STUDOCU & KHẤU TRỪ SỐ DƯ VÍ AN TOÀN
# ==============================================================================

@app.get("/api/health")
async def api_health():
    sources = engine.list_cookie_sources()
    browser_ok = engine._browser is not None and engine._browser.is_connected()
    cached_pdfs = list(CACHE_DIR.glob("*.pdf"))
    cfg = get_all_settings()
    return {
        "status": "healthy" if browser_ok else "recovering",
        "browser_connected": browser_ok,
        "cookie_pool_count": len(sources),
        "cached_pdfs": len(cached_pdfs),
        "total_exported": engine.total_exported,
        "download_price_vnd": int(cfg.get("download_price_vnd", "5000") or 5000),
    }


@app.post("/api/cookie-pool")
async def api_add_cookie_to_pool(req: CookiePoolUploadRequest, request: Request):
    user = get_current_user(request)
    if not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Chỉ quản trị viên mới có quyền thêm tài khoản Studocu.")
    verify_csrf(request, user)

    safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", req.account_label.strip()) or "account"
    try:
        normalized = parse_flexible_cookies(req.cookies_json)
        if not normalized:
            raise ValueError("Dữ liệu phiên đăng nhập trống hoặc không hợp lệ.")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    # Lưu trực tiếp vào ổ đĩa bền vững /app/data/cookie_pool để không bị mất khi cập nhật web
    target_path = persistent_cookie_dir / f"{safe_label}.json"
    target_path.write_text(json.dumps(normalized, indent=2, ensure_ascii=False), encoding="utf-8")
    return {
        "ok": True,
        "saved_file": target_path.name,
        "cookie_count": len(normalized),
        "total_pool_accounts": len(engine.list_cookie_sources()),
    }


@app.delete("/api/cookie-pool/{filename}")
async def api_delete_cookie_from_pool(filename: str, request: Request):
    user = get_current_user(request)
    if not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Chỉ quản trị viên mới có quyền xóa tài khoản Studocu.")
    verify_csrf(request, user)

    safe_name = Path(filename).name
    if not safe_name.endswith(".json"):
        raise HTTPException(status_code=400, detail="Tên tệp không hợp lệ.")

    deleted = False
    for folder in (persistent_cookie_dir, COOKIES_POOL_DIR):
        p = folder / safe_name
        if p.exists():
            p.unlink(missing_ok=True)
            deleted = True
    if not deleted:
        raise HTTPException(status_code=404, detail="Không tìm thấy tài khoản cần xóa.")
    return {"ok": True, "total_pool_accounts": len(engine.list_cookie_sources())}


_BLOCKED_TRACKER_DOMAINS = (
    "googletagmanager.com",
    "google-analytics.com",
    "doubleclick.net",
    "googlesyndication.com",
    "adservice.google.com",
    "connect.facebook.net",
    "facebook.com/tr",
    "hotjar.com",
    "intercom.io",
    "clarity.ms",
    "analytics.tiktok.com",
    "sentry.io",
    "cdn.cookielaw.org",
    "onetrust.com",
    "criteo.com",
    "taboola.com",
    "outbrain.com",
)

FAST_SCROLL_AND_CAPTURE_JS = """
async () => {
    const selectors = '#page-container > div[data-page-index], #page-container .pf';
    const hasWrappers = document.querySelectorAll('#page-container > div[data-page-index]').length > 0;
    const nodes = Array.from(
        document.querySelectorAll(hasWrappers ? '#page-container > div[data-page-index]' : '#page-container .pf')
    );
    const total = nodes.length;
    const captured = [];
    // Giữ thời gian cuộn tối đa ~14 giây ngay cả với tài liệu dài 80-100 trang
    const delayMs = total > 45 ? 90 : (total > 20 ? 140 : 200);
    for (let i = 0; i < total; i++) {
        const el = nodes[i];
        try {
            el.scrollIntoView({ behavior: 'instant', block: 'center' });
        } catch (e) {}
        await new Promise(r => setTimeout(r, delayMs));
        const pf = el.classList.contains('pf') ? el : el.querySelector('.pf');
        if (pf && pf.outerHTML) {
            captured.push(pf.outerHTML);
        }
    }
    window.scrollTo(0, 0);
    return captured;
}
"""


async def _render_single_attempt(
    req: PreviewRequest,
    cookie_list: list[dict[str, Any]],
    cookie_source_name: str,
    doc_id: str,
    pdf_path: Path,
    docx_path: Path,
    meta_path: Path,
    attempt: int,
) -> dict[str, Any]:
    context: BrowserContext | None = None
    try:
        browser = await engine.ensure_browser()
        context = await browser.new_context(
            viewport={"width": 1440, "height": 1080},
        )
        await context.add_init_script(
            "Object.defineProperty(navigator, 'webdriver', {get: () => undefined});"
        )

        # Chặn các nguồn quảng cáo & theo dõi bên thứ 3 để trang tài liệu mở nhanh gấp nhiều lần
        async def _route_filter(route):
            req_url = route.request.url.lower()
            if any(dom in req_url for dom in _BLOCKED_TRACKER_DOMAINS):
                await route.abort()
            else:
                await route.continue_()

        await context.route("**/*", _route_filter)

        if cookie_list:
            await context.add_cookies(cookie_list)

        page = await context.new_page()
        logger.info("[Lần thử %d] Đang tải tài liệu: %s (nguồn=%s)", attempt, req.url, cookie_source_name)
        await page.goto(req.url.strip(), wait_until="domcontentloaded", timeout=28000)

        page_title = (await page.title()) or ""
        lower_title = page_title.lower()
        if any(
            kw in lower_title
            for kw in (
                "access blocked",
                "just a moment",
                "attention required",
                "verify you are human",
                "checking your browser",
                "403 forbidden",
            )
        ):
            raise HTTPException(
                status_code=503,
                detail=(
                    "Phiên kết nối Studocu đã hết hạn hoặc đang bị tạm giới hạn (Ví của bạn KHÔNG bị trừ tiền). "
                    "Quản trị viên vui lòng vào mục Quản lý để cập nhật lại tài khoản Studocu mới nhất."
                ),
            )

        await page.wait_for_selector("div[data-page-index], .pf, #page-container", timeout=20000)

        # Cuộn nạp nhanh toàn bộ trang ngay trong trình duyệt (không bị treo 30s/trang)
        captured_pf_html = await page.evaluate(FAST_SCROLL_AND_CAPTURE_JS)

        try:
            await page.wait_for_load_state("networkidle", timeout=4000)
        except Exception:
            pass

        info = await page.evaluate(INSPECT_AND_CLEAN_JS, captured_pf_html)
        if info["pages"] == 0:
            raise HTTPException(
                status_code=422,
                detail="Không tìm thấy nội dung tài liệu trên đường dẫn này. Vui lòng kiểm tra lại đường dẫn.",
            )

        # Ưu tiên xuất bản PDF gốc trước (chỉ mất ~1-2 giây, rõ nét 100% vector)
        await page.emulate_media(media="print")
        cdp = await context.new_cdp_session(page)
        pdf_res = await cdp.send(
            "Page.printToPDF",
            {
                "printBackground": True,
                "preferCSSPageSize": True,
                "marginTop": 0,
                "marginBottom": 0,
                "marginLeft": 0,
                "marginRight": 0,
            },
        )
        pdf_path.write_bytes(base64.b64decode(pdf_res["data"]))

        # Xuất bản Word (.docx) với giới hạn thời gian chụp ảnh chặt chẽ để tài liệu dài không bao giờ bị treo
        page_screenshots: list[bytes] = []
        await page.emulate_media(media="screen")
        clean_pages = page.locator("#studocu-clean-print-root .pf")
        clean_count = await clean_pages.count()
        shot_deadline = time.monotonic() + 10.0
        max_shot_pages = min(clean_count, 25)
        for idx in range(max_shot_pages):
            if time.monotonic() > shot_deadline:
                break
            try:
                shot = await clean_pages.nth(idx).screenshot(type="jpeg", quality=82, timeout=2000)
                page_screenshots.append(shot)
            except Exception:
                page_screenshots.append(b"")

        build_docx_from_pages(
            title=info["title"],
            page_texts=info["page_texts"],
            page_screenshots=page_screenshots,
            out_docx_path=docx_path,
        )

        safe_filename = re.sub(r'[\\/*?:"<>|]', "_", info["title"])[:80].strip() or doc_id
        meta = {
            "doc_id": doc_id,
            "title": info["title"],
            "safe_filename": safe_filename,
            "detected_format": info["detected_format"],
            "pages": info["pages"],
            "blurred": info["blurred"],
            "cookie_source": cookie_source_name,
            "cache": "MISS",
            "preview_pdf_url": f"/api/file/{doc_id}?fmt=pdf&inline=1",
            "download_auto_url": f"/api/file/{doc_id}?fmt=auto",
            "download_pdf_url": f"/api/file/{doc_id}?fmt=pdf",
            "download_docx_url": f"/api/file/{doc_id}?fmt=docx",
        }
        meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
        engine.total_exported += 1
        return meta
    finally:
        if context:
            try:
                await asyncio.wait_for(context.close(), timeout=4)
            except Exception:
                pass


_ACTIVE_USER_PREVIEW_TASKS: dict[int, asyncio.Task] = {}


def cancel_user_preview_task(user_id: int) -> bool:
    task = _ACTIVE_USER_PREVIEW_TASKS.pop(user_id, None)
    if task and not task.done():
        task.cancel()
        return True
    return False


@app.post("/api/preview/cancel")
async def api_cancel_preview(request: Request):
    user = get_current_user(request)
    verify_csrf(request, user)
    cancelled = cancel_user_preview_task(user["id"])
    return {"ok": True, "cancelled": cancelled}


async def _watch_client_disconnect(request: Request) -> None:
    while True:
        if await request.is_disconnected():
            return
        await asyncio.sleep(0.25)


async def render_or_fetch_studocu_document(
    req: PreviewRequest,
    request: Request | None = None,
    user_id: int | None = None,
) -> dict[str, Any]:
    cookie_source_name = "none"
    cookie_list: list[dict[str, Any]] = []
    if req.cookies_json and req.cookies_json.strip():
        try:
            cookie_list = parse_flexible_cookies(req.cookies_json)
            cookie_source_name = "user_supplied"
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    else:
        cookie_source_name, cookie_list = engine.pick_next_server_cookies()

    engine.cleanup_expired_cache()
    doc_id = engine.get_doc_id(req.url.strip(), bool(cookie_list))
    pdf_path = CACHE_DIR / f"{doc_id}.pdf"
    docx_path = CACHE_DIR / f"{doc_id}.docx"
    meta_path = CACHE_DIR / f"{doc_id}.json"

    if (
        not req.force_refresh
        and pdf_path.exists()
        and docx_path.exists()
        and meta_path.exists()
    ):
        engine.total_cache_hits += 1
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["cache"] = "HIT"
        return meta

    # Nếu khách đang có 1 tiến trình tải cũ chưa xong -> Dừng ngay tiến trình cũ trước khi chạy tiến trình mới
    if user_id is not None:
        cancel_user_preview_task(user_id)

    async with engine._semaphore:
        last_error: str = "Hết thời gian chờ phản hồi từ Studocu."
        for attempt in range(1, 3):
            if request and await request.is_disconnected():
                logger.info("Khách đã hủy tải tài liệu trước khi bắt đầu lượt %d: %s", attempt, req.url)
                raise HTTPException(status_code=499, detail="Đã dừng tiến trình tải tài liệu.")

            render_task = asyncio.create_task(
                asyncio.wait_for(
                    _render_single_attempt(
                        req=req,
                        cookie_list=cookie_list,
                        cookie_source_name=cookie_source_name,
                        doc_id=doc_id,
                        pdf_path=pdf_path,
                        docx_path=docx_path,
                        meta_path=meta_path,
                        attempt=attempt,
                    ),
                    timeout=55.0,
                )
            )
            if user_id is not None:
                _ACTIVE_USER_PREVIEW_TASKS[user_id] = render_task
            disconnect_task = (
                asyncio.create_task(_watch_client_disconnect(request))
                if request is not None
                else None
            )

            try:
                if disconnect_task is not None:
                    done, pending = await asyncio.wait(
                        {render_task, disconnect_task},
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    if disconnect_task in done and render_task not in done:
                        render_task.cancel()
                        try:
                            await render_task
                        except (asyncio.CancelledError, Exception):
                            pass
                        logger.info("Khách đã xóa link/hủy tải giữa chừng — đã dừng tiến trình ngay lập tức: %s", req.url)
                        raise HTTPException(status_code=499, detail="Đã dừng tiến trình tải tài liệu.")
                    disconnect_task.cancel()
                    try:
                        await disconnect_task
                    except (asyncio.CancelledError, Exception):
                        pass
                return await render_task
            except HTTPException:
                raise
            except asyncio.TimeoutError:
                last_error = "Trang Studocu phản hồi quá lâu hoặc phiên kết nối đã hết hạn."
                logger.warning("Quá thời gian chờ 55s (lần %d) -> Tự khởi động lại trình duyệt", attempt)
                await engine.force_restart_browser()
            except asyncio.CancelledError:
                logger.info("Đã hủy tiến trình tải tài liệu theo yêu cầu khách: %s", req.url)
                raise HTTPException(status_code=499, detail="Đã dừng tiến trình tải tài liệu.")
            except Exception as exc:
                last_error = str(exc)
                logger.warning("Lỗi tải tài liệu (lần %d): %s", attempt, exc)
                if any(k in last_error.lower() for k in ("closed", "crash", "disconnected", "target")):
                    await engine.force_restart_browser()
                await asyncio.sleep(1.0)
            finally:
                if user_id is not None and _ACTIVE_USER_PREVIEW_TASKS.get(user_id) is render_task:
                    _ACTIVE_USER_PREVIEW_TASKS.pop(user_id, None)
                if disconnect_task and not disconnect_task.done():
                    disconnect_task.cancel()
                if not render_task.done():
                    render_task.cancel()

        raise HTTPException(
            status_code=504,
            detail=(
                "Không thể tải tài liệu lúc này (Ví của bạn KHÔNG bị trừ tiền). "
                "Nguyên nhân thường do phiên đăng nhập Studocu đã hết hạn sau thời gian dài hoặc tài liệu đang bị giới hạn truy cập. "
                f"Chi tiết: {last_error}"
            ),
        )


@app.post("/api/preview")
async def api_preview_document(req: PreviewRequest, request: Request):
    user = get_current_user(request)
    verify_csrf(request, user)
    check_rate_limit(f"download_user:{user['id']}", max_requests=12, window_seconds=60)

    clean_url = req.url.strip()
    parsed = urlparse(clean_url)
    host = parsed.netloc.lower()
    if parsed.scheme not in ("http", "https") or not (
        host == "studocu.vn"
        or host.endswith(".studocu.vn")
        or host == "studocu.com"
        or host.endswith(".studocu.com")
    ):
        raise HTTPException(
            status_code=400,
            detail="Vui lòng dán đúng đường dẫn tài liệu từ studocu.vn hoặc studocu.com.",
        )

    cfg = get_all_settings()
    price_vnd = int(cfg.get("download_price_vnd", "5000") or 5000)

    has_cookie = bool(req.cookies_json and req.cookies_json.strip()) or bool(engine.list_cookie_sources())
    prospective_doc_id = engine.get_doc_id(clean_url, has_cookie)

    conn = get_db_connection()
    try:
        already_unlocked = conn.execute(
            "SELECT id, cost_vnd FROM user_downloads WHERE user_id = ? AND doc_id = ?",
            (user["id"], prospective_doc_id),
        ).fetchone()
        fresh_user = conn.execute("SELECT balance_vnd FROM users WHERE id = ?", (user["id"],)).fetchone()
        current_balance = int(fresh_user["balance_vnd"]) if fresh_user else 0
    finally:
        conn.close()

    if not already_unlocked and current_balance < price_vnd:
        raise HTTPException(
            status_code=402,
            detail=(
                f"Số dư ví của bạn hiện là {current_balance:,}đ (Phí tải: {price_vnd:,}đ). "
                f"Vui lòng nạp thêm tiền vào ví để tải tài liệu này."
            ),
        )

    meta = await render_or_fetch_studocu_document(req, request=request, user_id=user["id"])
    if await request.is_disconnected():
        raise HTTPException(status_code=499, detail="Đã dừng tiến trình tải tài liệu.")
    actual_doc_id = meta["doc_id"]

    now = int(time.time())
    conn = get_db_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        unlocked_row = conn.execute(
            "SELECT id FROM user_downloads WHERE user_id = ? AND doc_id = ?",
            (user["id"], actual_doc_id),
        ).fetchone()

        u_row = conn.execute("SELECT balance_vnd FROM users WHERE id = ?", (user["id"],)).fetchone()
        bal = int(u_row["balance_vnd"])

        if unlocked_row:
            charged_vnd = 0
            new_balance = bal
        else:
            if bal < price_vnd:
                conn.execute("ROLLBACK")
                raise HTTPException(
                    status_code=402,
                    detail="Số dư ví không đủ để hoàn tất thanh toán. Vui lòng nạp thêm tiền vào ví.",
                )
            charged_vnd = price_vnd
            new_balance = bal - charged_vnd
            conn.execute("UPDATE users SET balance_vnd = ? WHERE id = ?", (new_balance, user["id"]))
            conn.execute(
                """
                INSERT INTO user_downloads (user_id, doc_id, doc_url, doc_title, detected_format, pages, cost_vnd, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user["id"],
                    actual_doc_id,
                    clean_url,
                    meta["title"],
                    meta["detected_format"],
                    int(meta["pages"]),
                    charged_vnd,
                    now,
                ),
            )
            if charged_vnd > 0:
                tx_ref = f"DL_{user['id']}_{actual_doc_id}_{now}"
                conn.execute(
                    """
                    INSERT INTO wallet_transactions
                    (user_id, tx_type, amount_vnd, balance_after_vnd, reference_id, description, created_at)
                    VALUES (?, 'DOWNLOAD_DOC', ?, ?, ?, ?, ?)
                    """,
                    (
                        user["id"],
                        -charged_vnd,
                        new_balance,
                        tx_ref,
                        f"Tải tài liệu: {meta['title'][:65]}",
                        now,
                    ),
                )
        conn.execute("COMMIT")
    except HTTPException:
        raise
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise HTTPException(status_code=500, detail="Không thể xử lý giao dịch lúc này. Vui lòng thử lại.")
    finally:
        conn.close()

    meta["charged_vnd"] = charged_vnd
    meta["balance_after_vnd"] = new_balance
    meta["already_unlocked"] = bool(charged_vnd == 0 and already_unlocked)
    return meta


@app.get("/api/file/{doc_id}")
async def api_get_file(
    doc_id: str,
    request: Request,
    fmt: str = Query("auto", pattern="^(auto|pdf|docx)$"),
    inline: int = Query(0),
):
    user = get_current_user(request)
    safe_id = re.sub(r"[^a-zA-Z0-9_-]", "", doc_id)

    conn = get_db_connection()
    try:
        unlocked = conn.execute(
            "SELECT id FROM user_downloads WHERE user_id = ? AND doc_id = ?",
            (user["id"], safe_id),
        ).fetchone()
    finally:
        conn.close()

    if not unlocked and not user["is_admin"]:
        raise HTTPException(
            status_code=403,
            detail="Bạn chưa mở khóa tài liệu này. Vui lòng dán đường dẫn và bấm Tải tài liệu.",
        )

    meta_path = CACHE_DIR / f"{safe_id}.json"
    if not meta_path.exists():
        raise HTTPException(status_code=404, detail="Bản lưu tạm đã hết hạn, bạn hãy dán lại link để tải lại miễn phí (0đ).")

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    target_fmt = meta.get("detected_format", "pdf") if fmt == "auto" else fmt

    if target_fmt == "docx":
        file_path = CACHE_DIR / f"{safe_id}.docx"
        media_type = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        ext = "docx"
    else:
        file_path = CACHE_DIR / f"{safe_id}.pdf"
        media_type = "application/pdf"
        ext = "pdf"

    if not file_path.exists():
        raise HTTPException(status_code=404, detail="Tệp tài liệu đã hết thời gian lưu tạm, bạn hãy dán lại link để tải lại miễn phí (0đ).")

    filename = f"{meta.get('safe_filename', safe_id)}.{ext}"
    disposition = "inline" if inline == 1 else "attachment"
    return FileResponse(
        path=str(file_path),
        media_type=media_type,
        filename=filename if disposition == "attachment" else None,
        content_disposition_type=disposition,
    )


@app.get("/logo.png")
async def serve_brand_logo():
    logo_path = BASE_DIR / "web" / "logo.png"
    if not logo_path.exists():
        raise HTTPException(status_code=404, detail="Không tìm thấy logo.")
    return FileResponse(path=str(logo_path), media_type="image/png")


@app.get("/", response_class=HTMLResponse)
async def index():
    return HTMLResponse(
        (BASE_DIR / "web" / "index.html").read_text(encoding="utf-8"),
        headers={"Cache-Control": "no-cache"},
    )


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    uvicorn.run(app, host="0.0.0.0", port=port)
