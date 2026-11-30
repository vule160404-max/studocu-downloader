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
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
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
DEFAULT_COOKIES_FILE = BASE_DIR / "cookies.json"
DB_PATH = DATA_DIR / "studocu_vault.db"
SECRET_KEY_FILE = DATA_DIR / ".secret_key"
GAS_TEMPLATE_FILE = BASE_DIR / "google_apps_script_cake.gs"

COOKIES_POOL_DIR.mkdir(parents=True, exist_ok=True)
CACHE_DIR.mkdir(parents=True, exist_ok=True)
DATA_DIR.mkdir(parents=True, exist_ok=True)

MAX_CONCURRENT_JOBS = int(os.environ.get("STUDOCU_MAX_CONCURRENCY", "2"))
CACHE_TTL_SECONDS = int(os.environ.get("STUDOCU_CACHE_TTL", str(24 * 3600)))

# ==============================================================================
# 1. CẤU HÌNH BẢO MẬT & CƠ SỞ DỮ LIỆU SQLITE ACID (WALLET + AUTH + CAKE BANK)
# ==============================================================================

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

# Chống Brute-Force Login / Webhook theo IP trong RAM
_RATE_LIMIT_STORE: dict[str, list[float]] = {}


def check_rate_limit(bucket_key: str, max_requests: int, window_seconds: int) -> None:
    now = time.time()
    timestamps = _RATE_LIMIT_STORE.get(bucket_key, [])
    timestamps = [ts for ts in timestamps if now - ts < window_seconds]
    if len(timestamps) >= max_requests:
        raise HTTPException(
            status_code=429,
            detail=f"Thao tác quá nhanh. Vui lòng thử lại sau {window_seconds} giây để đảm bảo an toàn bảo mật.",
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
            """
        )

        # Khởi tạo cấu hình mặc định cho cổng thanh toán Cake by VPBank & Giá tải tài liệu
        default_webhook_secret = os.environ.get("CAKE_WEBHOOK_SECRET", "").strip() or secrets.token_hex(20)
        defaults = {
            "cake_bank_bin": os.environ.get("CAKE_BANK_BIN", "546034"),  # Mã chuẩn VietQR Cake by VPBank
            "cake_bank_name": os.environ.get("CAKE_BANK_NAME", "CAKE by VPBank"),
            "cake_account_no": os.environ.get("CAKE_ACCOUNT_NO", "0987654321"),  # Số TK Cake (SĐT)
            "cake_account_name": os.environ.get("CAKE_ACCOUNT_NAME", "CHU TAI KHOAN CAKE"),
            "download_price_vnd": os.environ.get("DOWNLOAD_PRICE_VND", "5000"),  # 5.000đ / 1 tài liệu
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
        raise HTTPException(status_code=403, detail="Lỗi xác thực bảo mật CSRF Token. Vui lòng tải lại trang.")


def send_password_reset_email(to_email: str, username: str, reset_link: str) -> tuple[bool, str]:
    """
    Hỗ trợ 2 cơ chế gửi mail khôi phục mật khẩu:
    1. Bắn qua Google Apps Script Web App (Miễn phí 100%, không cần cấu hình App Password phức tạp).
    2. Gửi trực tiếp qua SMTP Gmail (nếu chủ web điền SMTP_USER & SMTP_PASS).
    """
    cfg = get_all_settings()
    gas_mailer_url = cfg.get("gas_mailer_url", "").strip()
    webhook_secret = cfg.get("webhook_secret", "").strip()

    # Ưu tiên 1: Gửi qua Google Apps Script doPost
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
                resp_text = resp.read().decode("utf-8", errors="ignore")
                logger.info("Đã gửi email khôi phục qua Google Apps Script cho %s: %s", to_email, resp_text)
                return True, "google_apps_script"
        except Exception as exc:
            logger.warning("Gửi mail qua GAS thất bại, chuyển sang kiểm tra SMTP: %s", exc)

    # Ưu tiên 2: Gửi qua SMTP truyền thống
    smtp_user = cfg.get("smtp_user", "").strip()
    smtp_pass = cfg.get("smtp_pass", "").strip()
    smtp_host = cfg.get("smtp_host", "smtp.gmail.com").strip()
    smtp_port = int(cfg.get("smtp_port", "587") or 587)

    if smtp_user and smtp_pass:
        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = "[Studocu Vault] Đặt lại mật khẩu tài khoản của bạn"
            msg["From"] = smtp_user
            msg["To"] = to_email
            html_content = f"""
            <div style="font-family:Arial,sans-serif;max-width:540px;margin:0 auto;padding:24px;border:1px solid #e2e8f0;border-radius:12px;">
                <h2 style="color:#0284c7;margin-top:0;">Khôi phục mật khẩu Studocu Vault</h2>
                <p>Xin chào <b>{username}</b>,</p>
                <p>Bạn vừa yêu cầu đặt lại mật khẩu. Nhấn vào nút bên dưới để tạo mật khẩu mới (hiệu lực 30 phút):</p>
                <p style="margin:24px 0;">
                    <a href="{reset_link}" style="background:#0284c7;color:#fff;padding:12px 22px;text-decoration:none;border-radius:8px;font-weight:bold;display:inline-block;">
                        Đổi mật khẩu mới
                    </a>
                </p>
                <p style="font-size:12px;color:#64748b;">Hoặc copy đường dẫn: {reset_link}</p>
            </div>
            """
            msg.attach(MIMEText(html_content, "html", "utf-8"))
            with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as server:
                server.starttls()
                server.login(smtp_user, smtp_pass)
                server.sendmail(smtp_user, [to_email], msg.as_string())
            logger.info("Đã gửi email khôi phục mật khẩu qua SMTP cho %s", to_email)
            return True, "smtp"
        except Exception as exc:
            logger.error("Lỗi gửi SMTP: %s", exc)
            return False, f"Lỗi SMTP: {exc}"

    logger.warning("Chưa cấu hình GAS Mailer URL hoặc SMTP. Link khôi phục của %s: %s", to_email, reset_link)
    return False, "local_log_only"


def credit_user_wallet_atomic(
    deposit_code: str,
    amount_vnd: int,
    bank_tx_id: str,
    description: str,
) -> dict[str, Any]:
    """
    Cộng tiền vào ví khách hàng đảm bảo chuẩn ACID & Idempotency (Chống cộng trùng giao dịch 100%).
    """
    if amount_vnd <= 0:
        raise ValueError("Số tiền nạp phải lớn hơn 0đ.")

    clean_code = deposit_code.strip().upper()
    clean_tx_id = bank_tx_id.strip()
    now = int(time.time())

    conn = get_db_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")

        # 1. Kiểm tra Idempotency: Mã giao dịch ngân hàng này đã từng được xử lý chưa?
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
                "amount_vnd": existing_tx["amount_vnd"],
                "balance_after_vnd": existing_tx["balance_after_vnd"],
            }

        # 2. Tìm tài khoản người dùng theo mã nạp tiền (VD: SDU1001)
        user_row = conn.execute(
            "SELECT id, username, email, balance_vnd FROM users WHERE UPPER(deposit_code) = ?",
            (clean_code,),
        ).fetchone()
        if not user_row:
            conn.execute("ROLLBACK")
            raise LookupError(f"Không tìm thấy người dùng có mã nạp tiền {clean_code}")

        new_balance = int(user_row["balance_vnd"]) + int(amount_vnd)

        # 3. Cập nhật số dư ví & ghi sổ cái giao dịch trong cùng 1 Transaction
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
# 2. ENGINE TRÍCH XUẤT STUDOCU CHẤT LƯỢNG CAO (GIỮ NGUYÊN 100% LOGIC GỐC)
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
                "Bạn đang dùng bản 'Encrypted Backup' (mã hóa có mật khẩu) của tiện ích HotCleaner Cookie-Editor. "
                "Cách khắc phục: Trong tiện ích Cookie-Editor, bỏ chọn password/encryption và chọn 'Export as JSON', "
                "HOẶC nhấn F12 trên tab Studocu -> tab Network -> copy dòng 'Cookie:' dán thẳng vào đây!"
            )
        if isinstance(data, dict) and "cookies" in data and isinstance(data["cookies"], list):
            return normalize_cookies(data["cookies"])
        if isinstance(data, list):
            return normalize_cookies(data)
        raise ValueError("JSON không chứa danh sach cookie hợp lệ.")

    if text.lower().startswith("cookie:"):
        text = text.split(":", 1)[1].strip()

    pairs = [p.strip() for p in text.split(";") if "=" in p]
    if not pairs:
        raise ValueError("Không nhận diện được định dạng Cookie JSON hoặc chuỗi 'name=value; ...'")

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
                logger.info("Khởi động trình duyệt Chromium Offscreen (chống WAF Access Blocked)...")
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
                        logger.warning(
                            "Chưa tải binary Chromium của Playwright. Đang tự động chạy 'python -m playwright install chromium'..."
                        )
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
            if self._browser and self._browser.is_connected():
                await self._browser.close()
            if self._playwright:
                await self._playwright.stop()

    def list_cookie_sources(self) -> list[Path]:
        sources: list[Path] = []
        if DEFAULT_COOKIES_FILE.exists():
            sources.append(DEFAULT_COOKIES_FILE)
        for p in sorted(COOKIES_POOL_DIR.glob("*.json")):
            sources.append(p)
        return sources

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
            logger.warning("Không đọc được file cookie %s: %s", chosen, exc)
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


app = FastAPI(title="Studocu Vault - Cổng Tải Tài Liệu & Ví Thanh Toán Cake Bank", lifespan=lifespan)


# ==============================================================================
# 3. SCHEMAS & API XÁC THỰC (ĐĂNG KÝ, ĐĂNG NHẬP, QUÊN MẬT KHẨU, VÍ TIỀN)
# ==============================================================================

class RegisterRequest(BaseModel):
    email: str
    username: str
    password: str
    confirm_password: str


class LoginRequest(BaseModel):
    identifier: str  # Email hoặc Username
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
    note: str = "Admin nạp/test thủ công"


def set_auth_cookie(response: Response, raw_token: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        path="/",
    )


@app.post("/api/auth/register")
async def api_register(req: RegisterRequest, request: Request, response: Response):
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit(f"register:{client_ip}", max_requests=8, window_seconds=60)

    email = req.email.strip().lower()
    username = req.username.strip()

    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
        raise HTTPException(status_code=400, detail="Địa chỉ Email không hợp lệ.")
    if not re.match(r"^[a-zA-Z0-9_.-]{3,28}$", username):
        raise HTTPException(
            status_code=400,
            detail="Username phải từ 3-28 ký tự và chỉ chứa chữ cái, chữ số hoặc dấu gạch dưới (_).",
        )
    if len(req.password) < 6:
        raise HTTPException(status_code=400, detail="Mật khẩu phải có ít nhất 6 ký tự.")
    if req.password != req.confirm_password:
        raise HTTPException(status_code=400, detail="Mật khẩu và Xác nhận mật khẩu không trùng khớp.")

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
                raise HTTPException(status_code=400, detail="Email này đã được đăng ký.")
            raise HTTPException(status_code=400, detail="Username này đã có người sử dụng.")

        # Tài khoản đầu tiên đăng ký trên hệ thống mặc định được cấp quyền Admin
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
        # Tạo mã nạp tiền ngắn gọn, duy nhất cho từng ví (VD: SDU1001, SDU1002...)
        deposit_code = f"SDU{1000 + user_id}"
        conn.execute("UPDATE users SET deposit_code = ? WHERE id = ?", (deposit_code, user_id))
        conn.execute("COMMIT")
    except HTTPException:
        raise
    except Exception as exc:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise HTTPException(status_code=500, detail=f"Không thể tạo tài khoản: {exc}")
    finally:
        conn.close()

    raw_token, csrf_token = create_user_session(user_id, client_ip)
    set_auth_cookie(response, raw_token)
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
    client_ip = request.client.host if request.client else "unknown"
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
        raise HTTPException(status_code=401, detail="Tài khoản hoặc mật khẩu không chính xác.")

    raw_token, csrf_token = create_user_session(user_row["id"], client_ip)
    set_auth_cookie(response, raw_token)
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
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit(f"forgot:{client_ip}", max_requests=5, window_seconds=60)

    email = req.email.strip().lower()
    conn = get_db_connection()
    try:
        user_row = conn.execute("SELECT id, username, email FROM users WHERE email = ?", (email,)).fetchone()
        if not user_row:
            # Trả về thông báo chung để chống dò quét email
            return {
                "ok": True,
                "message": "Nếu email tồn tại trong hệ thống, link đặt lại mật khẩu đã được gửi vào hộp thư của bạn.",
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

    base_url = str(request.base_url).rstrip("/")
    reset_link = f"{base_url}/?reset_token={raw_reset_token}"
    sent_ok, delivery_method = send_password_reset_email(user_row["email"], user_row["username"], reset_link)

    resp_data: dict[str, Any] = {
        "ok": True,
        "delivery_method": delivery_method,
        "message": (
            "Đã gửi link đổi mật khẩu về Email của bạn! Vui lòng kiểm tra hộp thư đến (hoặc mục Spam)."
            if sent_ok
            else "Đã tạo link khôi phục mật khẩu. (Chế độ Local/Chưa kết nối GAS Mailer: Bấm trực tiếp vào link khôi phục bên dưới)."
        ),
    }
    if not sent_ok:
        # Hỗ trợ chủ web / khách test ngay trên localhost khi chưa gắn URL Google Apps Script Mailer
        resp_data["dev_reset_link"] = reset_link
    return resp_data


@app.post("/api/auth/reset-password")
async def api_reset_password(req: ResetPasswordRequest, request: Request):
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit(f"reset:{client_ip}", max_requests=6, window_seconds=60)

    if len(req.new_password) < 6:
        raise HTTPException(status_code=400, detail="Mật khẩu mới phải từ 6 ký tự trở lên.")
    if req.new_password != req.confirm_password:
        raise HTTPException(status_code=400, detail="Mật khẩu mới và Xác nhận mật khẩu không khớp.")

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
                detail="Link đặt lại mật khẩu không hợp lệ hoặc đã hết hạn (30 phút). Vui lòng yêu cầu link mới.",
            )

        new_hash = hash_password(req.new_password)
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, row["user_id"]))
        conn.execute("UPDATE password_resets SET used = 1 WHERE token_hash = ?", (token_hash,))
        # Thu hồi toàn bộ phiên đăng nhập cũ để bảo mật tuyệt đối sau khi đổi mật khẩu
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (row["user_id"],))
        conn.execute("COMMIT")
    except HTTPException:
        raise
    except Exception as exc:
        conn.execute("ROLLBACK")
        raise HTTPException(status_code=500, detail=str(exc))
    finally:
        conn.close()

    return {"ok": True, "message": "Đổi mật khẩu thành công! Bạn có thể đăng nhập bằng mật khẩu mới ngay bây giờ."}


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
# 4. WEBHOOK NGÂN HÀNG CAKE (GOOGLE APPS SCRIPT) & QUẢN TRỊ ADMIN
# ==============================================================================

@app.post("/api/webhook/cake-gas")
async def api_webhook_cake_gas(
    request: Request,
    x_cake_timestamp: str | None = Header(default=None),
    x_cake_signature: str | None = Header(default=None),
    x_webhook_secret: str | None = Header(default=None),
):
    """
    Endpoint bảo mật nhận thông báo chuyển khoản ngân hàng Cake từ Google Apps Script.
    Xác thực chữ ký HMAC-SHA256 hoặc khóa bí mật, chống giả mạo và chống cộng tiền trùng lặp (Idempotent).
    """
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit(f"webhook:{client_ip}", max_requests=60, window_seconds=60)

    raw_bytes = await request.body()
    raw_str = raw_bytes.decode("utf-8", errors="replace")
    cfg = get_all_settings()
    secret = cfg.get("webhook_secret", "").strip()

    if not secret:
        raise HTTPException(status_code=500, detail="Webhook secret chưa được khởi tạo.")

    # Xác thực chữ ký HMAC-SHA256 (Ưu tiên) hoặc X-Webhook-Secret
    verified = False
    if x_cake_timestamp and x_cake_signature:
        try:
            ts_int = int(x_cake_timestamp)
            if abs(int(time.time()) - ts_int) <= 600:  # Chống Replay Attack quá 10 phút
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
        logger.warning("Từ chối request Webhook Cake không hợp lệ từ IP %s", client_ip)
        raise HTTPException(status_code=403, detail="Chữ ký bảo mật HMAC hoặc Webhook Secret không hợp lệ.")

    try:
        payload = json.loads(raw_str)
    except Exception:
        raise HTTPException(status_code=400, detail="Payload JSON không hợp lệ.")

    deposit_code = str(payload.get("deposit_code", "")).strip().upper()
    content_text = str(payload.get("content", "")).strip()

    if not deposit_code and content_text:
        m = re.search(r"\b(SDU[A-Z0-9]{3,12})\b", content_text, re.IGNORECASE)
        if m:
            deposit_code = m.group(1).upper()

    if not deposit_code:
        raise HTTPException(status_code=400, detail="Không tìm thấy mã nạp tiền (SDU...) trong giao dịch.")

    try:
        amount_vnd = int(payload.get("amount", 0))
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="Số tiền giao dịch không hợp lệ.")

    if amount_vnd < 1000:
        raise HTTPException(status_code=400, detail="Số tiền nạp tối thiểu là 1.000đ.")

    bank_tx_id = str(payload.get("bank_tx_id", "")).strip()
    if not bank_tx_id:
        bank_tx_id = "GAS_" + hashlib.sha256(raw_bytes).hexdigest()[:24]

    try:
        result = credit_user_wallet_atomic(
            deposit_code=deposit_code,
            amount_vnd=amount_vnd,
            bank_tx_id=bank_tx_id,
            description=f"Nạp tự động Cake Bank ({bank_tx_id})",
        )
        logger.info("Webhook Cake Bank xử lý thành công: %s", result)
        return result
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except Exception as exc:
        logger.error("Lỗi xử lý Webhook Cake: %s", exc)
        raise HTTPException(status_code=500, detail=str(exc))


@app.get("/api/admin/config")
async def api_admin_get_config(request: Request):
    user = get_current_user(request)
    if not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Chỉ tài khoản Quản trị viên (Admin) mới có quyền truy cập.")
    cfg = get_all_settings()
    gas_code = GAS_TEMPLATE_FILE.read_text(encoding="utf-8") if GAS_TEMPLATE_FILE.exists() else ""
    return {
        "ok": True,
        "settings": cfg,
        "gas_script_template": gas_code,
    }


@app.post("/api/admin/config")
async def api_admin_save_config(req: AdminBankSettingsRequest, request: Request):
    user = get_current_user(request)
    if not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Chỉ tài khoản Quản trị viên (Admin) mới có quyền thay đổi.")
    verify_csrf(request, user)

    if req.download_price_vnd < 0:
        raise HTTPException(status_code=400, detail="Giá tải tài liệu không được âm.")

    update_settings(
        {
            "cake_bank_bin": req.cake_bank_bin.strip() or "546034",
            "cake_bank_name": req.cake_bank_name.strip() or "CAKE by VPBank",
            "cake_account_no": req.cake_account_no.strip(),
            "cake_account_name": req.cake_account_name.strip().upper(),
            "download_price_vnd": str(req.download_price_vnd),
            "gas_mailer_url": req.gas_mailer_url.strip(),
            "smtp_user": req.smtp_user.strip(),
            "smtp_pass": req.smtp_pass.strip(),
        }
    )
    return {"ok": True, "message": "Đã lưu cấu hình Ngân hàng Cake & Giá tải tài liệu!"}


@app.post("/api/admin/manual-topup")
async def api_admin_manual_topup(req: AdminManualTopupRequest, request: Request):
    user = get_current_user(request)
    if not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Chỉ Admin mới có quyền cộng số dư thủ công.")
    verify_csrf(request, user)

    tx_id = f"ADMIN_{int(time.time())}_{secrets.token_hex(4)}"
    try:
        res = credit_user_wallet_atomic(
            deposit_code=req.deposit_code,
            amount_vnd=req.amount_vnd,
            bank_tx_id=tx_id,
            description=req.note.strip() or "Admin nạp tiền",
        )
        return res
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


# ==============================================================================
# 5. API TẢI TÀI LIỆU STUDOCU CÓ KHẤU TRỪ SỐ DƯ VÍ AN TOÀN (ATOMIC DEDUCTION)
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
        "cookie_files": [p.name for p in sources],
        "max_concurrency": MAX_CONCURRENT_JOBS,
        "cached_pdfs": len(cached_pdfs),
        "total_exported": engine.total_exported,
        "total_cache_hits": engine.total_cache_hits,
        "download_price_vnd": int(cfg.get("download_price_vnd", "5000") or 5000),
    }


@app.post("/api/cookie-pool")
async def api_add_cookie_to_pool(req: CookiePoolUploadRequest, request: Request):
    user = get_current_user(request)
    if not user["is_admin"]:
        raise HTTPException(status_code=403, detail="Chỉ Admin mới có quyền cập nhật Cookie Pool của Server.")
    verify_csrf(request, user)

    safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", req.account_label.strip()) or "account"
    try:
        normalized = parse_flexible_cookies(req.cookies_json)
        if not normalized:
            raise ValueError("Không tìm thấy cookie hợp lệ.")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    target_path = COOKIES_POOL_DIR / f"{safe_label}.json"
    target_path.write_text(json.dumps(normalized, indent=2, ensure_ascii=False), encoding="utf-8")
    return {
        "ok": True,
        "saved_file": target_path.name,
        "cookie_count": len(normalized),
        "total_pool_accounts": len(engine.list_cookie_sources()),
    }


async def render_or_fetch_studocu_document(req: PreviewRequest) -> dict[str, Any]:
    """
    Hàm lõi trích xuất PDF + Word (.docx) từ Studocu bằng Chromium Offscreen.
    Chỉ được gọi sau khi đã kiểm tra số dư ví của khách hàng.
    """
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

    async with engine._semaphore:
        last_error: Exception | None = None
        for attempt in range(1, 3):
            context: BrowserContext | None = None
            try:
                browser = await engine.ensure_browser()
                context = await browser.new_context(
                    viewport={"width": 1440, "height": 1080},
                )
                await context.add_init_script(
                    "Object.defineProperty(navigator, 'webdriver', {get: () => undefined});"
                )
                if cookie_list:
                    await context.add_cookies(cookie_list)

                page = await context.new_page()
                logger.info("[Preview Attempt %d] Đang tải Studocu: %s (cookie=%s)", attempt, req.url, cookie_source_name)
                await page.goto(req.url.strip(), wait_until="domcontentloaded", timeout=60000)

                page_title = await page.title()
                if "Access Blocked" in page_title or "Just a moment" in page_title:
                    raise RuntimeError(
                        f"WAF Studocu tạm chặn request (Title: {page_title}). Hãy cập nhật Cookie có cf_clearance mới nhất."
                    )

                await page.wait_for_selector("div[data-page-index], .pf, #page-container", timeout=35000)

                try:
                    btn = page.locator("button#onetrust-accept-btn-handler")
                    if await btn.is_visible(timeout=2000):
                        await btn.click()
                except Exception:
                    pass

                wrapper_mode = await page.locator("#page-container > div[data-page-index]").count()
                if wrapper_mode > 0:
                    page_wrappers = page.locator("#page-container > div[data-page-index]")
                else:
                    page_wrappers = page.locator("#page-container .pf")

                total_pages = await page_wrappers.count()
                captured_pf_html: list[str] = []
                for idx in range(total_pages):
                    item = page_wrappers.nth(idx)
                    await item.scroll_into_view_if_needed()
                    await page.wait_for_timeout(320)
                    pf_html = await item.evaluate(
                        """(el) => {
                            const pf = el.classList.contains('pf') ? el : el.querySelector('.pf');
                            return pf ? pf.outerHTML : '';
                        }"""
                    )
                    if pf_html:
                        captured_pf_html.append(pf_html)

                try:
                    await page.wait_for_load_state("networkidle", timeout=10000)
                except Exception:
                    pass

                info = await page.evaluate(INSPECT_AND_CLEAN_JS, captured_pf_html)
                if info["pages"] == 0:
                    raise HTTPException(
                        status_code=422,
                        detail="Không tìm thấy trang tài liệu (.pf / div[data-page-index]) trên URL này.",
                    )

                await page.emulate_media(media="screen")
                clean_pages = page.locator("#studocu-clean-print-root .pf")
                clean_count = await clean_pages.count()
                page_screenshots: list[bytes] = []
                for idx in range(clean_count):
                    try:
                        shot = await clean_pages.nth(idx).screenshot(type="jpeg", quality=90)
                        page_screenshots.append(shot)
                    except Exception:
                        page_screenshots.append(b"")

                build_docx_from_pages(
                    title=info["title"],
                    page_texts=info["page_texts"],
                    page_screenshots=page_screenshots,
                    out_docx_path=docx_path,
                )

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

            except HTTPException:
                raise
            except Exception as exc:
                last_error = exc
                logger.warning("Lỗi khi tạo xem trước (attempt %d): %s", attempt, exc)
                await asyncio.sleep(1.5)
            finally:
                if context:
                    try:
                        await context.close()
                    except Exception:
                        pass

        raise HTTPException(
            status_code=500,
            detail=f"Không thể tải tài liệu sau 2 lần thử. Bạn KHÔNG bị trừ tiền. Chi tiết: {last_error}",
        )


@app.post("/api/preview")
async def api_preview_document(req: PreviewRequest, request: Request):
    """
    Xử lý tải tài liệu Studocu có bảo vệ bằng Ví tiền:
    1. Bắt buộc đăng nhập & xác thực CSRF.
    2. Nếu tài liệu này user đã mua trước đó -> Cho phép tải lại MIỄN PHÍ (0đ).
    3. Nếu chưa mua -> Kiểm tra số dư >= giá tải. Nếu thiếu tiền -> Báo lỗi 402 yêu cầu nạp ví Cake Bank.
    4. Tải & xuất file thành công mới trừ tiền trong DB (nếu Studocu lỗi -> Không trừ tiền của khách).
    """
    user = get_current_user(request)
    verify_csrf(request, user)

    clean_url = req.url.strip()
    parsed = urlparse(clean_url)
    if "studocu." not in parsed.netloc.lower():
        raise HTTPException(
            status_code=400,
            detail="URL phải thuộc studocu.vn hoặc studocu.com (ví dụ: https://www.studocu.vn/vn/document/...)",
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
                f"Số dư ví không đủ để tải tài liệu (Số dư hiện tại: {current_balance:,}đ, "
                f"Phí tải: {price_vnd:,}đ). Vui lòng nạp thêm qua cổng Cake Bank!"
            ),
        )

    # Thực hiện trích xuất tài liệu Studocu
    meta = await render_or_fetch_studocu_document(req)
    actual_doc_id = meta["doc_id"]

    # Khấu trừ số dư Atomic sau khi file PDF & Word đã sẵn sàng 100%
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
                    detail="Số dư ví không đủ tại thời điểm thanh toán. Vui lòng nạp thêm tiền vào ví.",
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
    except Exception as exc:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise HTTPException(status_code=500, detail=f"Lỗi giao dịch ví: {exc}")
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
    """
    Chỉ cho phép người dùng đã đăng nhập và đã mở khóa (thanh toán) tài liệu `doc_id` tải xuống file.
    """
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
            detail="Bạn chưa mở khóa tài liệu này. Vui lòng dán link và bấm Tải tài liệu bằng số dư ví.",
        )

    meta_path = CACHE_DIR / f"{safe_id}.json"
    if not meta_path.exists():
        raise HTTPException(status_code=404, detail="Phiên lưu trữ tài liệu đã hết hạn, vui lòng tải lại link(0đ).")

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
        raise HTTPException(status_code=404, detail=f"Không tìm thấy file .{ext} trong bộ nhớ đệm.")

    filename = f"{meta.get('safe_filename', safe_id)}.{ext}"
    disposition = "inline" if inline == 1 else "attachment"
    return FileResponse(
        path=str(file_path),
        media_type=media_type,
        filename=filename if disposition == "attachment" else None,
        content_disposition_type=disposition,
    )


# ==============================================================================
# 6. GIAO DIỆN FRONTEND HIỆN ĐẠI (HERO BAR -> REDIRECT ĐĂNG KÝ -> VÍ CAKE BANK)
# ==============================================================================

@app.get("/", response_class=HTMLResponse)
async def index():
    return """<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Studocu Vault — Cổng Tải Tài Liệu PDF/Word & Thanh Toán Tự Động Cake Bank</title>
    <style>
        :root {
            --bg: #070b14;
            --bg-elev: #0f172a;
            --card: #131c31;
            --border: #233252;
            --primary: #0ea5e9;
            --primary-hover: #0284c7;
            --cake-pink: #ec4899;
            --cake-grad: linear-gradient(135deg, #ec4899 0%, #8b5cf6 100%);
            --green: #10b981;
            --green-hover: #059669;
            --text: #f8fafc;
            --muted: #94a3b8;
            --danger: #ef4444;
        }
        * { box-sizing: border-box; font-family: 'Inter', system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
        body {
            margin: 0;
            background: radial-gradient(circle at 50% 0%, #172554 0%, var(--bg) 55%);
            color: var(--text);
            min-height: 100vh;
            display: flex;
            flex-direction: column;
        }
        /* Top Navbar */
        .navbar {
            width: 100%;
            max-width: 1120px;
            margin: 0 auto;
            padding: 18px 20px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 16px;
            flex-wrap: wrap;
        }
        .brand {
            display: flex;
            align-items: center;
            gap: 12px;
            font-size: 20px;
            font-weight: 800;
            letter-spacing: -0.02em;
            color: #fff;
            cursor: pointer;
        }
        .brand-icon {
            width: 38px;
            height: 38px;
            border-radius: 10px;
            background: linear-gradient(135deg, #0ea5e9, #6366f1);
            display: flex;
            align-items: center;
            justify-content: center;
            font-weight: 900;
            font-size: 18px;
            box-shadow: 0 8px 20px rgba(14, 165, 233, 0.3);
        }
        .nav-right {
            display: flex;
            align-items: center;
            gap: 10px;
            flex-wrap: wrap;
        }
        .wallet-pill {
            display: inline-flex;
            align-items: center;
            gap: 8px;
            background: rgba(16, 185, 129, 0.14);
            border: 1px solid rgba(16, 185, 129, 0.4);
            color: #34d399;
            padding: 8px 14px;
            border-radius: 999px;
            font-size: 13.5px;
            font-weight: 700;
            cursor: pointer;
        }
        .nav-btn {
            padding: 8px 16px;
            border-radius: 10px;
            border: 1px solid var(--border);
            background: var(--bg-elev);
            color: var(--text);
            font-size: 13.5px;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.15s;
        }
        .nav-btn:hover { border-color: var(--primary); color: #38bdf8; }
        .nav-btn.primary {
            background: var(--primary);
            border-color: var(--primary);
            color: #fff;
        }
        .nav-btn.primary:hover { background: var(--primary-hover); }

        /* Main Container */
        .main-wrap {
            width: 100%;
            max-width: 1040px;
            margin: 0 auto;
            padding: 20px;
            flex: 1;
        }

        /* HERO LANDING - 1 THANH NHẬP LINK DUY NHẤT */
        .hero-section {
            text-align: center;
            padding: 56px 20px 44px;
            max-width: 780px;
            margin: 0 auto;
        }
        .hero-badge {
            display: inline-flex;
            align-items: center;
            gap: 8px;
            padding: 6px 14px;
            border-radius: 999px;
            background: rgba(14, 165, 233, 0.12);
            border: 1px solid rgba(14, 165, 233, 0.3);
            color: #38bdf8;
            font-size: 12.5px;
            font-weight: 600;
            margin-bottom: 18px;
        }
        .hero-title {
            font-size: clamp(28px, 4.5vw, 44px);
            font-weight: 800;
            margin: 0 0 14px;
            line-height: 1.18;
            letter-spacing: -0.025em;
            background: linear-gradient(180deg, #ffffff 0%, #94a3b8 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        .hero-sub {
            color: var(--muted);
            font-size: 15.5px;
            line-height: 1.6;
            margin: 0 auto 32px;
            max-width: 620px;
        }
        .search-bar-box {
            display: flex;
            align-items: center;
            background: #0b1325;
            border: 2px solid #2b3f66;
            border-radius: 16px;
            padding: 8px;
            box-shadow: 0 20px 50px rgba(0, 0, 0, 0.55);
            transition: border-color 0.2s, box-shadow 0.2s;
        }
        .search-bar-box:focus-within {
            border-color: var(--primary);
            box-shadow: 0 0 0 4px rgba(14, 165, 233, 0.2), 0 20px 50px rgba(0, 0, 0, 0.55);
        }
        .search-input {
            flex: 1;
            background: transparent;
            border: none;
            outline: none;
            color: #fff;
            font-size: 16px;
            padding: 14px 18px;
            min-width: 0;
        }
        .search-input::placeholder { color: #64748b; }
        .search-submit-btn {
            background: linear-gradient(135deg, #0ea5e9 0%, #2563eb 100%);
            color: #fff;
            border: none;
            border-radius: 12px;
            padding: 15px 28px;
            font-size: 15.5px;
            font-weight: 700;
            cursor: pointer;
            white-space: nowrap;
            transition: transform 0.12s, opacity 0.15s;
            box-shadow: 0 8px 20px rgba(14, 165, 233, 0.35);
        }
        .search-submit-btn:hover { opacity: 0.94; transform: translateY(-1px); }
        .search-submit-btn:disabled { background: #475569; cursor: not-allowed; box-shadow: none; }
        @media (max-width: 640px) {
            .search-bar-box { flex-direction: column; gap: 10px; padding: 12px; }
            .search-input { width: 100%; padding: 10px 8px; }
            .search-submit-btn { width: 100%; }
        }

        /* Cards & Tabs */
        .card {
            background: var(--card);
            border: 1px solid var(--border);
            border-radius: 16px;
            padding: 26px;
            box-shadow: 0 16px 40px rgba(0, 0, 0, 0.38);
            margin-bottom: 22px;
        }
        .auth-wrapper {
            max-width: 460px;
            margin: 12px auto 40px;
        }
        .auth-tabs {
            display: grid;
            grid-template-columns: 1fr 1fr 1fr;
            gap: 6px;
            background: #0b1120;
            padding: 6px;
            border-radius: 12px;
            border: 1px solid var(--border);
            margin-bottom: 20px;
        }
        .auth-tab-btn {
            padding: 10px 8px;
            border: none;
            border-radius: 8px;
            background: transparent;
            color: var(--muted);
            font-size: 13.5px;
            font-weight: 700;
            cursor: pointer;
            transition: all 0.15s;
        }
        .auth-tab-btn.active {
            background: var(--primary);
            color: #fff;
            box-shadow: 0 4px 12px rgba(14, 165, 233, 0.35);
        }
        .pending-link-alert {
            background: rgba(14, 165, 233, 0.12);
            border: 1px solid rgba(56, 189, 248, 0.4);
            color: #bae6fd;
            padding: 12px 14px;
            border-radius: 10px;
            font-size: 13px;
            line-height: 1.5;
            margin-bottom: 16px;
            word-break: break-all;
        }
        label {
            display: block;
            margin: 14px 0 6px;
            font-size: 13px;
            font-weight: 600;
            color: #cbd5e1;
        }
        input[type="text"], input[type="email"], input[type="password"], input[type="url"], input[type="number"], textarea {
            width: 100%;
            padding: 12px 14px;
            border-radius: 10px;
            border: 1px solid #334155;
            background: #0b1120;
            color: #fff;
            font-size: 14px;
            outline: none;
        }
        input:focus, textarea:focus { border-color: var(--primary); }
        .btn-full {
            width: 100%;
            margin-top: 20px;
            padding: 13px 18px;
            border: none;
            border-radius: 10px;
            background: var(--primary);
            color: #fff;
            font-size: 15px;
            font-weight: 700;
            cursor: pointer;
            transition: background 0.15s;
        }
        .btn-full:hover { background: var(--primary-hover); }
        .btn-cake { background: var(--cake-grad); }
        .alert-box {
            margin-top: 14px;
            padding: 12px 14px;
            border-radius: 10px;
            font-size: 13.5px;
            line-height: 1.5;
            display: none;
        }
        .alert-error { background: rgba(239, 68, 68, 0.15); border: 1px solid rgba(239, 68, 68, 0.4); color: #fca5a5; }
        .alert-success { background: rgba(16, 185, 129, 0.15); border: 1px solid rgba(16, 185, 129, 0.4); color: #6ee7b7; }

        /* Dashboard Sub-navigation */
        .dash-tabs {
            display: flex;
            gap: 10px;
            justify-content: center;
            margin-bottom: 24px;
            flex-wrap: wrap;
        }
        .dash-tab {
            padding: 10px 20px;
            border-radius: 999px;
            border: 1px solid var(--border);
            background: var(--bg-elev);
            color: var(--muted);
            font-size: 14px;
            font-weight: 700;
            cursor: pointer;
        }
        .dash-tab.active {
            background: var(--primary);
            border-color: var(--primary);
            color: #fff;
        }

        /* Cake Payment Grid */
        .grid-2 {
            display: grid;
            grid-template-columns: 1fr 1.15fr;
            gap: 22px;
        }
        @media (max-width: 820px) { .grid-2 { grid-template-columns: 1fr; } }

        .qr-frame {
            background: #fff;
            padding: 16px;
            border-radius: 14px;
            text-align: center;
            max-width: 280px;
            margin: 0 auto;
        }
        .qr-frame img { width: 100%; height: auto; border-radius: 8px; display: block; }
        .copy-row {
            display: flex;
            justify-content: space-between;
            align-items: center;
            background: #0b1120;
            border: 1px solid var(--border);
            padding: 11px 14px;
            border-radius: 10px;
            margin-bottom: 10px;
        }
        .copy-val { font-weight: 700; color: #38bdf8; font-size: 15px; }
        .copy-btn {
            background: #1e293b;
            border: 1px solid #334155;
            color: #e2e8f0;
            padding: 5px 10px;
            border-radius: 6px;
            font-size: 12px;
            cursor: pointer;
        }
        .copy-btn:hover { background: var(--primary); border-color: var(--primary); color: #fff; }

        table { width: 100%; border-collapse: collapse; font-size: 13.5px; }
        th, td { padding: 11px 12px; text-align: left; border-bottom: 1px solid var(--border); }
        th { color: var(--muted); font-weight: 600; font-size: 12.5px; text-transform: uppercase; }

        .preview-frame {
            width: 100%;
            height: 640px;
            border: 1px solid #334155;
            border-radius: 10px;
            background: #fff;
            margin-top: 16px;
        }
        .dl-actions { display: flex; gap: 12px; flex-wrap: wrap; margin-top: 14px; }
        .dl-btn {
            flex: 1;
            min-width: 190px;
            padding: 13px 18px;
            border-radius: 10px;
            text-decoration: none;
            font-weight: 700;
            font-size: 14.5px;
            text-align: center;
            color: #fff;
            background: var(--green);
            display: inline-block;
        }
        .dl-btn.secondary { background: #1e293b; border: 1px solid #334155; }
        .hidden { display: none !important; }
    </style>
</head>
<body>

    <!-- THANH ĐIỀU HƯỚNG TRÊN CÙNG -->
    <header class="navbar">
        <div class="brand" onclick="switchView('home')">
            <div class="brand-icon">S</div>
            <div>
                Studocu Vault
                <span style="display:block;font-size:11.5px;font-weight:500;color:var(--muted);">Tải PDF & Word Gốc • Ví Cake Bank 24/7</span>
            </div>
        </div>

        <!-- Khi chưa đăng nhập -->
        <div class="nav-right" id="navGuest">
            <button class="nav-btn" onclick="openAuthTab('login')">Đăng nhập</button>
            <button class="nav-btn primary" onclick="openAuthTab('register')">Đăng ký tài khoản</button>
        </div>

        <!-- Khi đã đăng nhập -->
        <div class="nav-right hidden" id="navUser">
            <div class="wallet-pill" onclick="switchView('wallet')" title="Bấm để nạp thêm tiền qua Cake Bank">
                <span>Ví của bạn:</span>
                <span id="navBalanceText">0đ</span>
                <span style="background:#10b981;color:#052e16;padding:2px 7px;border-radius:99px;font-size:11px;">+ Nạp</span>
            </div>
            <button class="nav-btn" onclick="switchView('home')">Tải tài liệu</button>
            <button class="nav-btn" onclick="switchView('wallet')">Ví Cake Bank</button>
            <button class="nav-btn hidden" id="navAdminBtn" onclick="switchView('admin')" style="border-color:#ec4899;color:#f472b6;">Cấu hình Admin</button>
            <button class="nav-btn" onclick="logoutUser()">Thoát (<span id="navUsername"></span>)</button>
        </div>
    </header>

    <main class="main-wrap">

        <!-- ================================================================
             VIEW 1: TRANG CHỦ - 1 THANH NHẬP LINK TÀI LIỆU DUY NHẤT
             (Nếu chưa đăng nhập: Paste hoặc bấm Tải -> Tự động nhảy sang Tab Đăng ký)
             ================================================================ -->
        <section id="viewHome">
            <div class="hero-section">
                <div class="hero-badge">
                    <span id="heroDot" style="width:8px;height:8px;border-radius:50%;background:#22c55e;"></span>
                    <span id="heroPriceBadge">Hệ thống tải tài liệu tự động 24/7 • Giữ nguyên 100% vector & font gốc</span>
                </div>
                <h1 class="hero-title">Tải Tài Liệu Studocu Gốc Không Mờ</h1>
                <p class="hero-sub">
                    Dán đường dẫn tài liệu Studocu vào thanh bên dưới để tải ngay định dạng gốc (<b>PDF</b> hoặc <b>Word .docx</b>). Tích hợp ví tự động qua ngân hàng <b>Cake by VPBank</b>.
                </p>

                <div class="search-bar-box">
                    <input
                        id="heroDocUrl"
                        class="search-input"
                        type="url"
                        placeholder="Dán link tài liệu Studocu tại đây (https://www.studocu.vn/vn/document/...)"
                        onpaste="handleHeroPaste()"
                        onkeydown="if(event.key==='Enter') handleHeroSubmit()"
                    />
                    <button id="heroSubmitBtn" class="search-submit-btn" onclick="handleHeroSubmit()">
                        Tải tài liệu ngay
                    </button>
                </div>

                <div id="heroStatusBox" class="alert-box" style="max-width:680px;margin:18px auto 0;text-align:left;"></div>
            </div>

            <!-- Khung Kết Quả Xem Trước & Tải File (Hiển thị sau khi đã trừ ví thành công) -->
            <div id="resultCard" class="card hidden">
                <div style="display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:12px;">
                    <div>
                        <h2 id="resDocTitle" style="margin:0;font-size:19px;color:#38bdf8;">Tên tài liệu</h2>
                        <div id="resDocMeta" style="font-size:13.5px;color:var(--muted);margin-top:6px;"></div>
                    </div>
                    <div id="resChargeBadge" style="background:rgba(16,185,129,0.15);border:1px solid rgba(16,185,129,0.4);color:#34d399;padding:8px 14px;border-radius:10px;font-size:13px;font-weight:700;"></div>
                </div>

                <div class="dl-actions">
                    <a id="btnDlAuto" class="dl-btn" href="#" download>Tải xuống theo định dạng gốc</a>
                    <a id="btnDlPdf" class="dl-btn" style="background:var(--primary);" href="#" download>Tải bản PDF (.pdf)</a>
                    <a id="btnDlDocx" class="dl-btn secondary" href="#" download>Tải bản Word (.docx)</a>
                </div>

                <iframe id="resPreviewFrame" class="preview-frame" title="Xem trước tài liệu"></iframe>
            </div>
        </section>

        <!-- ================================================================
             VIEW 2: CỔNG XÁC THỰC (ĐĂNG KÝ / ĐĂNG NHẬP / QUÊN MẬT KHẨU)
             ================================================================ -->
        <section id="viewAuth" class="hidden">
            <div class="card auth-wrapper">
                <div class="auth-tabs">
                    <button id="tabBtnRegister" class="auth-tab-btn active" onclick="openAuthTab('register')">Đăng ký</button>
                    <button id="tabBtnLogin" class="auth-tab-btn" onclick="openAuthTab('login')">Đăng nhập</button>
                    <button id="tabBtnForgot" class="auth-tab-btn" onclick="openAuthTab('forgot')">Quên mật khẩu</button>
                </div>

                <!-- Thông báo đang giữ link tài liệu chờ tải -->
                <div id="pendingLinkBanner" class="pending-link-alert hidden">
                    <b>Đã lưu link tài liệu của bạn!</b><br>
                    Vui lòng hoàn tất <b>Đăng ký</b> (hoặc Đăng nhập) để hệ thống mở ví và tải tài liệu ngay:
                    <div id="pendingLinkText" style="color:#38bdf8;margin-top:4px;font-family:monospace;font-size:12px;"></div>
                </div>

                <!-- FORM 1: ĐĂNG KÝ TÀI KHOẢN -->
                <div id="formRegister">
                    <h2 style="margin:0 0 6px;font-size:20px;">Tạo tài khoản & Ví tải tài liệu</h2>
                    <p style="margin:0 0 14px;font-size:13px;color:var(--muted);">
                        Mỗi tài khoản được cấp một mã định danh Ví Cake Bank riêng biệt để nạp và tải tài liệu tự động 24/7.
                    </p>
                    <label>Địa chỉ Email (Dùng để nhận link khi quên mật khẩu):</label>
                    <input id="regEmail" type="email" placeholder="sinhvien@gmail.com" />

                    <label>Tên đăng nhập (Username):</label>
                    <input id="regUsername" type="text" placeholder="ví dụ: nguyenvana" />

                    <label>Mật khẩu (tối thiểu 6 ký tự):</label>
                    <input id="regPassword" type="password" placeholder="••••••••" />

                    <label>Xác nhận mật khẩu:</label>
                    <input id="regConfirmPassword" type="password" placeholder="Nhập lại mật khẩu" onkeydown="if(event.key==='Enter') submitRegister()" />

                    <button class="btn-full" onclick="submitRegister()">Đăng ký tài khoản ngay</button>
                    <div id="regAlert" class="alert-box"></div>
                </div>

                <!-- FORM 2: ĐĂNG NHẬP -->
                <div id="formLogin" class="hidden">
                    <h2 style="margin:0 0 6px;font-size:20px;">Đăng nhập hệ thống</h2>
                    <p style="margin:0 0 14px;font-size:13px;color:var(--muted);">
                        Nhập Email hoặc Username của bạn để truy cập ví và tải tài liệu.
                    </p>
                    <label>Email hoặc Username:</label>
                    <input id="loginIdentifier" type="text" placeholder="Nhập email hoặc username" />

                    <label>Mật khẩu:</label>
                    <input id="loginPassword" type="password" placeholder="••••••••" onkeydown="if(event.key==='Enter') submitLogin()" />

                    <div style="text-align:right;margin-top:8px;">
                        <a href="javascript:void(0)" onclick="openAuthTab('forgot')" style="color:#38bdf8;font-size:12.5px;text-decoration:none;">Quên mật khẩu?</a>
                    </div>

                    <button class="btn-full" onclick="submitLogin()">Đăng nhập</button>
                    <div id="loginAlert" class="alert-box"></div>
                </div>

                <!-- FORM 3: QUÊN MẬT KHẨU (GỬI LINK VỀ EMAIL) -->
                <div id="formForgot" class="hidden">
                    <h2 style="margin:0 0 6px;font-size:20px;">Khôi phục mật khẩu qua Email</h2>
                    <p style="margin:0 0 14px;font-size:13px;color:var(--muted);">
                        Nhập Email bạn đã dùng khi đăng ký. Hệ thống sẽ gửi đường dẫn đặt lại mật khẩu mới về hộp thư của bạn.
                    </p>
                    <label>Email tài khoản của bạn:</label>
                    <input id="forgotEmail" type="email" placeholder="sinhvien@gmail.com" onkeydown="if(event.key==='Enter') submitForgot()" />

                    <button class="btn-full" onclick="submitForgot()">Gửi link đổi mật khẩu về Email</button>
                    <div id="forgotAlert" class="alert-box"></div>
                </div>

                <!-- FORM 4: ĐẶT LẠI MẬT KHẨU MỚI (KHI BẤM LINK TỪ EMAIL) -->
                <div id="formResetToken" class="hidden">
                    <h2 style="margin:0 0 6px;font-size:20px;color:#38bdf8;">Tạo mật khẩu mới</h2>
                    <p style="margin:0 0 14px;font-size:13px;color:var(--muted);">
                        Vui lòng nhập mật khẩu mới cho tài khoản của bạn.
                    </p>
                    <input id="resetTokenValue" type="hidden" />
                    <label>Mật khẩu mới:</label>
                    <input id="resetNewPassword" type="password" placeholder="••••••••" />
                    <label>Xác nhận mật khẩu mới:</label>
                    <input id="resetConfirmPassword" type="password" placeholder="••••••••" onkeydown="if(event.key==='Enter') submitResetPassword()" />

                    <button class="btn-full" onclick="submitResetPassword()">Lưu mật khẩu mới</button>
                    <div id="resetAlert" class="alert-box"></div>
                </div>
            </div>
        </section>

        <!-- ================================================================
             VIEW 3: VÍ TIỀN & CỔNG THANH TOÁN TỰ ĐỘNG CAKE BY VPBANK
             ================================================================ -->
        <section id="viewWallet" class="hidden">
            <div class="grid-2">
                <!-- Cột Trái: Quét mã QR Ngân hàng Cake -->
                <div class="card">
                    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;">
                        <h2 style="margin:0;font-size:19px;">Nạp Ví Tự Động — Ngân hàng Cake</h2>
                        <span style="background:var(--cake-grad);color:#fff;padding:4px 10px;border-radius:99px;font-size:11.5px;font-weight:700;">Cake by VPBank</span>
                    </div>
                    <p style="font-size:13.5px;color:var(--muted);margin-top:0;line-height:1.5;">
                        Mở App ngân hàng bất kỳ quét mã <b>VietQR Cake</b> bên dưới. Hệ thống Google Apps Script tự động nhận diện nội dung chuyển khoản và cộng số dư trong <b>30 - 60 giây</b>.
                    </p>

                    <div class="qr-frame">
                        <img id="cakeQrImage" src="" alt="Mã QR Ngân hàng Cake" />
                    </div>

                    <div style="margin-top:18px;">
                        <div class="copy-row">
                            <div>
                                <div style="font-size:11.5px;color:var(--muted);">Ngân hàng thụ hưởng</div>
                                <div class="copy-val" id="bankNameDisplay">CAKE by VPBank</div>
                            </div>
                        </div>
                        <div class="copy-row">
                            <div>
                                <div style="font-size:11.5px;color:var(--muted);">Số tài khoản Cake</div>
                                <div class="copy-val" id="bankAccNoDisplay">---</div>
                            </div>
                            <button class="copy-btn" onclick="copyText('bankAccNoDisplay')">Sao chép</button>
                        </div>
                        <div class="copy-row">
                            <div>
                                <div style="font-size:11.5px;color:var(--muted);">Chủ tài khoản</div>
                                <div class="copy-val" id="bankAccNameDisplay" style="color:#f8fafc;">---</div>
                            </div>
                        </div>
                        <div class="copy-row" style="border-color:#ec4899;background:rgba(236,72,153,0.08);">
                            <div>
                                <div style="font-size:11.5px;color:#f472b6;font-weight:700;">NỘI DUNG CHUYỂN KHOẢN (BẮT BUỘC CHÍNH XÁC)</div>
                                <div class="copy-val" id="bankDepositCodeDisplay" style="color:#f472b6;font-size:18px;letter-spacing:0.04em;">SDU1001</div>
                            </div>
                            <button class="copy-btn" style="background:#ec4899;border-color:#ec4899;color:#fff;" onclick="copyText('bankDepositCodeDisplay')">Copy Mã Nạp</button>
                        </div>
                    </div>

                    <button class="btn-full btn-cake" onclick="refreshUserProfile(true)">
                        Tôi đã chuyển khoản — Kiểm tra số dư ngay
                    </button>
                </div>

                <!-- Cột Phải: Thông tin Ví & Lịch sử giao dịch / Tải tài liệu -->
                <div>
                    <div class="card">
                        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;">
                            <div>
                                <div style="font-size:13px;color:var(--muted);">Số dư khả dụng trong ví</div>
                                <div id="walletBigBalance" style="font-size:32px;font-weight:800;color:#34d399;margin-top:4px;">0 VNĐ</div>
                            </div>
                            <div style="text-align:right;">
                                <div style="font-size:12.5px;color:var(--muted);">Phí mỗi lượt tải tài liệu</div>
                                <div id="walletPricePerDoc" style="font-size:17px;font-weight:700;color:#38bdf8;">5,000 VNĐ / tài liệu</div>
                                <div style="font-size:11.5px;color:var(--muted);margin-top:2px;">(Tải lại tài liệu đã mua: Miễn phí 0đ)</div>
                            </div>
                        </div>
                    </div>

                    <div class="card">
                        <h3 style="margin:0 0 12px;font-size:16px;">Lịch sử biến động số dư</h3>
                        <div style="overflow-x:auto;max-height:240px;">
                            <table>
                                <thead>
                                    <tr>
                                        <th>Thời gian</th>
                                        <th>Nội dung</th>
                                        <th>Số tiền</th>
                                        <th>Số dư cuối</th>
                                    </tr>
                                </thead>
                                <tbody id="txTableBody">
                                    <tr><td colspan="4" style="color:var(--muted);text-align:center;">Chưa có giao dịch nào</td></tr>
                                </tbody>
                            </table>
                        </div>
                    </div>

                    <div class="card">
                        <h3 style="margin:0 0 12px;font-size:16px;">Tài liệu đã mở khóa của bạn (Tải lại miễn phí)</h3>
                        <div style="overflow-x:auto;max-height:220px;">
                            <table>
                                <thead>
                                    <tr>
                                        <th>Tài liệu</th>
                                        <th>Định dạng</th>
                                        <th>Tải lại</th>
                                    </tr>
                                </thead>
                                <tbody id="dlTableBody">
                                    <tr><td colspan="3" style="color:var(--muted);text-align:center;">Bạn chưa tải tài liệu nào</td></tr>
                                </tbody>
                            </table>
                        </div>
                    </div>
                </div>
            </div>
        </section>

        <!-- ================================================================
             VIEW 4: BẢNG ĐIỀU KHIỂN ADMIN (NGÂN HÀNG CAKE, GOOGLE APPS SCRIPT, COOKIE POOL)
             ================================================================ -->
        <section id="viewAdmin" class="hidden">
            <div class="grid-2">
                <div class="card">
                    <h2 style="margin:0 0 8px;font-size:19px;color:#f472b6;">1. Cấu hình Ngân hàng Cake & Giá tải</h2>
                    <p style="font-size:13px;color:var(--muted);margin-top:0;">
                        Điền thông tin tài khoản <b>Cake by VPBank</b> của bạn để hiển thị mã VietQR trên trang nạp tiền của khách.
                    </p>
                    <label>Mã BIN Ngân hàng (Mặc định Cake by VPBank là 546034):</label>
                    <input id="admBankBin" type="text" value="546034" />

                    <label>Tên hiển thị ngân hàng:</label>
                    <input id="admBankName" type="text" value="CAKE by VPBank" />

                    <label>Số tài khoản Cake (Số điện thoại đăng ký Cake của bạn):</label>
                    <input id="admAccNo" type="text" placeholder="09xxxxxxxx" />

                    <label>Tên chủ tài khoản Cake (Viết hoa không dấu):</label>
                    <input id="admAccName" type="text" placeholder="NGUYEN VAN A" />

                    <label>Giá mỗi lượt tải tài liệu (VNĐ):</label>
                    <input id="admPriceVnd" type="number" value="5000" />

                    <label>URL Web App Google Apps Script (Dùng để gửi Email Quên mật khẩu tự động):</label>
                    <input id="admGasMailerUrl" type="url" placeholder="https://script.google.com/macros/s/.../exec" />

                    <label>Mã bảo mật Webhook Secret (Copy dán vào biến WEBHOOK_SECRET trong Google Apps Script):</label>
                    <input id="admWebhookSecret" type="text" readonly style="color:#f472b6;font-weight:700;" />

                    <button class="btn-full btn-cake" onclick="saveAdminConfig()">Lưu cấu hình Ngân hàng Cake</button>
                    <div id="admConfigAlert" class="alert-box"></div>
                </div>

                <div>
                    <div class="card">
                        <h2 style="margin:0 0 8px;font-size:18px;color:#34d399;">2. Cộng tiền / Test Ví khách hàng thủ công</h2>
                        <p style="font-size:13px;color:var(--muted);margin-top:0;">
                            Dùng để cộng tiền ngay lập tức cho khách hoặc tự nạp tiền vào tài khoản của bạn để test luồng tải tài liệu.
                        </p>
                        <label>Mã nạp tiền của khách (VD: SDU1001):</label>
                        <input id="admTopupCode" type="text" placeholder="SDU1001" />
                        <label>Số tiền cần cộng (VNĐ):</label>
                        <input id="admTopupAmount" type="number" value="50000" />
                        <button class="btn-full" style="background:var(--green);" onclick="submitAdminManualTopup()">Cộng tiền vào Ví ngay</button>
                        <div id="admTopupAlert" class="alert-box"></div>
                    </div>

                    <div class="card">
                        <h2 style="margin:0 0 8px;font-size:18px;">3. Quản lý Cookie Pool Studocu (Xoay vòng 24/7)</h2>
                        <label>Tên nhãn tài khoản Studocu:</label>
                        <input id="admCookieLabel" type="text" placeholder="acc_premium_01" />
                        <label>Chuỗi Cookie JSON (từ Cookie-Editor) hoặc Header Cookie:</label>
                        <textarea id="admCookieJson" rows="3" placeholder='[{"name":"sd_docs","value":"..."}]'></textarea>
                        <button class="btn-full" onclick="uploadCookiePoolAdmin()">Lưu Cookie vào Server Pool</button>
                        <div id="admCookieAlert" class="alert-box"></div>
                    </div>
                </div>
            </div>
        </section>

    </main>

    <script>
        let currentUser = null;
        let csrfToken = "";
        let pendingDocUrl = sessionStorage.getItem("sdu_pending_url") || "";
        let isDownloading = false;

        function formatVnd(amount) {
            return Number(amount || 0).toLocaleString("vi-VN") + "đ";
        }

        function showAlert(elId, message, isError = true) {
            const el = document.getElementById(elId);
            if (!el) return;
            el.style.display = "block";
            el.className = "alert-box " + (isError ? "alert-error" : "alert-success");
            el.innerHTML = message;
        }

        function hideAlert(elId) {
            const el = document.getElementById(elId);
            if (el) el.style.display = "none";
        }

        function switchView(viewName) {
            ["viewHome", "viewAuth", "viewWallet", "viewAdmin"].forEach(id => {
                document.getElementById(id).classList.add("hidden");
            });
            if (viewName === "home") document.getElementById("viewHome").classList.remove("hidden");
            if (viewName === "auth") document.getElementById("viewAuth").classList.remove("hidden");
            if (viewName === "wallet") {
                if (!currentUser) { openAuthTab("register"); return; }
                document.getElementById("viewWallet").classList.remove("hidden");
                refreshUserProfile(false);
            }
            if (viewName === "admin") {
                if (!currentUser || !currentUser.is_admin) return;
                document.getElementById("viewAdmin").classList.remove("hidden");
                loadAdminConfig();
            }
        }

        function openAuthTab(tabName) {
            switchView("auth");
            ["tabBtnRegister", "tabBtnLogin", "tabBtnForgot"].forEach(id => {
                document.getElementById(id).classList.remove("active");
            });
            ["formRegister", "formLogin", "formForgot", "formResetToken"].forEach(id => {
                document.getElementById(id).classList.add("hidden");
            });

            if (tabName === "register") {
                document.getElementById("tabBtnRegister").classList.add("active");
                document.getElementById("formRegister").classList.remove("hidden");
            } else if (tabName === "login") {
                document.getElementById("tabBtnLogin").classList.add("active");
                document.getElementById("formLogin").classList.remove("hidden");
            } else if (tabName === "forgot") {
                document.getElementById("tabBtnForgot").classList.add("active");
                document.getElementById("formForgot").classList.remove("hidden");
            } else if (tabName === "reset") {
                document.getElementById("formResetToken").classList.remove("hidden");
            }

            // Hiển thị thông báo nếu khách vừa paste link ở trang chủ và bị chuyển sang tab Đăng ký
            const banner = document.getElementById("pendingLinkBanner");
            if (pendingDocUrl) {
                banner.classList.remove("hidden");
                document.getElementById("pendingLinkText").innerText = pendingDocUrl;
            } else {
                banner.classList.add("hidden");
            }
        }

        // =====================================================================
        // LUỒNG TRANG CHỦ: PASTE LINK HOẶC BẤM TẢI -> CHƯA LOGIN THÌ CHUYỂN TỚI TAB ĐĂNG KÝ
        // =====================================================================
        function handleHeroPaste() {
            setTimeout(() => {
                const val = document.getElementById("heroDocUrl").value.trim();
                if (!val) return;
                if (!currentUser) {
                    pendingDocUrl = val;
                    sessionStorage.setItem("sdu_pending_url", val);
                    openAuthTab("register");
                } else {
                    handleHeroSubmit();
                }
            }, 120);
        }

        async function handleHeroSubmit() {
            const val = document.getElementById("heroDocUrl").value.trim();
            if (!val) {
                if (!currentUser) {
                    openAuthTab("register");
                    return;
                }
                showAlert("heroStatusBox", "Vui lòng dán đường dẫn tài liệu Studocu cần tải!", true);
                return;
            }

            // Nếu khách chưa đăng nhập -> Mặc định lưu link và chuyển thẳng tới Tab Đăng ký
            if (!currentUser) {
                pendingDocUrl = val;
                sessionStorage.setItem("sdu_pending_url", val);
                openAuthTab("register");
                return;
            }

            if (isDownloading) return;
            isDownloading = true;
            const btn = document.getElementById("heroSubmitBtn");
            btn.disabled = true;
            btn.innerText = "Đang trích xuất PDF & Word...";
            document.getElementById("resultCard").classList.add("hidden");
            showAlert(
                "heroStatusBox",
                "Đang mở tài liệu trên cụm Chromium, cuộn nạp toàn bộ các trang và xuất file PDF/Word nét 100%...",
                false
            );

            try {
                const res = await fetch("/api/preview", {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "X-CSRF-Token": csrfToken
                    },
                    body: JSON.stringify({ url: val, force_refresh: false })
                });
                const data = await res.json();

                if (res.status === 402) {
                    showAlert(
                        "heroStatusBox",
                        `<b>${data.detail}</b> <br><button onclick="switchView('wallet')" style="margin-top:10px;padding:8px 16px;border-radius:8px;border:none;background:#ec4899;color:#fff;font-weight:700;cursor:pointer;">Chuyển tới Ví Cake Bank để nạp tiền ngay</button>`,
                        true
                    );
                    return;
                }
                if (!res.ok) {
                    throw new Error(data.detail || "Không thể tải tài liệu");
                }

                // Xóa link pending nếu đã xử lý xong
                pendingDocUrl = "";
                sessionStorage.removeItem("sdu_pending_url");

                const fmtLabel = data.detected_format === "docx" ? "Word (.docx)" : "PDF (.pdf)";
                document.getElementById("resDocTitle").innerText = data.title;
                document.getElementById("resDocMeta").innerHTML =
                    `Số trang: <b>${data.pages}</b> • Định dạng gốc phát hiện: <b style="color:#38bdf8;">${fmtLabel}</b> • Nguồn Cookie: <code>${data.cookie_source}</code>`;

                document.getElementById("resChargeBadge").innerText =
                    data.charged_vnd > 0
                        ? `Đã thanh toán: -${formatVnd(data.charged_vnd)} (Số dư còn: ${formatVnd(data.balance_after_vnd)})`
                        : `Tải lại miễn phí 0đ (Số dư: ${formatVnd(data.balance_after_vnd)})`;

                const autoBtn = document.getElementById("btnDlAuto");
                autoBtn.href = data.download_auto_url;
                autoBtn.innerText = `Tải xuống định dạng gốc (${fmtLabel})`;

                document.getElementById("btnDlPdf").href = data.download_pdf_url;
                document.getElementById("btnDlDocx").href = data.download_docx_url;
                document.getElementById("resPreviewFrame").src = data.preview_pdf_url;

                document.getElementById("resultCard").classList.remove("hidden");
                showAlert(
                    "heroStatusBox",
                    `Hoàn tất trích xuất <b>${data.pages} trang</b>! Bạn có thể xem trước bên dưới hoặc bấm nút Tải xuống PDF / Word.`,
                    false
                );
                await refreshUserProfile(false);
            } catch (err) {
                showAlert("heroStatusBox", "Lỗi: " + err.message, true);
            } finally {
                isDownloading = false;
                btn.disabled = false;
                btn.innerText = "Tải tài liệu ngay";
            }
        }

        // =====================================================================
        // ĐĂNG KÝ / ĐĂNG NHẬP / QUÊN MẬT KHẨU
        // =====================================================================
        async function submitRegister() {
            hideAlert("regAlert");
            const email = document.getElementById("regEmail").value.trim();
            const username = document.getElementById("regUsername").value.trim();
            const password = document.getElementById("regPassword").value;
            const confirm_password = document.getElementById("regConfirmPassword").value;

            try {
                const res = await fetch("/api/auth/register", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ email, username, password, confirm_password })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.detail || "Lỗi đăng ký");

                await refreshUserProfile(false);
                afterAuthSuccess();
            } catch (err) {
                showAlert("regAlert", err.message, true);
            }
        }

        async function submitLogin() {
            hideAlert("loginAlert");
            const identifier = document.getElementById("loginIdentifier").value.trim();
            const password = document.getElementById("loginPassword").value;

            try {
                const res = await fetch("/api/auth/login", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ identifier, password })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.detail || "Lỗi đăng nhập");

                await refreshUserProfile(false);
                afterAuthSuccess();
            } catch (err) {
                showAlert("loginAlert", err.message, true);
            }
        }

        function afterAuthSuccess() {
            if (pendingDocUrl) {
                switchView("home");
                document.getElementById("heroDocUrl").value = pendingDocUrl;
                handleHeroSubmit();
            } else {
                switchView("home");
            }
        }

        async function submitForgot() {
            hideAlert("forgotAlert");
            const email = document.getElementById("forgotEmail").value.trim();
            if (!email) {
                showAlert("forgotAlert", "Vui lòng nhập địa chỉ Email đã đăng ký.", true);
                return;
            }
            try {
                const res = await fetch("/api/auth/forgot-password", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ email })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.detail || "Không thể gửi yêu cầu");

                let msg = data.message;
                if (data.dev_reset_link) {
                    msg += `<br><br><a href="${data.dev_reset_link}" style="color:#38bdf8;font-weight:700;text-decoration:underline;">[Bấm vào đây để Mở trang Đặt lại mật khẩu mới]</a>`;
                }
                showAlert("forgotAlert", msg, false);
            } catch (err) {
                showAlert("forgotAlert", err.message, true);
            }
        }

        async function submitResetPassword() {
            hideAlert("resetAlert");
            const token = document.getElementById("resetTokenValue").value.trim();
            const new_password = document.getElementById("resetNewPassword").value;
            const confirm_password = document.getElementById("resetConfirmPassword").value;

            try {
                const res = await fetch("/api/auth/reset-password", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ token, new_password, confirm_password })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.detail || "Lỗi đặt lại mật khẩu");

                showAlert("resetAlert", data.message, false);
                window.history.replaceState({}, document.title, "/");
                setTimeout(() => openAuthTab("login"), 1500);
            } catch (err) {
                showAlert("resetAlert", err.message, true);
            }
        }

        async function logoutUser() {
            await fetch("/api/auth/logout", { method: "POST" });
            currentUser = null;
            csrfToken = "";
            document.getElementById("navGuest").classList.remove("hidden");
            document.getElementById("navUser").classList.add("hidden");
            document.getElementById("resultCard").classList.add("hidden");
            switchView("home");
        }

        // =====================================================================
        // ĐỒNG BỘ VÍ TIỀN CAKE BANK & LỊCH SỬ GIAO DỊCH
        // =====================================================================
        async function refreshUserProfile(notifyChange = false) {
            try {
                const res = await fetch("/api/auth/me");
                if (!res.ok) {
                    currentUser = null;
                    document.getElementById("navGuest").classList.remove("hidden");
                    document.getElementById("navUser").classList.add("hidden");
                    return;
                }
                const data = await res.json();
                const oldBalance = currentUser ? currentUser.balance_vnd : null;
                currentUser = data.user;
                csrfToken = data.csrf_token;

                document.getElementById("navGuest").classList.add("hidden");
                document.getElementById("navUser").classList.remove("hidden");
                document.getElementById("navUsername").innerText = currentUser.username;
                document.getElementById("navBalanceText").innerText = formatVnd(currentUser.balance_vnd);

                if (currentUser.is_admin) {
                    document.getElementById("navAdminBtn").classList.remove("hidden");
                } else {
                    document.getElementById("navAdminBtn").classList.add("hidden");
                }

                // Cập nhật thông tin cổng thanh toán Cake Bank
                const pay = data.payment_config;
                document.getElementById("cakeQrImage").src = pay.qr_url;
                document.getElementById("bankNameDisplay").innerText = pay.bank_name;
                document.getElementById("bankAccNoDisplay").innerText = pay.account_no;
                document.getElementById("bankAccNameDisplay").innerText = pay.account_name;
                document.getElementById("bankDepositCodeDisplay").innerText = pay.deposit_code;

                document.getElementById("walletBigBalance").innerText = formatVnd(currentUser.balance_vnd);
                document.getElementById("walletPricePerDoc").innerText = formatVnd(pay.download_price_vnd) + " / tài liệu";

                // Bảng lịch sử biến động số dư
                const txBody = document.getElementById("txTableBody");
                if (data.transactions && data.transactions.length > 0) {
                    txBody.innerHTML = data.transactions.map(t => {
                        const dt = new Date(t.created_at * 1000).toLocaleString("vi-VN");
                        const isPlus = t.amount_vnd >= 0;
                        const color = isPlus ? "#34d399" : "#f87171";
                        const sign = isPlus ? "+" : "";
                        return `<tr>
                            <td style="font-size:12px;color:var(--muted);">${dt}</td>
                            <td>${t.description}</td>
                            <td style="color:${color};font-weight:700;">${sign}${formatVnd(t.amount_vnd)}</td>
                            <td>${formatVnd(t.balance_after_vnd)}</td>
                        </tr>`;
                    }).join("");
                }

                // Bảng tài liệu đã mở khóa
                const dlBody = document.getElementById("dlTableBody");
                if (data.downloads && data.downloads.length > 0) {
                    dlBody.innerHTML = data.downloads.map(d => {
                        return `<tr>
                            <td style="max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${d.doc_title}">${d.doc_title}</td>
                            <td><span style="color:#38bdf8;font-weight:700;">${d.detected_format.toUpperCase()}</span> (${d.pages} trang)</td>
                            <td>
                                <a href="/api/file/${d.doc_id}?fmt=pdf" style="color:#34d399;margin-right:10px;text-decoration:none;font-weight:600;">PDF</a>
                                <a href="/api/file/${d.doc_id}?fmt=docx" style="color:#38bdf8;text-decoration:none;font-weight:600;">Word</a>
                            </td>
                        </tr>`;
                    }).join("");
                }

                if (notifyChange) {
                    if (oldBalance !== null && currentUser.balance_vnd > oldBalance) {
                        alert("Đã nhận được khoản nạp +" + formatVnd(currentUser.balance_vnd - oldBalance) + "! Số dư mới: " + formatVnd(currentUser.balance_vnd));
                    } else {
                        alert("Số dư hiện tại của bạn là: " + formatVnd(currentUser.balance_vnd) + ". Nếu bạn vừa chuyển khoản Cake Bank, vui lòng đợi khoảng 30-60 giây để Google Apps Script đồng bộ.");
                    }
                }
            } catch (e) {
                console.error(e);
            }
        }

        // =====================================================================
        // CHỨC NĂNG QUẢN TRỊ ADMIN
        // =====================================================================
        async function loadAdminConfig() {
            try {
                const res = await fetch("/api/admin/config");
                if (!res.ok) return;
                const data = await res.json();
                const s = data.settings;
                document.getElementById("admBankBin").value = s.cake_bank_bin || "546034";
                document.getElementById("admBankName").value = s.cake_bank_name || "CAKE by VPBank";
                document.getElementById("admAccNo").value = s.cake_account_no || "";
                document.getElementById("admAccName").value = s.cake_account_name || "";
                document.getElementById("admPriceVnd").value = s.download_price_vnd || "5000";
                document.getElementById("admGasMailerUrl").value = s.gas_mailer_url || "";
                document.getElementById("admWebhookSecret").value = s.webhook_secret || "";
                if (currentUser) {
                    document.getElementById("admTopupCode").value = currentUser.deposit_code;
                }
            } catch (e) {}
        }

        async function saveAdminConfig() {
            hideAlert("admConfigAlert");
            try {
                const res = await fetch("/api/admin/config", {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "X-CSRF-Token": csrfToken
                    },
                    body: JSON.stringify({
                        cake_bank_bin: document.getElementById("admBankBin").value,
                        cake_bank_name: document.getElementById("admBankName").value,
                        cake_account_no: document.getElementById("admAccNo").value,
                        cake_account_name: document.getElementById("admAccName").value,
                        download_price_vnd: parseInt(document.getElementById("admPriceVnd").value || "5000", 10),
                        gas_mailer_url: document.getElementById("admGasMailerUrl").value
                    })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.detail || "Lỗi lưu cấu hình");
                showAlert("admConfigAlert", data.message, false);
                refreshUserProfile(false);
            } catch (err) {
                showAlert("admConfigAlert", err.message, true);
            }
        }

        async function submitAdminManualTopup() {
            hideAlert("admTopupAlert");
            try {
                const res = await fetch("/api/admin/manual-topup", {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "X-CSRF-Token": csrfToken
                    },
                    body: JSON.stringify({
                        deposit_code: document.getElementById("admTopupCode").value.trim(),
                        amount_vnd: parseInt(document.getElementById("admTopupAmount").value || "0", 10),
                        note: "Admin cộng số dư trực tiếp"
                    })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.detail || "Lỗi cộng tiền");
                showAlert(
                    "admTopupAlert",
                    `Đã cộng <b>+${formatVnd(data.amount_vnd)}</b> cho mã <b>${data.deposit_code}</b>. Số dư mới: <b>${formatVnd(data.balance_after_vnd)}</b>`,
                    false
                );
                refreshUserProfile(false);
            } catch (err) {
                showAlert("admTopupAlert", err.message, true);
            }
        }

        async function uploadCookiePoolAdmin() {
            hideAlert("admCookieAlert");
            const account_label = document.getElementById("admCookieLabel").value.trim() || ("acc_" + Date.now());
            const cookies_json = document.getElementById("admCookieJson").value.trim();
            try {
                const res = await fetch("/api/cookie-pool", {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "X-CSRF-Token": csrfToken
                    },
                    body: JSON.stringify({ account_label, cookies_json })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.detail || "Lỗi lưu cookie");
                showAlert(
                    "admCookieAlert",
                    `Đã lưu file <b>${data.saved_file}</b> (${data.cookie_count} cookies). Tổng tài khoản trong Pool: <b>${data.total_pool_accounts}</b>`,
                    false
                );
                document.getElementById("admCookieJson").value = "";
            } catch (err) {
                showAlert("admCookieAlert", err.message, true);
            }
        }

        function copyText(elId) {
            const txt = document.getElementById(elId).innerText.trim();
            navigator.clipboard.writeText(txt);
            alert("Đã sao chép: " + txt);
        }

        async function initApp() {
            await refreshUserProfile(false);

            // Kiểm tra nếu người dùng bấm vào link đặt lại mật khẩu từ Email (?reset_token=...)
            const params = new URLSearchParams(window.location.search);
            const resetToken = params.get("reset_token");
            if (resetToken) {
                document.getElementById("resetTokenValue").value = resetToken;
                openAuthTab("reset");
            }

            // Polling tự động cập nhật số dư ví mỗi 12 giây khi đang mở trang Ví
            setInterval(() => {
                if (currentUser) refreshUserProfile(false);
            }, 12000);
        }

        initApp();
    </script>
</body>
</html>"""


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    uvicorn.run(app, host="0.0.0.0", port=port)
