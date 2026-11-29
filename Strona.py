import hashlib
import hmac
import html
import json
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
import sys
import time
from contextlib import contextmanager
from email.message import EmailMessage
from email.utils import formataddr
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlparse
from urllib.request import Request, urlopen


HOST = "0.0.0.0"
PORT = int(os.getenv("PORT", "8000"))
BASE_URL = os.getenv("BASE_URL", "https://studi-gf10.onrender.com").rstrip("/")
DB_PATH = os.getenv("STUDI_DB", os.path.join(os.path.dirname(__file__), "studi.sqlite3"))
COOKIE_SECRET = os.getenv("STUDI_COOKIE_SECRET") or secrets.token_hex(32)
SESSION_TTL = 60 * 60 * 12
EMAIL_OTP_ENABLED = os.getenv("STUDI_EMAIL_OTP_ENABLED", "").strip().lower() in {"1", "true", "yes"}
EMAIL_PROVIDER = os.getenv("STUDI_EMAIL_PROVIDER", "resend").strip().lower()
RESEND_API_KEY = os.getenv("STUDI_RESEND_API_KEY", "").strip()
EMAIL_FROM = os.getenv("STUDI_EMAIL_FROM", "").strip()
GMAIL_SMTP_USER = os.getenv("STUDI_SMTP_USER", "").strip()
GMAIL_SMTP_PASSWORD = os.getenv("STUDI_SMTP_PASSWORD", "").strip().replace(" ", "")
GOOGLE_SITE_VERIFICATION = os.getenv("STUDI_GOOGLE_SITE_VERIFICATION", "").strip()
TURNSTILE_SITE_KEY = os.getenv("STUDI_TURNSTILE_SITE_KEY", "").strip()
TURNSTILE_SECRET_KEY = os.getenv("STUDI_TURNSTILE_SECRET_KEY", "").strip()
TURNSTILE_CONFIGURED = bool(TURNSTILE_SITE_KEY or TURNSTILE_SECRET_KEY)
EMAIL_CODE_TTL = 10 * 60
EMAIL_CODE_COOLDOWN = 60
EMAIL_CODE_MAX_SENDS = 5
EMAIL_CODE_MAX_IP_SENDS = 50
EMAIL_CODE_MAX_ATTEMPTS = 5
REGISTRATION_MAX_ATTEMPTS = 5
REGISTRATION_WINDOW = 15 * 60


@contextmanager
def db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    with db() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('student','teacher','admin')),
                subjects TEXT NOT NULL DEFAULT '[]',
                level TEXT NOT NULL DEFAULT '',
                mode TEXT NOT NULL DEFAULT '',
                location TEXT NOT NULL DEFAULT '',
                price INTEGER NOT NULL DEFAULT 0,
                description TEXT NOT NULL DEFAULT '',
                availability TEXT NOT NULL DEFAULT '',
                verified INTEGER NOT NULL DEFAULT 0 CHECK(verified IN (0,1)),
                active INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS favorites (
                user_id INTEGER NOT NULL,
                teacher_id INTEGER NOT NULL,
                PRIMARY KEY(user_id, teacher_id),
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY(teacher_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_id INTEGER NOT NULL,
                receiver_id INTEGER NOT NULL,
                body TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                FOREIGN KEY(sender_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY(receiver_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                reporter_id INTEGER,
                target_id INTEGER,
                reason TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                created_at INTEGER NOT NULL,
                FOREIGN KEY(reporter_id) REFERENCES users(id) ON DELETE SET NULL,
                FOREIGN KEY(target_id) REFERENCES users(id) ON DELETE SET NULL
            );
            CREATE TABLE IF NOT EXISTS categories (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE
            );
            CREATE TABLE IF NOT EXISTS login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL,
                ip TEXT NOT NULL,
                success INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS lessons (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                student_id INTEGER NOT NULL,
                teacher_id INTEGER NOT NULL,
                subject TEXT NOT NULL,
                starts_at INTEGER NOT NULL,
                duration_minutes INTEGER NOT NULL DEFAULT 60,
                mode TEXT NOT NULL DEFAULT 'Online',
                status TEXT NOT NULL DEFAULT 'scheduled',
                notes TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL,
                FOREIGN KEY(student_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY(teacher_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS registration_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS email_login_challenges (
                challenge_id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                code_hash TEXT NOT NULL,
                pending_email TEXT NOT NULL DEFAULT '',
                attempts INTEGER NOT NULL DEFAULT 0,
                send_count INTEGER NOT NULL DEFAULT 0,
                ip TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                last_sent_at INTEGER NOT NULL DEFAULT 0,
                expires_at INTEGER NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_users_role ON users(role)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_messages_users ON messages(sender_id, receiver_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_registration_attempts_ip_created ON registration_attempts(ip, created_at)")
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (int(time.time()),))
        conn.execute("DELETE FROM email_login_challenges WHERE expires_at < ?", (int(time.time()) - 86400,))
        conn.execute("CREATE INDEX IF NOT EXISTS idx_email_challenges_user_created ON email_login_challenges(user_id, created_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_email_challenges_ip_created ON email_login_challenges(ip, created_at)")
        count = conn.execute("SELECT COUNT(*) FROM categories").fetchone()[0]
        if count == 0:
            conn.executemany("INSERT INTO categories(name) VALUES (?)", [
                ("Matematyka",), ("Język angielski",), ("Fizyka",),
                ("Chemia",), ("Informatyka",), ("Inne",)
            ])
    create_admin_from_environment()


def password_hash(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return "scrypt$16384$8$1$" + salt.hex() + "$" + digest.hex()


def password_check(password, encoded):
    try:
        if encoded.startswith("scrypt$"):
            _, n, r, p, salt_hex, digest_hex = encoded.split("$")
            digest = hashlib.scrypt(
                password.encode("utf-8"),
                salt=bytes.fromhex(salt_hex),
                n=int(n),
                r=int(r),
                p=int(p),
                dklen=len(bytes.fromhex(digest_hex)),
            )
            return hmac.compare_digest(digest.hex(), digest_hex)
        algorithm, iterations, salt_hex, digest_hex = encoded.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), int(iterations))
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def password_needs_rehash(encoded):
    return not isinstance(encoded, str) or not encoded.startswith("scrypt$")


class EmailDeliveryError(Exception):
    pass


class LoginChallengeError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class BotProtectionUnavailable(Exception):
    pass


def valid_email(email):
    return bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email))


def masked_email(email):
    local, domain = email.split("@", 1)
    return f"{local[:1]}***@{domain}"


def email_code_hash(challenge_id, code):
    payload = f"email-login:{challenge_id}:{code}".encode("utf-8")
    return hmac.new(COOKIE_SECRET.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def verify_turnstile_token(token):
    if not TURNSTILE_CONFIGURED:
        return True
    if not TURNSTILE_SITE_KEY or not TURNSTILE_SECRET_KEY:
        raise BotProtectionUnavailable("Ochrona antybotowa nie jest poprawnie skonfigurowana.")
    if not token or len(token) > 2048:
        return False

    payload = urlencode({
        "secret": TURNSTILE_SECRET_KEY,
        "response": token,
    }).encode("utf-8")
    request = Request(
        "https://challenges.cloudflare.com/turnstile/v0/siteverify",
        data=payload,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=10) as response:
            if response.status != 200:
                raise BotProtectionUnavailable("Nie udało się zweryfikować ochrony antybotowej.")
            result = json.loads(response.read().decode("utf-8"))
    except (URLError, TimeoutError, UnicodeDecodeError, json.JSONDecodeError) as error:
        print("Cloudflare Turnstile verification is unavailable.", file=sys.stderr)
        raise BotProtectionUnavailable("Nie udało się zweryfikować ochrony antybotowej.") from error
    return bool(
        isinstance(result, dict)
        and result.get("success")
        and result.get("hostname") == urlparse(BASE_URL).hostname
    )


def validate_bot_protection(data):
    if str(data.get("website", "")).strip():
        return 400, "Nieprawidłowe dane."
    try:
        if not verify_turnstile_token(str(data.get("turnstileToken", "")).strip()):
            return 403, "Potwierdź, że nie jesteś botem, i spróbuj ponownie."
    except BotProtectionUnavailable as error:
        return 503, str(error)
    return None


def send_login_code(email, code):
    if EMAIL_PROVIDER == "gmail":
        if not valid_email(GMAIL_SMTP_USER) or not GMAIL_SMTP_PASSWORD:
            raise EmailDeliveryError("Uzupełnij konfigurację Gmail SMTP w ustawieniach Render.")
        message = EmailMessage()
        message["Subject"] = "Kod potwierdzający logowanie do Studi"
        message["From"] = formataddr(("Studi", GMAIL_SMTP_USER))
        message["To"] = email
        message.set_content(
            f"Twój jednorazowy kod do Studi: {code}\n"
            "Kod jest ważny przez 10 minut. Nie udostępniaj go nikomu."
        )
        message.add_alternative(
            f"<p>Twój jednorazowy kod do Studi:</p>"
            f"<p style=\"font-size:28px;font-weight:bold;letter-spacing:5px\">{code}</p>"
            "<p>Kod jest ważny przez 10 minut. Nie udostępniaj go nikomu.</p>",
            subtype="html",
        )
        try:
            with smtplib.SMTP("smtp.gmail.com", 587, timeout=15) as smtp:
                smtp.ehlo()
                smtp.starttls(context=ssl.create_default_context())
                smtp.ehlo()
                smtp.login(GMAIL_SMTP_USER, GMAIL_SMTP_PASSWORD)
                smtp.send_message(message)
        except (smtplib.SMTPException, OSError) as error:
            print("Gmail SMTP nie wysłał kodu logowania.", file=sys.stderr)
            raise EmailDeliveryError("Nie udało się wysłać kodu. Sprawdź ustawienia Gmail SMTP w Render.") from error
        return
    if EMAIL_PROVIDER != "resend":
        raise EmailDeliveryError("Wybrano nieobsługiwaną usługę wysyłki e-mail.")
    if not RESEND_API_KEY or not EMAIL_FROM:
        raise EmailDeliveryError("Wysyłka kodów e-mail nie jest skonfigurowana.")
    payload = {
        "from": EMAIL_FROM,
        "to": [email],
        "subject": "Kod potwierdzający logowanie do Studi",
        "text": f"Twój jednorazowy kod do Studi: {code}\nKod jest ważny przez 10 minut. Nie udostępniaj go nikomu.",
        "html": f"<p>Twój jednorazowy kod do Studi:</p><p style=\"font-size:28px;font-weight:bold;letter-spacing:5px\">{code}</p><p>Kod jest ważny przez 10 minut. Nie udostępniaj go nikomu.</p>",
    }
    request = Request(
        "https://api.resend.com/emails",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {RESEND_API_KEY}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=15) as response:
            response.read()
            if response.status not in (200, 201):
                raise EmailDeliveryError("Nie udało się wysłać kodu e-mail.")
    except HTTPError as error:
        print(f"Resend odrzucił wysyłkę wiadomości (HTTP {error.code}).", file=sys.stderr)
        raise EmailDeliveryError("Nie udało się wysłać kodu e-mail.") from error
    except (URLError, TimeoutError) as error:
        print("Nie udało się połączyć z usługą wysyłki e-mail.", file=sys.stderr)
        raise EmailDeliveryError("Nie udało się wysłać kodu e-mail.") from error


def send_challenge_code(challenge_id, requested_email=None):
    now = int(time.time())
    with db() as conn:
        row = conn.execute("""
            SELECT c.*, u.email, u.active
            FROM email_login_challenges c
            JOIN users u ON u.id=c.user_id
            WHERE c.challenge_id=?
        """, (challenge_id,)).fetchone()
        if not row:
            raise LoginChallengeError(410, "Ta próba logowania wygasła. Zaloguj się ponownie.")
        if not row["active"]:
            conn.execute("DELETE FROM email_login_challenges WHERE challenge_id=?", (challenge_id,))
            raise LoginChallengeError(403, "To konto jest nieaktywne.")
        if row["expires_at"] <= now:
            conn.execute("DELETE FROM email_login_challenges WHERE challenge_id=?", (challenge_id,))
            raise LoginChallengeError(410, "Kod wygasł. Zaloguj się ponownie.")
        if requested_email is None and row["last_sent_at"] and now - row["last_sent_at"] < EMAIL_CODE_COOLDOWN:
            raise LoginChallengeError(429, "Poczekaj chwilę przed wysłaniem kolejnego kodu.")
        if row["send_count"] >= EMAIL_CODE_MAX_SENDS:
            raise LoginChallengeError(429, "Wykorzystano limit kodów. Zaloguj się ponownie później.")

        target_email = requested_email or row["pending_email"] or row["email"]
        if not valid_email(target_email):
            raise LoginChallengeError(400, "Podaj poprawny adres e-mail.")
        if requested_email is not None:
            existing = conn.execute(
                "SELECT 1 FROM users WHERE email=? AND id<>?",
                (target_email, row["user_id"]),
            ).fetchone()
            if existing:
                raise LoginChallengeError(409, "Konto z tym adresem e-mail już istnieje.")
            pending_email = "" if target_email == row["email"] else target_email
        else:
            pending_email = row["pending_email"]

        code = f"{secrets.randbelow(1_000_000):06d}"
        new_hash = email_code_hash(challenge_id, code)
        previous = (
            row["code_hash"],
            row["pending_email"],
            row["attempts"],
            row["send_count"],
            row["last_sent_at"],
            row["expires_at"],
        )
        updated = conn.execute("""
            UPDATE email_login_challenges
            SET code_hash=?, pending_email=?, attempts=0, send_count=send_count+1,
                last_sent_at=?, expires_at=?
            WHERE challenge_id=? AND send_count=? AND last_sent_at=?
        """, (new_hash, pending_email, now, now + EMAIL_CODE_TTL, challenge_id,
              row["send_count"], row["last_sent_at"]))
        if updated.rowcount != 1:
            raise LoginChallengeError(409, "Kod został już odświeżony. Spróbuj ponownie.")

    try:
        send_login_code(target_email, code)
    except EmailDeliveryError:
        with db() as conn:
            if previous[4] == 0:
                conn.execute(
                    "DELETE FROM email_login_challenges WHERE challenge_id=? AND code_hash=?",
                    (challenge_id, new_hash),
                )
            else:
                conn.execute("""
                    UPDATE email_login_challenges
                    SET code_hash=?, pending_email=?, attempts=?, send_count=?,
                        last_sent_at=?, expires_at=?
                    WHERE challenge_id=? AND code_hash=?
                """, (*previous, challenge_id, new_hash))
        raise
    return masked_email(target_email)


def begin_login_challenge(user_id, email, ip):
    now = int(time.time())
    challenge_id = secrets.token_urlsafe(32)
    with db() as conn:
        account_sends = conn.execute("""
            SELECT COUNT(*) FROM email_login_challenges
            WHERE user_id=? AND created_at>?
        """, (user_id, now - 15 * 60)).fetchone()[0]
        ip_sends = conn.execute("""
            SELECT COUNT(*) FROM email_login_challenges
            WHERE ip=? AND created_at>?
        """, (ip, now - 15 * 60)).fetchone()[0]
        if account_sends >= 5 or ip_sends >= EMAIL_CODE_MAX_IP_SENDS:
            raise LoginChallengeError(429, "Zbyt wiele prób wysłania kodu. Spróbuj ponownie za 15 minut.")
        conn.execute("""
            INSERT INTO email_login_challenges(
                challenge_id,user_id,code_hash,ip,created_at,expires_at
            ) VALUES(?,?,?,?,?,?)
        """, (challenge_id, user_id, "0" * 64, ip, now, now + EMAIL_CODE_TTL))
    try:
        email = send_challenge_code(challenge_id)
    except (EmailDeliveryError, LoginChallengeError):
        with db() as conn:
            conn.execute("DELETE FROM email_login_challenges WHERE challenge_id=?", (challenge_id,))
        raise
    return challenge_id, email


def create_admin_from_environment():
    email = os.getenv("STUDI_ADMIN_EMAIL", "").strip().lower()
    password = os.getenv("STUDI_ADMIN_PASSWORD", "")
    if not email or not password:
        return
    if len(password) < 12:
        raise RuntimeError("STUDI_ADMIN_PASSWORD musi mieć co najmniej 12 znaków.")
    with db() as conn:
        existing = conn.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
        if existing:
            conn.execute("""
                UPDATE users
                SET password_hash=?, role='admin', verified=1, active=1
                WHERE id=?
            """, (password_hash(password), existing["id"]))
        else:
            conn.execute("""
                INSERT INTO users(name,email,password_hash,role,verified,active,created_at)
                VALUES(?,?,?,?,1,1,?)
            """, ("Administrator", email, password_hash(password), "admin", int(time.time())))


def public_user(user):
    if user is None:
        return None
    return {key: value for key, value in user.items() if key not in ("password_hash", "expires_at")}


def signed_user_id(token):
    if not token:
        return None
    with db() as conn:
        row = conn.execute("""
            SELECT u.*, s.expires_at FROM sessions s
            JOIN users u ON u.id=s.user_id
            WHERE s.token=? AND s.expires_at>?
        """, (token, int(time.time()))).fetchone()
        return public_user(dict(row)) if row else None


def csrf_valid(handler):
    handler.parse_cookies()
    header = handler.headers.get("X-CSRF-Token", "")
    cookie = handler.cookies.get("studi_csrf")
    return bool(header and cookie and hmac.compare_digest(header, cookie.value))


init_db()


PAGE = r"""<!doctype html>
<html lang="pl">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Studi</title>
  <meta name="description" content="Studi to projekt non-profit, który pomaga uczniom znaleźć korepetytorów i ułatwia dzielenie się wiedzą.">
  GOOGLE_VERIFICATION_META
  <meta name="robots" content="index,follow">
  <meta name="theme-color" content="#eff9ff">
  <link rel="icon" type="image/png" sizes="256x256" href="/favicon.png?v=9">
  <link rel="apple-touch-icon" sizes="256x256" href="/favicon.png?v=9">
  <link rel="canonical" href="BASE_URL_PLACEHOLDER">
  <meta property="og:title" content="Studi">
  <meta property="og:description" content="Łączymy uczniów z korepetytorami. Prościej, bliżej i dla dobra edukacji.">
  <meta property="og:type" content="website">
  <meta property="og:url" content="BASE_URL_PLACEHOLDER">
  <style>
    :root{--ink:#28333f;--muted:#667583;--line:#dce6ed;--surface:#fff;--bg:#f1f8fc;--primary:#5576b8;--primary2:#405f9e;--lav:#e9f3f9;--green:#667887;--shadow:0 10px 28px rgba(48,78,112,.07)}
    *{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;font-family:"DM Sans",sans-serif;color:var(--ink);background:var(--bg)}button,input,select,textarea{font:inherit}button,a{-webkit-tap-highlight-color:transparent}a{color:inherit;text-decoration:none}.shell{max-width:1180px;margin:auto;padding-left:24px;padding-right:24px}.topbar{height:78px;display:flex;align-items:center;justify-content:space-between}.brand{display:flex;align-items:center;gap:10px;font-family:"Manrope";font-size:22px;font-weight:800}.mark{width:38px;height:38px;border-radius:12px;background:var(--primary);color:white;display:grid;place-items:center;box-shadow:0 8px 18px rgba(103,80,180,.18)}.nav{display:flex;align-items:center;gap:26px;color:#626477;font-size:14px;font-weight:600}.nav a:hover{color:var(--primary)}.actions{display:flex;gap:9px}.btn{height:44px;border:0;border-radius:11px;padding:0 17px;display:inline-flex;align-items:center;justify-content:center;gap:8px;font-weight:700;cursor:pointer;transition:.18s ease;background:white;color:var(--ink)}.btn:hover{transform:translateY(-1px)}.btn-primary{background:var(--primary);color:white;box-shadow:0 9px 22px rgba(103,80,180,.16)}.btn-primary:hover{background:var(--primary2)}.btn-outline{border:1px solid var(--line)}.btn-soft{background:var(--lav);color:var(--primary)}.btn-small{height:38px;padding:0 13px;font-size:13px}.icon-btn{width:42px;height:42px;border:1px solid var(--line);border-radius:11px;background:white;display:grid;place-items:center;cursor:pointer}.hero-wrap{background:linear-gradient(180deg,#fff 0%,#fbfbfd 100%)}.hero{min-height:580px;display:grid;grid-template-columns:1.08fr .92fr;align-items:center;gap:54px;padding-top:44px;padding-bottom:64px}.eyebrow{display:inline-flex;border-radius:999px;background:#edf7f3;color:#258163;padding:8px 12px;font-size:13px;font-weight:800}.hero h1,.section-title,.welcome h1,.auth h2,.panel h2{font-family:"Manrope";margin:0}.hero h1{font-size:58px;line-height:1.06;letter-spacing:-3.2px;margin:20px 0 18px}.accent{color:var(--primary)}.hero-copy{max-width:590px;color:var(--muted);font-size:18px;line-height:1.65}.hero-actions{display:flex;gap:11px;margin-top:28px}.hero-actions .btn{height:52px;padding:0 21px}.hero-note{margin-top:16px;color:#858798;font-size:13px}.hero-card{background:white;border:1px solid var(--line);border-radius:24px;box-shadow:var(--shadow);padding:22px;position:relative}.hero-card:before{content:"";position:absolute;inset:-18px 20px auto -18px;height:150px;border-radius:24px;background:#ece8f8;z-index:-1;transform:rotate(-3deg)}.demo-badge{display:inline-flex;padding:7px 9px;border-radius:8px;background:#fff4d6;color:#8a6818;font-size:11px;font-weight:800}.people{display:flex;flex-direction:column;gap:12px;margin-top:18px}.person{display:flex;align-items:center;gap:11px;padding:12px;border:1px solid var(--line);border-radius:14px}.avatar{width:46px;height:46px;border-radius:14px;display:grid;place-items:center;background:var(--lav);color:var(--primary);font-weight:800}.person div:last-child{margin-left:auto;text-align:right}.person small{display:block;color:var(--muted);margin-top:3px}.section{padding-top:74px;padding-bottom:74px}.section-alt{background:white;border-top:1px solid #f0eff4;border-bottom:1px solid #f0eff4}.section-head{display:flex;align-items:end;justify-content:space-between;margin-bottom:26px}.section-title{font-size:32px;letter-spacing:-1.4px}.section-head p{margin:7px 0 0;color:var(--muted)}.grid3{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}.benefit,.step,.value-card,.teacher-card,.panel,.filter-panel{background:white;border:1px solid var(--line);border-radius:18px}.benefit,.step,.value-card{padding:24px}.benefit-icon,.step-num{width:44px;height:44px;border-radius:13px;background:var(--lav);color:var(--primary);display:grid;place-items:center;font-weight:800;margin-bottom:18px}.benefit h3,.step h3,.value-card h3{font-family:"Manrope";margin:0 0 8px;font-size:17px}.benefit p,.step p,.value-card p{margin:0;color:var(--muted);line-height:1.58;font-size:14px}    .empty-state{grid-column:1/-1;padding:40px 24px;text-align:center}.empty-state h3{font-family:"Manrope";font-size:20px;margin:10px 0 7px}.empty-state p{color:var(--muted);margin:0 0 18px}.student-empty{display:flex;align-items:center;justify-content:center;gap:22px;padding:28px 20px;text-align:left}.empty-illustration{position:relative;display:grid;place-items:center;flex:0 0 86px;width:86px;height:86px;border-radius:26px;background:linear-gradient(145deg,#e7f0f7,#f3f7fb);color:#4f75b8}.empty-illustration:after{content:"";position:absolute;width:12px;height:12px;right:-4px;top:8px;border-radius:50%;background:#cbd9e8}.empty-illustration svg{width:42px;height:42px;stroke:currentColor;stroke-width:1.8;fill:none;stroke-linecap:round;stroke-linejoin:round}.empty-copy{max-width:440px}.empty-kicker{color:#4f75b8;font-size:10px;font-weight:800;letter-spacing:.11em;text-transform:uppercase}.empty-copy h3{margin:7px 0;font-size:18px}.empty-copy p{margin:0 0 14px;line-height:1.55}.compact-empty{display:flex;align-items:center;gap:12px;padding:17px 4px 5px;text-align:left}.compact-empty .empty-illustration{flex:0 0 40px;width:40px;height:40px;border-radius:13px}.compact-empty .empty-illustration:after{display:none}.compact-empty .empty-illustration svg{width:21px;height:21px}.compact-empty p{margin:0;font-size:13px;line-height:1.5}.mission{display:grid;grid-template-columns:1fr 1fr;gap:48px;align-items:center}.mission-copy h2{font-family:"Manrope";font-size:38px;letter-spacing:-1.8px;margin:0 0 16px}.mission-copy p{color:var(--muted);line-height:1.75}.mission-list{display:grid;gap:10px}.value-card{display:flex;gap:14px}.value-card .benefit-icon{flex:0 0 44px;margin:0}.teacher-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}.teacher-card{padding:16px}.teacher-top{display:flex;gap:12px;align-items:center}.teacher-card h3{margin:0 0 3px;font-size:16px}.teacher-card p{color:var(--muted);font-size:13px;line-height:1.5}.teacher-meta{display:flex;justify-content:space-between;align-items:center;border-top:1px solid var(--line);padding-top:12px}.muted{color:var(--muted)}.footer{background:#24243a;color:white}.footer-inner{padding-top:38px;padding-bottom:38px;display:grid;grid-template-columns:1.5fr 1fr 1fr;gap:30px}.footer p{color:#bbbace;line-height:1.65}.footer h4{margin:0 0 12px}.footer-links{display:grid;gap:9px;color:#d2d0de;font-size:14px}.bottom-footer{border-top:1px solid rgba(255,255,255,.1);padding:18px 24px;color:#aaa8ba;font-size:12px;display:flex;justify-content:space-between}
    .dashboard{min-height:100vh;background:var(--bg)}.sidebar{position:fixed;z-index:20;left:0;top:0;bottom:0;width:230px;background:white;border-right:1px solid var(--line);padding:22px 16px;display:flex;flex-direction:column}.sidebar .brand{padding:3px 8px 28px}.side-nav{display:flex;flex-direction:column;gap:5px}.side-link{height:48px;border-radius:11px;padding:0 13px;display:flex;align-items:center;gap:12px;color:#74778a;font-size:14px;font-weight:700;cursor:pointer;border:0;background:none;width:100%;text-align:left}.side-link.active,.side-link:hover{background:var(--lav);color:var(--primary)}.side-bottom{margin-top:auto}.dash-main{margin-left:230px;min-height:100vh}.dash-top{height:76px;background:white;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;padding:0 34px;position:sticky;top:0;z-index:10}.dash-search{width:min(420px,45%);position:relative}.dash-search input{width:100%;height:44px;border:1px solid var(--line);border-radius:11px;padding:0 42px;background:#fafafa;outline:none}.dash-search span{position:absolute;left:14px;top:11px;color:#989aaa}.top-profile{display:flex;align-items:center;gap:10px;font-size:14px;font-weight:700}.content{max-width:1120px;margin:auto;padding:32px 34px 50px}.welcome{display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:24px}.welcome h1{font-size:34px;letter-spacing:-1.5px;margin:0 0 7px}.welcome p{color:var(--muted);margin:0}.filter-panel{padding:16px;display:grid;grid-template-columns:1.3fr repeat(4,1fr) auto;gap:9px;margin-bottom:24px}.field label{display:block;font-size:11px;font-weight:800;color:#8b8d9b;margin:0 0 6px 5px}.field input,.field select,.field textarea{width:100%;height:44px;border:1px solid var(--line);border-radius:10px;background:white;padding:0 11px;color:var(--ink);outline:none}.field textarea{height:100px;padding:10px;resize:vertical}.field input:focus,.field select:focus,.field textarea:focus{border-color:#aa9bd7;box-shadow:0 0 0 3px var(--lav)}.filter-panel .btn{align-self:end;height:44px}.dash-grid{display:grid;grid-template-columns:2fr 1fr;gap:18px}.panel{padding:18px}.panel-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:14px}.panel-head h3{margin:0;font-family:"Manrope";font-size:17px}.panel-head button{border:0;background:none;color:var(--primary);font-weight:800;cursor:pointer}.teacher-row{display:flex;gap:12px;align-items:center;padding:11px 0;border-top:1px solid #f1f1f5}.teacher-row:first-of-type{border-top:0}.teacher-row-info{flex:1}.teacher-row-info h4{margin:0 0 3px;font-size:14px}.teacher-row-info p{margin:0;font-size:12px;color:var(--muted)}.search-layout{display:grid;grid-template-columns:250px 1fr;gap:18px}.filters{height:max-content}.filters .field{margin-bottom:12px}.results-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}.profile-hero{background:white;border:1px solid var(--line);border-radius:22px;padding:24px;display:grid;grid-template-columns:auto 1fr auto;gap:18px}.profile-hero .avatar{width:94px;height:94px;border-radius:24px;font-size:28px}.profile-hero h1{font-size:30px;margin:0 0 7px}.profile-actions{display:flex;gap:8px}.profile-body{display:grid;grid-template-columns:1.6fr .8fr;gap:18px;margin-top:18px}.auth-wrap{min-height:100vh;background:linear-gradient(135deg,#faf9ff,#f3f6fb);display:grid;place-items:center;padding:24px}.auth-card{width:min(900px,100%);min-height:560px;background:white;border-radius:26px;box-shadow:var(--shadow);display:grid;grid-template-columns:.85fr 1.15fr;overflow:hidden}.auth-aside{background:var(--primary);color:white;padding:38px;display:flex;flex-direction:column;justify-content:space-between}.auth-aside h2{font-size:34px;line-height:1.15;margin:40px 0 14px}.auth-aside p{color:#ece8fb;line-height:1.6}.auth-form{padding:38px 46px}.auth-form h2{font-size:28px;margin-bottom:6px}.auth-form>p{color:var(--muted);margin-bottom:20px}.auth-form .field{margin-bottom:13px}.auth-form .btn{width:100%;height:48px}.role-options{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin:8px 0 16px}.role-option{border:1px solid var(--line);border-radius:13px;padding:14px;cursor:pointer}.role-option.active{border-color:var(--primary);background:var(--lav)}.role-option strong{display:block;margin-bottom:4px}.role-option span{font-size:12px;color:var(--muted)}.toast{position:fixed;right:24px;bottom:24px;background:#24243a;color:white;border-radius:11px;padding:13px 16px;font-size:13px;box-shadow:var(--shadow);z-index:100}.modal-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}.modal-actions{display:flex;justify-content:flex-end;gap:8px;margin-top:16px}.admin-table{width:100%;border-collapse:collapse;font-size:13px}.admin-table th{text-align:left;color:var(--muted);padding:10px;border-bottom:1px solid var(--line)}.admin-table td{padding:12px 10px;border-bottom:1px solid #f2f1f5}.admin-table-wrap{overflow:auto}
    @media(max-width:980px){.nav{display:none}.hero{grid-template-columns:1fr}.hero-card{display:none}.hero h1{font-size:48px}.grid3,.teacher-grid{grid-template-columns:repeat(2,1fr)}.sidebar{width:82px;padding:22px 12px}.sidebar .brand span,.side-link span,.side-bottom span{display:none}.side-link{justify-content:center;padding:0}.dash-main{margin-left:82px}.filter-panel{grid-template-columns:repeat(3,1fr)}.search-layout{grid-template-columns:210px 1fr}}
    @media(max-width:720px){.topbar{height:68px}.actions .btn-outline{display:none}.hero{min-height:auto;padding-top:36px}.hero h1{font-size:42px;letter-spacing:-2px}.hero-copy{font-size:16px}.hero-actions{flex-direction:column}.hero-actions .btn{width:100%}.grid3,.teacher-grid,.mission{grid-template-columns:1fr}.section{padding-top:48px;padding-bottom:48px}.section-head{align-items:flex-start}.footer-inner{grid-template-columns:1fr}.bottom-footer{flex-direction:column;gap:8px}.sidebar{left:0;right:0;top:auto;width:auto;height:68px;bottom:0;border-right:0;border-top:1px solid var(--line);padding:7px 12px;display:block}.sidebar .brand,.side-bottom{display:none}.side-nav{flex-direction:row;justify-content:space-around}.side-link{width:58px;height:54px}.dash-main{margin-left:0;padding-bottom:68px}.dash-top{height:68px;padding:0 18px}.dash-search{display:none}.content{padding:24px 16px 40px}.welcome h1{font-size:27px}.welcome .btn{display:none}.filter-panel{grid-template-columns:1fr 1fr}.filter-panel .field:first-child,.filter-panel .btn{grid-column:1/-1}.dash-grid{grid-template-columns:1fr}.search-layout{grid-template-columns:1fr}.filters{display:grid;grid-template-columns:1fr 1fr}.filters h3{grid-column:1/-1}.results-grid{grid-template-columns:1fr}.profile-hero{grid-template-columns:auto 1fr}.profile-actions{grid-column:1/-1}.profile-body{grid-template-columns:1fr}.auth-card{grid-template-columns:1fr}.auth-aside{display:none}.auth-form{padding:30px 20px}.modal-grid{grid-template-columns:1fr}.role-options{grid-template-columns:1fr}.student-empty{flex-direction:column;gap:14px;padding:22px 10px;text-align:center}.empty-copy{max-width:100%}.compact-empty{padding-left:0}}
  </style>
  <style>
    .password-control{position:relative}
    .password-control input{padding-right:76px}
    .password-toggle{position:absolute;right:9px;top:50%;transform:translateY(-50%);border:0;background:transparent;color:var(--primary);font-size:12px;font-weight:800;cursor:pointer;padding:7px}
    .password-toggle:focus-visible{outline:2px solid var(--primary);border-radius:6px}
    .verification-actions{display:flex;gap:8px;flex-wrap:wrap;margin:12px 0}
    .auth-form .verification-actions .btn{width:auto;height:40px}
    #emailCode{text-align:center;letter-spacing:.3em;font-size:20px}
    #changeEmailPanel{margin-top:12px}
    body{font-family:Inter,"Segoe UI",Arial,sans-serif}
    .brand,.hero h1,.section-title,.welcome h1,.auth h2,.panel h2,.benefit h3,.step h3,.value-card h3,.empty-state h3,.mission-copy h2,.panel-head h3{font-family:inherit}
    .mark{border-radius:9px;box-shadow:none}
    .btn{border-radius:8px;box-shadow:none}
    .btn:hover{transform:none}
    .btn-primary{box-shadow:none}
    .btn-soft{background:#e9f3f9;color:#405f9e}
    .icon-btn,.field input,.field select,.field textarea{border-radius:8px}
    .nav{color:#5f6469}
    .studi-logo{display:block;width:128px;max-width:100%;height:auto}
    .sidebar .studi-logo{width:120px}
    .footer .studi-logo{width:118px}
    .dash-top{gap:14px}
    .dash-brand{flex:0 0 auto;padding:0;border:0;background:transparent;cursor:pointer}
    .dash-brand .studi-logo{width:120px}
    .dash-search{flex:1;max-width:420px;width:auto;min-width:0}
    .top-profile{border:0;background:transparent;color:inherit;cursor:pointer;padding:5px 8px;border-radius:10px;transition:background .15s ease}
    .top-profile:hover{background:#e7f1f8}
    .top-profile:focus-visible{outline:2px solid #5576b8;outline-offset:2px}
    @media(max-width:980px){.sidebar .brand{width:100%;overflow:hidden}.sidebar .studi-logo{width:56px}}
    @media(max-width:720px){.dash-top{gap:10px;padding:0 14px}.dash-brand .studi-logo{width:110px}}
    @media(max-width:380px){.dash-brand .studi-logo{width:96px}.top-profile span{display:none}}
    .hero-wrap{background:#eef7fc}
    .hero h1{font-size:54px;letter-spacing:-1.8px}
    .eyebrow{background:#e5f0f8;color:#49699f;border-radius:6px}
    .hero-card{border-radius:14px;box-shadow:none}
    .hero-card:before{display:none}
    .demo-badge{background:#e8f2f8;color:#49699f;border-radius:6px}
    .person,.benefit,.step,.value-card,.teacher-card,.panel,.filter-panel{border-radius:12px;box-shadow:none}
    .avatar{background:#e8f2f8;color:#49699f;border-radius:10px}
    .section-alt{background:#f6fafc;border-color:#e2ebf1}
    .benefit-icon,.step-num{background:#e8f2f8;color:#49699f;border-radius:9px}
    .side-link{color:#60666b}
    .side-link.active,.side-link:hover{background:#e7f1f8;color:#405f9e}
    .dash-search input{background:#fafafa}
    .dash-search span{color:#747a7f}
    .field label{color:#70767b}
    .field input:focus,.field select:focus,.field textarea:focus{border-color:#89a4cd;box-shadow:0 0 0 3px #e9f3f9}
    .teacher-row{border-color:#e8e9eb}
    .profile-hero{border-radius:14px}
    .auth-wrap{min-height:100vh;min-height:100dvh;background:#eef7fc;display:block;padding:0}
    .auth-card{width:100%;min-height:100vh;min-height:100dvh;border-radius:0;box-shadow:none;grid-template-columns:minmax(0,.85fr) minmax(0,1.15fr)}
    .auth-aside{min-width:0;background:#496ba8;padding:clamp(28px,5vh,64px) clamp(24px,5vw,72px)}
    .auth-form{width:min(560px,100%);min-width:0;align-self:center;justify-self:center;padding:clamp(32px,5vh,58px) clamp(24px,5vw,60px)}
    .auth-aside p{color:#d5d7d9}
    .footer{background:#e8f0f7;color:#26384a}
    .footer p{color:#5d7082}
    .footer-links{color:#4d6275}
    .bottom-footer{border-color:rgba(38,56,74,.14);color:#687b8d}
    .toast{background:#2d405d}
    .hero-note{color:#747a7f}
    .welcome h1{letter-spacing:-.8px}
    .section-title{letter-spacing:-.7px}
    @media(max-width:720px){.hero h1{font-size:40px;letter-spacing:-1.2px}}
    @media(max-width:720px){.auth-wrap{padding:0}.auth-card{grid-template-columns:1fr}.auth-aside{display:none}.auth-form{width:min(480px,100%);padding:30px 20px}}
    .mobile-menu{display:none;position:relative;margin-left:auto}
    .mobile-menu summary{list-style:none;cursor:pointer;border:1px solid var(--line);border-radius:8px;padding:10px 13px;background:#fff;color:var(--ink);font-size:14px;font-weight:700}
    .mobile-menu summary::-webkit-details-marker{display:none}
    .mobile-menu-summary{width:44px;height:44px;padding:0!important;border-radius:10px!important;display:grid;place-items:center}
    .hamburger-icon{width:20px;height:14px;display:grid;align-content:space-between}
    .hamburger-icon span{display:block;width:20px;height:2px;border-radius:2px;background:currentColor}
    .mobile-menu-panel{position:absolute;top:calc(100% + 8px);right:0;z-index:30;width:min(280px,calc(100vw - 32px));padding:12px;background:#fff;border:1px solid var(--line);border-radius:10px;box-shadow:0 12px 28px rgba(0,0,0,.1);display:grid;gap:6px}
    .mobile-menu-panel a{padding:10px 12px;border-radius:6px;font-size:14px;font-weight:600}
    .mobile-menu-panel a:hover{background:#f3f4f5}
    .mobile-menu-panel .btn{width:100%;height:42px}
    .hero-card a.person{cursor:pointer;text-align:left;color:inherit;text-decoration:none;transition:background-color .15s ease,border-color .15s ease}
    .hero-card a.person:hover{background:#f7f8f8;border-color:#ccd0d2}
    .hero-card a.person:focus-visible{outline:2px solid #60666b;outline-offset:2px}
    .footer-brand{width:max-content;color:inherit}
    .loading-screen{position:fixed;inset:0;z-index:9999;display:grid;place-items:center;background:#eff7fc;transition:opacity .24s ease,visibility .24s ease}
    .loading-screen.is-hidden{opacity:0;visibility:hidden;pointer-events:none}
    .loading-card{text-align:center;color:#405f78}
    .loading-card img{display:block;width:min(210px,58vw);height:auto;margin:0 auto 24px}
    .loading-card p{margin:0 0 14px;font-size:16px;font-weight:700}
    .loading-card span{display:block;width:38px;height:38px;margin:auto;border:3px solid #b9ccdc;border-top-color:#5576b8;border-radius:50%;animation:studi-loading .8s linear infinite}
    @keyframes studi-loading{to{transform:rotate(360deg)}}
    @media(prefers-reduced-motion:reduce){.loading-card span{animation:none}.loading-screen{transition:none}}
    @media(max-width:980px){.mobile-menu{display:block}.hero{gap:28px}.hero-card{display:block}}
    @media(max-width:720px){.actions{display:none}.side-nav{gap:4px}.side-link{flex:1;min-width:0;width:auto}.auth-wrap{padding:0}.auth-card{grid-template-columns:1fr}.auth-aside{display:none}.auth-form{width:min(480px,100%);padding:30px 20px}}
   :root{
     --ink:#202b36;--muted:#627486;--line:#d8e2eb;--surface:#fff;
     --bg:#f3f7fb;--primary:#4f75b8;--primary2:#385e9a;
     --lav:#e7f0f7;--green:#657d91;
     --shadow:0 16px 38px rgba(43,68,96,.1)
   }
   body{background:var(--bg);color:var(--ink)}
   .hero-wrap{
     position:relative;isolation:isolate;overflow:hidden;
     background:linear-gradient(145deg,#fbfdff 0%,#edf4f9 100%)
   }
   .hero-wrap:before,.hero-wrap:after{content:"";position:absolute;z-index:0;pointer-events:none;border-radius:50%}
   .hero-wrap:before{width:390px;height:390px;right:-120px;top:-175px;border:58px solid rgba(79,117,184,.11)}
   .hero-wrap:after{width:330px;height:330px;left:-145px;bottom:-190px;background:rgba(166,181,196,.16)}
   .topbar,.hero{position:relative;z-index:1}
   .nav{color:#526578}
   .nav a{padding:10px 12px;border-radius:10px;transition:background .18s ease,color .18s ease}
   .nav a:hover{background:#e5eef6;color:var(--primary2)}
   .btn{border-radius:11px;transition:transform .18s ease,background .18s ease,box-shadow .18s ease}
   .btn:hover{transform:translateY(-2px)}
   .btn-primary{background:var(--primary);box-shadow:0 8px 18px rgba(79,117,184,.2)}
   .btn-primary:hover{background:var(--primary2);box-shadow:0 10px 22px rgba(56,94,154,.22)}
   .btn-outline{border-color:#cddae6;background:rgba(255,255,255,.9)}
   .btn-soft{background:var(--lav);color:var(--primary2)}
   .hero h1{color:#202b36}
   .eyebrow,.demo-badge{background:#e4edf5;color:#42648f;border-radius:999px}
   .hero-card{
     border:1px solid rgba(205,219,232,.9);border-radius:22px;
     box-shadow:0 20px 48px rgba(43,68,96,.12)
   }
   .hero-card:before{display:none}
   .person,.benefit,.step,.value-card,.teacher-card,.panel,.filter-panel{
     border:1px solid var(--line);border-radius:18px;
     box-shadow:0 8px 24px rgba(43,68,96,.055)
   }
   .person{background:#fff}
   .person:hover,.teacher-card:hover{border-color:#bdcfe0;box-shadow:0 12px 28px rgba(43,68,96,.1)}
   .avatar,.benefit-icon,.step-num{background:#e7f0f7;color:#41679d}
   .section-alt{background:linear-gradient(180deg,#fff,#f8fbfd);border-color:#e4ebf1}
   .section-title:after{
     content:"";display:block;width:42px;height:4px;margin-top:10px;
     border-radius:4px;background:linear-gradient(90deg,#4f75b8,#aeb8c3)
   }
   .sidebar{background:rgba(255,255,255,.96);box-shadow:4px 0 24px rgba(43,68,96,.035)}
   .side-link{position:relative;color:#5d7082;border-radius:12px}
   .side-link.active,.side-link:hover{background:#e7f0f7;color:#385e91}
   .side-link.active:before{
     content:"";position:absolute;left:0;top:11px;bottom:11px;width:3px;
     border-radius:3px;background:var(--primary)
   }
   .dash-top{background:rgba(255,255,255,.94);box-shadow:0 4px 18px rgba(43,68,96,.035)}
   .dash-search input{background:#f7fafc;border-color:#d6e1ea}
   .content{padding-top:38px}
   .filter-panel,.panel,.teacher-card,.profile-hero{background:var(--surface)}
   .field label{color:#566a7d}
   .field input:focus,.field select:focus,.field textarea:focus{
     border-color:#7898c2;box-shadow:0 0 0 3px rgba(79,117,184,.14)
   }
   .auth-wrap{
     background:
       radial-gradient(circle at 90% 15%,rgba(79,117,184,.1) 0 150px,transparent 151px),
       linear-gradient(145deg,#f9fcff,#eaf2f8);
     display:grid;place-items:center;padding:24px
   }
   .auth-card{
     width:min(1000px,100%);min-height:600px;border:1px solid rgba(255,255,255,.9);
     border-radius:26px;box-shadow:0 24px 60px rgba(43,68,96,.13);
     grid-template-columns:.86fr 1.14fr
   }
   .auth-aside{
     position:relative;isolation:isolate;overflow:hidden;
     background:linear-gradient(150deg,#f4f8fc 0%,#e6eff7 100%);
     color:#263548
   }
   .auth-aside:before,.auth-aside:after{
     content:"";position:absolute;z-index:0;border-radius:50%;pointer-events:none
   }
   .auth-aside>*{position:relative;z-index:1}
   .auth-aside:before{width:270px;height:270px;right:-125px;top:-105px;border:38px solid rgba(79,117,184,.1)}
   .auth-aside:after{width:210px;height:210px;left:-110px;bottom:-115px;background:rgba(79,117,184,.07)}
   .auth-aside p{color:#60748a}
   .auth-form{background:#fff}
   .footer{background:#e8f0f7;color:#26384a}
   .footer p{color:#5d7082}
   .footer-links{color:#4d6275}
   .bottom-footer{border-top:1px solid rgba(38,56,74,.14);color:#687b8d}
   .toast{background:#2c3d50}
   .mobile-menu summary{border-color:#d3dfe9;box-shadow:0 4px 14px rgba(43,68,96,.06)}
   .mobile-menu-panel{border-color:#d8e2eb;box-shadow:0 14px 32px rgba(43,68,96,.13)}
   button:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible{
     outline:3px solid rgba(79,117,184,.42);outline-offset:2px
   }
   .studi-logo{border-radius:0}
   .lesson-row{display:grid;grid-template-columns:86px 1fr auto;align-items:center;gap:14px;padding:14px 0;border-top:1px solid var(--line)}
   .lesson-row:first-of-type{border-top:0}
   .lesson-date{display:grid;place-items:center;width:72px;height:72px;border-radius:14px;background:#edf4fa;color:#41679d;text-align:center}
   .lesson-date strong{font-size:14px}.lesson-date span{font-size:12px}
   .lesson-info h3{margin:0 0 5px;font-size:16px}.lesson-info p{margin:0;color:var(--muted);font-size:13px}
   .lesson-status{padding:7px 9px;border-radius:999px;background:#edf7f1;color:#34765a;font-size:12px;font-weight:800}
   .calendar-weekdays,.calendar-grid{display:grid;grid-template-columns:repeat(7,minmax(0,1fr))}
   .calendar-weekdays strong{text-align:center;padding:8px;color:var(--muted);font-size:12px}
   .calendar-grid{border-top:1px solid var(--line);border-left:1px solid var(--line)}
   .calendar-day{min-height:110px;padding:8px;border-right:1px solid var(--line);border-bottom:1px solid var(--line);background:#fff}
   .calendar-day.outside{background:#f7fafc}.calendar-day.today{background:#f2f7fb}
   .calendar-day>strong{display:block;margin-bottom:6px;font-size:12px}
   .calendar-event{width:100%;min-height:38px;margin-bottom:5px;padding:5px 6px;border:0;border-radius:8px;background:#e7f0f7;color:#385e91;text-align:left;font-size:11px;font-weight:800;overflow:hidden}
   .calendar-event span{display:block;font-size:10px}
   .quick-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin-bottom:18px}
   .quick-card{min-height:92px;border:1px solid var(--line);border-radius:16px;background:#fff;padding:14px;display:flex;align-items:center;gap:12px;text-align:left;color:var(--ink);cursor:pointer;transition:.18s ease}
   .quick-card:hover{transform:translateY(-2px);border-color:#bdcfe0;box-shadow:0 10px 24px rgba(43,68,96,.08)}
   .quick-card>span{width:42px;height:42px;border-radius:12px;display:grid;place-items:center;background:#e7f0f7;font-size:20px}
   .quick-card div{display:grid;gap:4px}.quick-card strong{font-size:14px}.quick-card small{color:var(--muted);line-height:1.35}
   .next-lesson{display:grid;gap:7px;padding:10px 0}.next-lesson strong{font-size:17px}.next-lesson span{color:#41679d;font-weight:800}.next-lesson p{margin:0;color:var(--muted)}
   @media(max-width:720px){
     .topbar{width:100%;max-width:none;margin:0;padding-left:16px;padding-right:16px}
     .topbar{position:relative}
     .topbar .mobile-menu{position:absolute;right:16px;top:12px;margin:0}
     .auth-wrap{display:block;padding:0;background:#f3f7fb}
     .auth-card{width:100%;min-height:100vh;min-height:100dvh;border:0;border-radius:0;box-shadow:none;grid-template-columns:1fr;grid-template-rows:auto 1fr}
     .auth-aside{display:flex!important;width:100%;min-height:96px;padding:16px 20px;align-items:center;justify-content:center}
     .auth-aside .brand{width:100%;justify-content:center}
     .auth-aside .studi-logo{width:min(190px,62vw);height:auto}
     .auth-aside>div,.auth-aside>small{display:none}
     .auth-form{align-self:start;width:100%;max-width:none;padding:28px 20px 36px;background:#fff}
     .side-link{width:auto;height:66px;min-width:0;flex:1;flex-direction:column;justify-content:center;gap:3px;padding:4px 1px}
     .sidebar .side-link span{display:block;font-size:9px;line-height:1.05;text-align:center;white-space:normal}
     .side-link svg{width:18px;height:18px;flex:0 0 auto}
     .sidebar{height:76px;padding:4px 6px}
     .side-nav{gap:2px}
     .dash-main{padding-bottom:76px}
     .lesson-row{grid-template-columns:64px 1fr;gap:10px}
     .lesson-date{width:58px;height:58px}
     .lesson-status{grid-column:2;width:max-content}
     .calendar-panel{overflow:hidden;padding:6px}
     .calendar-weekdays,.calendar-grid{min-width:0}
     .calendar-day{min-height:82px;padding:4px}
     .calendar-event{font-size:0;min-height:18px;padding:3px}
     .calendar-event span{font-size:9px;text-align:center}
     .welcome{align-items:flex-end;gap:10px}
     .welcome h1{font-size:25px}
     .welcome .btn{display:inline-flex;height:40px;font-size:12px;white-space:nowrap}
     .quick-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
     .quick-card{min-height:74px}
     .side-link[data-mobile-hidden="true"]{display:none}
   }
   .bot-trap{position:absolute;left:-10000px;top:auto;width:1px;height:1px;overflow:hidden}
   .turnstile-widget{display:flex;justify-content:center;min-height:0;margin:0 0 8px}
   .turnstile-status{display:flex;align-items:flex-start;gap:11px;margin:0 0 14px;padding:13px 15px;border:2px solid #9bb6d7;border-radius:12px;background:#e8f1fb;color:#294c76;font-size:14px;font-weight:700;line-height:1.45}
   .turnstile-status[hidden]{display:none}
   .turnstile-status-icon{width:18px;height:18px;flex:0 0 18px;margin-top:1px;border:2px solid currentColor;border-top-color:transparent;border-radius:50%;animation:turnstile-spin .8s linear infinite}
   .turnstile-status[data-state="success"]{border-color:#9bc9ad;background:#edf8f1;color:#24683f}
   .turnstile-status[data-state="success"] .turnstile-status-icon{border:0;animation:none}
   .turnstile-status[data-state="success"] .turnstile-status-icon:before{content:"✓";font-size:20px;font-weight:900;line-height:18px}
   .turnstile-status[data-state="error"]{border-color:#d8a4a4;background:#fff2f2;color:#8a3030}
   @keyframes turnstile-spin{to{transform:rotate(360deg)}}
   @media(prefers-reduced-motion:reduce){.turnstile-status-icon{animation:none}}
   .landing-page{min-height:100vh;min-height:100dvh;display:flex;flex-direction:column;background:linear-gradient(145deg,#fff 0%,#eff5f9 100%)}
   .landing-main{flex:1;min-height:0;display:flex}
   .landing-hero{width:100%;flex:1;min-height:0;display:flex;align-items:center}
   .landing-copy{max-width:720px;padding:56px 0}
   .landing-copy h1{margin:18px 0 16px;font-size:clamp(44px,7vw,78px);line-height:1;letter-spacing:-.055em;color:#1f2d3a}
   .landing-copy .hero-copy{max-width:620px;margin:0;font-size:clamp(18px,2.2vw,24px);line-height:1.55}
   .landing-mission{max-width:620px;margin:14px 0 0;color:#627486;font-size:clamp(15px,1.8vw,18px);line-height:1.65}
   .landing-copy .hero-actions{margin-top:30px}
   .landing-details{background:#fff;border-top:1px solid #e2ebf1}
   .landing-detail-section{padding:64px 24px;border-bottom:1px solid #e8eef3;scroll-margin-top:24px}
   .landing-detail-section:last-child{border-bottom:0}
   .landing-detail-grid{max-width:1180px;margin:auto;display:grid;grid-template-columns:minmax(220px,.7fr) minmax(320px,1.3fr);gap:56px;align-items:start}
   .landing-detail-section h2{margin:0;font-size:clamp(28px,4vw,44px);line-height:1.12;letter-spacing:-.035em;color:#26384a}
   .landing-detail-section p{margin:0 0 12px;color:#627486;font-size:17px;line-height:1.75}
   .landing-detail-section p:last-child{margin-bottom:0}
   .landing-detail-list{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin-top:18px}
   .landing-detail-item{padding:16px 18px;border:1px solid #dfe8ef;border-radius:14px;background:#f8fbfd}
   .landing-detail-item strong{display:block;margin-bottom:5px;color:#344e68}
   .landing-detail-item span{color:#627486;font-size:14px;line-height:1.55}
   .minimal-footer{margin-top:auto;background:#e8f0f7}
   .minimal-footer-inner{min-height:76px;display:flex;align-items:center;gap:20px;padding-top:14px;padding-bottom:14px}
   .minimal-footer-inner p{margin:0;flex:1;font-size:14px}
   .minimal-footer-inner>a:last-child{font-size:14px;font-weight:700}
   .minimal-footer-links{display:flex;align-items:center;gap:14px;font-size:14px;font-weight:700}
   .minimal-footer-links a:hover{color:#385e91}
   .info-page{min-height:100vh;min-height:100dvh;display:flex;flex-direction:column;background:linear-gradient(145deg,#fff,#eff5f9)}
   .info-main{flex:1;width:100%;max-width:860px;margin:0 auto;padding:70px 24px 90px}
   .info-back{margin-bottom:26px}
   .info-main h1{margin:0 0 18px;font-size:clamp(36px,6vw,62px);line-height:1.05;letter-spacing:-.045em}
   .info-lead{margin:0 0 30px;color:#627486;font-size:clamp(17px,2vw,21px);line-height:1.65}
   @media(max-width:720px){
     .landing-copy{padding:clamp(28px,6vh,42px) 0}
     .landing-copy h1{font-size:clamp(34px,9vw,42px);line-height:1.05}
     .landing-copy .hero-copy{font-size:17px}
     .landing-mission{font-size:15px}
     .landing-copy .hero-actions{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
     .landing-copy .hero-actions .btn{width:100%;padding:0 12px}
     .minimal-footer-inner{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:12px}
     .minimal-footer-inner>a:last-child{margin-left:0;font-size:clamp(11px,3.4vw,14px);white-space:nowrap}
     .landing-detail-section{padding:44px 16px}
     .landing-detail-grid{grid-template-columns:1fr;gap:20px}
     .landing-detail-section h2{font-size:30px}
     .landing-detail-section p{font-size:15px}
     .landing-detail-list{grid-template-columns:1fr}
     .minimal-footer-links{grid-column:1/-1;width:100%;justify-content:space-between;gap:8px;font-size:clamp(12px,3.5vw,14px)}
   }
   @media(max-width:380px){
     .landing-copy .hero-actions{grid-template-columns:1fr}
     .landing-copy .hero-actions .btn{min-height:48px}
     .minimal-footer-inner{gap:10px}
   }
  </style>
</head>
<body data-turnstile-sitekey="TURNSTILE_SITE_KEY_PLACEHOLDER"><div id="loadingScreen" class="loading-screen" role="status" aria-live="polite"><div class="loading-card"><img src="/logo-studi.png?v=9" alt="Studi"><p>Strona Studi jest ładowana. Za chwilę wszystko będzie działać.</p><span aria-hidden="true"></span></div></div><div id="app"></div><script>
const $=(s,p=document)=>p.querySelector(s), $$=(s,p=document)=>[...p.querySelectorAll(s)];
const icons={
 search:'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="M20 20l-4-4"/></svg>',
 home:'<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 11l9-8 9 8"/><path d="M5 10v10h14V10"/></svg>',
 users:'<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="9" cy="7" r="4"/><path d="M16 21v-2a4 4 0 00-4-4H6a4 4 0 00-4 4v2"/><path d="M16 3a4 4 0 010 8"/></svg>',
 heart:'<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20.8 4.6a5.5 5.5 0 00-7.8 0L12 5.7l-1.1-1.1a5.5 5.5 0 00-7.8 7.8L12 21l8.8-8.6a5.5 5.5 0 000-7.8z"/></svg>',
 message:'<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15a4 4 0 01-4 4H8l-5 3V7a4 4 0 014-4h10a4 4 0 014 4z"/></svg>',
 calendar:'<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="5" width="18" height="16" rx="2"/><path d="M16 3v4M8 3v4M3 10h18"/></svg>',
 profile:'<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0116 0"/></svg>',
 bell:'<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 8a6 6 0 00-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9M10 21h4"/></svg>'
};
let csrf='',user=null,teachers=[],categories=[];
const turnstileSiteKey=document.body.dataset.turnstileSitekey||'';
let turnstileScriptLoading=false;
function escapeHtml(v=''){const d=document.createElement('div');d.textContent=String(v);return d.innerHTML}
async function api(path,options={}){options.headers=options.headers||{};if(options.method&&options.method!=='GET'){options.headers['Content-Type']='application/json';options.headers['X-CSRF-Token']=csrf}const r=await fetch(path,options);const data=await r.json().catch(()=>({}));if(!r.ok){if(r.status===401){throw new Error(path.startsWith('/api/')&&user?'Twoja sesja wygasła. Zaloguj się ponownie.':'Nieprawidłowy e-mail lub hasło.')}throw new Error(data.error||'Wystąpił problem z logowaniem. Spróbuj ponownie')}return data}
function toast(t){const e=document.createElement('div');e.className='toast';e.textContent=t;document.body.append(e);setTimeout(()=>e.remove(),2600)}
function setTurnstileStatus(form,state,message){
 const status=$('#turnstileStatus',form);
 if(!status)return;
 status.dataset.state=state;
 $('#turnstileStatusText',status).textContent=message;
}
function mountTurnstile(form){
 if(!turnstileSiteKey)return;
 const widget=$('#turnstileWidget',form);
 if(!widget)return;
 const mount=()=>{
  if(!window.turnstile||!widget.isConnected||widget.dataset.widgetId)return;
  setTurnstileStatus(form,'waiting','Trwa sprawdzanie, czy nie jesteś robotem. Jeśli pojawi się pole wyboru, dokończ je i poczekaj na potwierdzenie.');
  const id=window.turnstile.render(widget,{sitekey:turnstileSiteKey,callback:token=>{form.dataset.turnstileToken=token;setTurnstileStatus(form,'success','Weryfikacja zakończona. Możesz kontynuować.')},'expired-callback':()=>{form.dataset.turnstileToken='';setTurnstileStatus(form,'waiting','Weryfikacja wygasła. Potwierdź ponownie, że nie jesteś botem.')},'error-callback':()=>{form.dataset.turnstileToken='';setTurnstileStatus(form,'error','Nie udało się przeprowadzić weryfikacji. Odśwież stronę i spróbuj ponownie.')}});
  widget.dataset.widgetId=String(id);
  form.dataset.turnstileWidgetId=String(id);
 };
 if(window.turnstile){mount();return}
 setTurnstileStatus(form,'loading','Ładowanie ochrony antybotowej…');
 window.addEventListener('turnstile-ready',mount,{once:true});
 if(turnstileScriptLoading)return;
 turnstileScriptLoading=true;
 const script=document.createElement('script');
 script.src='https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
 script.async=true;
 script.onload=()=>window.dispatchEvent(new Event('turnstile-ready'));
 script.onerror=()=>{turnstileScriptLoading=false;setTurnstileStatus(form,'error','Nie udało się załadować ochrony antybotowej. Odśwież stronę i spróbuj ponownie.')};
 document.head.appendChild(script);
}
function resetTurnstile(form){
 const id=form.dataset.turnstileWidgetId;
 if(id&&window.turnstile){window.turnstile.reset(id);form.dataset.turnstileToken=''}
}
function headerLanding(){return `<header class="topbar shell"><button class="brand" data-route="/" style="border:0;background:none;cursor:pointer" aria-label="Studi — strona główna"><img class="studi-logo" src="/logo-studi.png?v=9" alt="Studi"></button><nav class="nav"><a href="/jak-dziala">Jak działa</a><a href="/dla-kogo">Dla kogo</a><a href="/misja">Nasza misja</a></nav><div class="actions"><button class="btn btn-outline" data-route="/login">Zaloguj się</button><button class="btn btn-primary" data-route="/register">Dołącz do Studi</button></div><details class="mobile-menu"><summary class="mobile-menu-summary" aria-label="Otwórz menu"><span class="hamburger-icon" aria-hidden="true"><span></span><span></span><span></span></span></summary><div class="mobile-menu-panel"><a href="/jak-dziala">Jak działa</a><a href="/dla-kogo">Dla kogo</a><a href="/misja">Nasza misja</a><button class="btn btn-outline" data-route="/login">Zaloguj się</button><button class="btn btn-primary" data-route="/register">Dołącz do Studi</button></div></details></header>`}
function landing(){return `<div class="landing-page">${headerLanding()}<main class="landing-main"><section class="landing-hero shell"><div class="landing-copy"><div class="eyebrow">Projekt non-profit</div><h1>Wiedza łączy ludzi.</h1><p class="hero-copy">Studi pomaga uczniom znaleźć korepetytorów i pozwala osobom z wiedzą dzielić się nią z innymi.</p><p class="landing-mission">Naszą misją jest ułatwiać ludziom życie i pomagać im w nauce — prosto, dostępnie i bez nastawienia na zysk.</p><div class="hero-actions"><button class="btn btn-primary" data-route="/login">Zaloguj się</button><button class="btn btn-outline" data-route="/register">Dołącz do Studi</button></div></div></section></main>${footer()}</div>`}
function footer(){return `<footer class="footer minimal-footer"><div class="shell minimal-footer-inner"><a class="brand footer-brand" href="/" aria-label="Studi — strona główna"><img class="studi-logo" src="/logo-studi.png?v=9" alt="Studi"></a><div class="minimal-footer-links"><a href="/kontakt">Kontakt</a><a href="/privacy">Polityka prywatności</a></div><a href="mailto:pawel@topkey.pl">pawel@topkey.pl</a></div></footer>`}
function renderBrandLogos(){$$('.brand').forEach(brand=>{const logo=document.createElement('img');logo.className='studi-logo';logo.src='/logo-studi.png?v=9';logo.alt='Studi';brand.textContent='';brand.appendChild(logo)})}
function sidebar(role){const items=role==='admin'?[['/admin','Przegląd','home',false],['/admin/users','Użytkownicy','users',false],['/admin/reports','Zgłoszenia','message',false],['/admin/categories','Przedmioty','calendar',false]]:role==='teacher'?[['/lessons','Lekcje','calendar',false],['/schedule','Harmonogram','calendar',false],['/teacher','Przegląd','home',false],['/messages','Wiadomości','message',false],['/profile','Profil','profile',false],['/teacher/students','Zainteresowani','users',true]]:[['/lessons','Lekcje','calendar',false],['/schedule','Harmonogram','calendar',false],['/student','Przegląd','home',false],['/search','Znajdź korepetytora','search',false],['/messages','Wiadomości','message',false],['/favorites','Ulubieni','heart',true],['/profile','Profil','profile',true]];return `<aside class="sidebar"><button class="brand" data-route="/" style="border:0;background:none;cursor:pointer" aria-label="Studi — strona główna"><img class="studi-logo" src="/logo-studi.png?v=9" alt="Studi"></button><nav class="side-nav">${items.map(x=>`<button class="side-link" data-route="${x[0]}" ${x[3]?'data-mobile-hidden="true"':''}>${icons[x[2]]}<span>${x[1]}</span></button>`).join('')}</nav><div class="side-bottom"><button class="side-link" id="logout">${icons.profile}<span>Wyloguj</span></button></div></aside>`}
function dashTop(title='Studi'){return `<div class="dash-top"><button type="button" class="brand dash-brand" data-route="/" aria-label="Studi — strona główna"><img class="studi-logo" src="/logo-studi.png?v=9" alt="Studi"></button><div class="dash-search"><span>${icons.search}</span><input placeholder="Szukaj nauczyciela lub przedmiotu"></div><div style="display:flex;align-items:center;gap:10px"><button class="icon-btn" id="bell" aria-label="Powiadomienia">${icons.bell}</button><button type="button" class="top-profile" data-route="/profile" aria-label="Otwórz profil użytkownika"><div class="avatar" style="width:38px;height:38px;border-radius:12px">${escapeHtml((user?.name||'U').split(' ').map(x=>x[0]).join('').slice(0,2).toUpperCase())}</div><span>${escapeHtml(user?.name||'Użytkownik')}</span></button></div></div>`}
function authPage(mode='register'){
 const selectedRole=new URLSearchParams(location.search).get('role')==='teacher'?'teacher':'student';
 return `<div class="auth-wrap"><div class="auth-card">
  <aside class="auth-aside"><button class="brand" data-route="/" style="border:0;background:none;color:white;cursor:pointer" aria-label="Studi — strona główna"><img class="studi-logo" src="/logo-studi.png?v=9" alt="Studi"></button><div><h2>Nauka idzie łatwiej, gdy masz wsparcie.</h2><p>Projekt non-profit łączący ludzi chcących się nauczyć z osobami chętnymi dzielić się wiedzą.</p></div><small>© 2026 Studi</small></aside>
  <form class="auth-form" id="authForm"><h2>${mode==='register'?'Dołącz do Studi':'Zaloguj się do Studi'}</h2><p>${mode==='register'?'Stwórz konto i zacznij swoją edukacyjną drogę.':'Witaj ponownie.'}</p>
   ${mode==='register'?`<label style="font-size:11px;font-weight:800;color:#8b8d9b">Kim jesteś?</label><div class="role-options"><div class="role-option ${selectedRole==='student'?'active':''}" data-role="student"><strong>Uczeń</strong><span>Szukam korepetytora</span></div><div class="role-option ${selectedRole==='teacher'?'active':''}" data-role="teacher"><strong>Korepetytor</strong><span>Chcę uczyć innych</span></div></div><div class="field"><label>Imię i nazwisko</label><input id="name" name="name" required autocomplete="name" maxlength="100"></div>`:''}
   <div class="field"><label>Adres e-mail</label><input id="email" name="email" type="email" required autocomplete="email" maxlength="254"></div>
   <div class="field password-field"><label for="password">Hasło</label><div class="password-control"><input id="password" name="password" type="password" required minlength="${mode==='register'?6:1}" autocomplete="${mode==='register'?'new-password':'current-password'}"><button class="password-toggle" type="button" data-toggle-password aria-label="Pokaż hasło" aria-pressed="false">Pokaż</button></div></div>
   <div class="bot-trap" aria-hidden="true"><label for="website">Nie wypełniaj tego pola</label><input id="website" name="website" type="text" tabindex="-1" autocomplete="off"></div>
   ${turnstileSiteKey?'<div id="turnstileWidget" class="turnstile-widget"></div><div id="turnstileStatus" class="turnstile-status" data-state="loading" role="status" aria-live="polite"><span class="turnstile-status-icon" aria-hidden="true"></span><span id="turnstileStatusText">Ładowanie ochrony antybotowej…</span></div>':''}
   <button class="btn btn-primary" type="submit">${mode==='register'?'Utwórz konto':'Zaloguj się'}</button>
   <p style="text-align:center;color:var(--muted);font-size:13px">${mode==='register'?'Masz już konto?':'Nie masz jeszcze konta?'} <button type="button" class="btn-soft" style="border:0;cursor:pointer;background:none;color:var(--primary);font-weight:800" data-route="${mode==='register'?'/login':'/register'}">${mode==='register'?'Zaloguj się':'Dołącz do Studi'}</button></p>
  </form>
 </div></div>`;
}
function showEmailVerification(form,data){
 form.dataset.emailVerification='true';
 form.dataset.challengeId=data.challengeId;
 form.dataset.createdAccount=String(Boolean(data.createdAccount));
 form.innerHTML=`<h2>Potwierdź adres e-mail</h2><p>Wpisz jednorazowy kod wysłany na <strong id="verificationEmail">${escapeHtml(data.email)}</strong>. Kod jest ważny 10 minut.</p><div class="field"><label for="emailCode">Kod z e-maila</label><input id="emailCode" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></div><button class="btn btn-primary" type="submit">Potwierdź i zaloguj</button><div class="verification-actions"><button type="button" class="btn btn-outline" id="resendEmailCode">Wyślij kod ponownie</button><button type="button" class="btn btn-soft" id="toggleChangeEmail">Zmień adres e-mail</button></div><div id="changeEmailPanel" hidden><div class="field"><label for="newLoginEmail">Nowy adres e-mail</label><input id="newLoginEmail" type="email" autocomplete="email" maxlength="254"></div><button type="button" class="btn btn-outline" id="sendCodeToNewEmail">Wyślij kod na nowy adres</button></div><button type="button" class="btn-soft" id="backToLogin" style="border:0;cursor:pointer;background:none;color:var(--primary);font-weight:800;margin-top:12px">Wróć do logowania</button>`;
 $('#toggleChangeEmail',form).addEventListener('click',()=>{$('#changeEmailPanel',form).hidden=false;$('#newLoginEmail',form).focus()});
 $('#resendEmailCode',form).addEventListener('click',async()=>{try{const result=await api('/api/login/resend',{method:'POST',body:JSON.stringify({challengeId:form.dataset.challengeId})});$('#verificationEmail',form).textContent=result.email;toast('Wysłaliśmy nowy kod.')}catch(error){toast(error.message)}});
 $('#sendCodeToNewEmail',form).addEventListener('click',async()=>{const email=$('#newLoginEmail',form).value.trim().toLowerCase();try{const result=await api('/api/login/change-email',{method:'POST',body:JSON.stringify({challengeId:form.dataset.challengeId,email})});$('#verificationEmail',form).textContent=result.email;$('#emailCode',form).value='';$('#changeEmailPanel',form).hidden=true;toast('Kod wysłano na nowy adres. Po potwierdzeniu adres zostanie zmieniony.')}catch(error){toast(error.message)}});
 $('#backToLogin',form).addEventListener('click',()=>{history.pushState({},'','/login');render()});
}
function teacherCard(t){return `<article class="teacher-card"><div class="teacher-top"><div class="avatar">${escapeHtml(t.initials||'KO')}</div><div><h3>${escapeHtml(t.name)}</h3><div class="muted" style="font-size:12px">${escapeHtml(t.subjects||'Korepetytor')} · ${t.verified?'Zweryfikowany':'Nowy profil'}</div></div></div><p>${escapeHtml(t.description||'Korepetytor zarejestrowany na platformie Studi.')}</p><div class="teacher-meta"><div><strong>${t.price?escapeHtml(t.price)+' zł':'Cena do ustalenia'}</strong> <span class="muted" style="font-size:12px">/ godz.</span></div><button class="btn btn-soft btn-small" data-teacher="${t.id}">Zobacz profil</button></div></article>`}
async function searchPage(favorites=false){
 await loadTeachers();
 await loadCategories();
 const list=favorites?teachers.filter(t=>t.favorite):teachers;
 const emptyState=favorites&&!user
  ?`<div class="panel empty-state"><h3>Zaloguj się, aby zobaczyć ulubionych korepetytorów.</h3><p>Zapisane profile będą dostępne po zalogowaniu.</p><button class="btn btn-primary" data-route="/login">Zaloguj się</button></div>`
  :`<div class="panel empty-state"><div style="font-size:32px">👋</div><h3>Na Studi nie ma jeszcze korepetytorów.</h3><p>Bądź pierwszą osobą, która pomoże innym się rozwijać.</p><button class="btn btn-primary" data-route="/register">Zostań korepetytorem</button></div>`;
 const content=`<div class="welcome"><div><h1>${favorites?'Ulubieni korepetytorzy':'Znajdź korepetytora'}</h1><p>${user?'Wyświetlamy wyłącznie zarejestrowanych użytkowników.':'Przeglądasz jako gość. Nie utworzono ani nie zalogowano żadnego konta.'}</p></div><button class="btn btn-primary" data-route="/register">Zostań korepetytorem</button></div><div class="search-layout"><aside class="panel filters"><h3>Filtry</h3><div class="field"><label>Przedmiot</label><select id="filterSubject"><option value="">Wszystkie</option>${categories.map(c=>`<option>${escapeHtml(c.name)}</option>`).join('')}</select></div><div class="field"><label>Poziom</label><select id="filterLevel"><option value="">Wszystkie</option><option>Szkoła podstawowa</option><option>Szkoła średnia</option><option>Matura</option><option>Studia</option></select></div><div class="field"><label>Cena</label><select id="filterPrice"><option value="">Dowolna</option><option value="70">Do 70 zł</option><option value="100">Do 100 zł</option><option value="150">Do 150 zł</option></select></div><div class="field"><label>Forma zajęć</label><select id="filterMode"><option value="">Dowolna</option><option>Online</option><option>Stacjonarnie</option></select></div><div class="field"><label>Lokalizacja</label><input id="filterLocation" placeholder="Miasto"></div></aside><div class="results-grid">${list.length?list.map(teacherCard).join(''):emptyState}</div></div>`;
 if(!user)return `<div>${headerLanding()}<main class="content public-search-content">${content}</main>${footer()}</div>`;
 return `<div class="dashboard">${sidebar(user.role)}<main class="dash-main">${dashTop()}<div class="content">${content}</div></main></div>`;
}
async function loadTeachers(filters={}){try{const q=new URLSearchParams(filters);teachers=(await api('/api/teachers?'+q)).teachers}catch(e){teachers=[]}}
async function loadCategories(){try{categories=(await api('/api/categories')).categories}catch(e){categories=[]}}
function sidebarLayout(role,content){return `<div class="dashboard">${sidebar(role)}<main class="dash-main">${dashTop()}<div class="content">${content}</div></main></div>`}
async function studentDashboard(){
 await loadTeachers({limit:6});
 await loadCategories();
 const lessons=await loadLessons();
 const no=teachers.length===0;
 const next=lessons.find(l=>l.status==='scheduled');
 return sidebarLayout('student',`<div class="welcome"><div><h1>Cześć${user?.name?' '+escapeHtml(user.name.split(' ')[0]):''}! Co dziś chcesz opanować?</h1><p>Kontynuuj naukę i znajdź wsparcie dopasowane do Twoich potrzeb.</p></div><button class="btn btn-primary" data-route="/search">Znajdź korepetytora</button></div><div class="quick-grid"><button class="quick-card" data-route="/search"><span>🔎</span><div><strong>Znajdź korepetytora</strong><small>Przeglądaj dostępnych nauczycieli</small></div></button><button class="quick-card" data-route="/lessons"><span>📚</span><div><strong>Moje lekcje</strong><small>${lessons.length} zaplanowanych zajęć</small></div></button><button class="quick-card" data-route="/schedule"><span>🗓️</span><div><strong>Harmonogram</strong><small>Zobacz zajęcia w kalendarzu</small></div></button><button class="quick-card" data-route="/favorites"><span>♥</span><div><strong>Ulubieni</strong><small>Zapisani korepetytorzy</small></div></button><button class="quick-card" data-route="/profile"><span>👤</span><div><strong>Mój profil</strong><small>Edytuj dane ucznia</small></div></button></div><div class="dash-grid"><div class="panel"><div class="panel-head"><h3>Polecani korepetytorzy</h3><button data-route="/search">Zobacz wszystkich</button></div>${no?`<div class="empty-state student-empty"><div class="empty-illustration" aria-hidden="true"><svg viewBox="0 0 48 48"><path d="M7 12.5c5.8-2.2 11.6-1.6 17 2v22c-5.4-3.6-11.2-4.2-17-2z"/><path d="M41 12.5c-5.8-2.2-11.6-1.6-17 2v22c5.4-3.6 11.2-4.2 17-2z"/><path d="M24 14.5v22"/></svg></div><div class="empty-copy"><span class="empty-kicker">Katalog korepetytorów</span><h3>Tu zacznie się Twoja nauka</h3><p>Gdy korepetytorzy opublikują profile, pojawią się tutaj.</p><button class="btn btn-primary btn-small" data-route="/search">Przejrzyj katalog</button></div></div>`:teachers.slice(0,4).map(t=>`<div class="teacher-row"><div class="avatar">${escapeHtml(t.initials||'KO')}</div><div class="teacher-row-info"><h4>${escapeHtml(t.name)}</h4><p>${escapeHtml(t.subjects||'Korepetytor')} · ${t.verified?'Zweryfikowany':'Nowy profil'}</p></div><button class="btn btn-soft btn-small" data-teacher="${t.id}">Profil</button></div>`).join('')}</div><div><div class="panel"><div class="panel-head"><h3>Następna lekcja</h3><button data-route="/schedule">Harmonogram</button></div>${next?`<div class="next-lesson"><strong>${escapeHtml(next.subject)}</strong><span>${escapeHtml(new Date(next.starts_at*1000).toLocaleString('pl-PL',{weekday:'short',day:'numeric',month:'short',hour:'2-digit',minute:'2-digit'}))}</span><p>${escapeHtml(next.counterpart)}</p></div>`:`<div class="compact-empty"><p>Brak nadchodzących lekcji.</p></div>`}</div><div class="panel" style="margin-top:18px"><div class="panel-head"><h3>Wiadomości</h3><button data-route="/messages">Otwórz</button></div><div class="compact-empty"><p>Rozmowy pojawią się po nawiązaniu kontaktu.</p></div></div></div></div>`)
}
async function teacherDashboard(){await loadCategories();const lessons=await loadLessons();const scheduled=lessons.filter(l=>l.status==='scheduled').length;const subjects=JSON.parse(user?.subjects||'[]');return sidebarLayout('teacher',`<div class="welcome"><div><h1>Cześć${user?.name?' '+escapeHtml(user.name.split(' ')[0]):''}! Twoja wiedza może komuś pomóc.</h1><p>Uzupełnij profil i zarządzaj własnym harmonogramem.</p></div><button class="btn btn-primary" data-route="/profile">Edytuj profil</button></div><div class="quick-grid"><button class="quick-card" data-route="/lessons"><span>📚</span><div><strong>Lista lekcji</strong><small>${scheduled} zaplanowanych zajęć</small></div></button><button class="quick-card" data-route="/schedule"><span>🗓️</span><div><strong>Harmonogram</strong><small>Przeglądaj terminy zajęć</small></div></button><button class="quick-card" data-route="/messages"><span>💬</span><div><strong>Wiadomości</strong><small>Kontakt z uczniami</small></div></button></div><div class="grid3"><article class="panel"><span class="muted">Przedmioty</span><h2>${subjects.length}</h2></article><article class="panel"><span class="muted">Zainteresowani uczniowie</span><h2>0</h2></article><article class="panel"><span class="muted">Zaplanowane lekcje</span><h2>${scheduled}</h2></article></div><div class="panel" style="margin-top:18px"><div class="panel-head"><h3>Kompletność profilu</h3></div><div class="empty-state" style="padding:24px 8px"><p>${subjects.length&&user?.availability&&user?.description?'Profil prezentuje Twoje przedmioty i dostępność.':'Dodaj przedmioty, cenę, opis i dostępność, aby profil był gotowy dla uczniów.'}</p><button class="btn btn-primary" data-route="/profile">Edytuj profil</button></div></div>`)}
function profilePage(){return sidebarLayout(user?.role||'student',`<div class="welcome"><div><h1>Edytuj profil</h1><p>Zaktualizuj dane widoczne na platformie.</p></div></div><form class="panel" id="profileForm" style="max-width:820px"><div class="modal-grid"><div class="field"><label>Imię i nazwisko</label><input name="name" value="${escapeHtml(user?.name||'')}" maxlength="100"></div><div class="field"><label>Adres e-mail</label><input value="${escapeHtml(user?.email||'')}" disabled></div>${user?.role==='teacher'?`<div class="field"><label>Przedmioty</label><input name="subjects" value="${escapeHtml(JSON.parse(user.subjects||'[]').join(', '))}" placeholder="Matematyka, fizyka"></div><div class="field"><label>Poziom</label><input name="level" value="${escapeHtml(user.level||'')}" placeholder="Matura, szkoła średnia"></div><div class="field"><label>Cena za godzinę</label><input name="price" type="number" min="0" max="100000" value="${escapeHtml(user.price||0)}"></div><div class="field"><label>Dostępność</label><input name="availability" value="${escapeHtml(user.availability||'')}" placeholder="Pon.-Pt. 16:00-20:00"></div><div class="field"><label>Forma zajęć</label><select name="mode"><option ${user.mode==='Online'?'selected':''}>Online</option><option ${user.mode==='Stacjonarnie'?'selected':''}>Stacjonarnie</option><option ${user.mode==='Online i stacjonarnie'?'selected':''}>Online i stacjonarnie</option></select></div><div class="field"><label>Miejscowość</label><input name="location" value="${escapeHtml(user.location||'')}"></div><div class="field" style="grid-column:1/-1"><label>Opis</label><textarea name="description">${escapeHtml(user.description||'')}</textarea></div>`:''}</div><div class="modal-actions"><button class="btn btn-primary" type="submit">Zapisz profil</button></div></form>`)}
async function messagesPage(){return sidebarLayout(user?.role||'student',`<div class="welcome"><div><h1>Wiadomości</h1><p>Twoje konwersacje.</p></div></div><div class="panel"><div class="empty-state"><div style="font-size:32px">💬</div><h3>Nie masz jeszcze wiadomości</h3><p>Po nawiązaniu kontaktu z użytkownikiem rozmowa pojawi się tutaj.</p></div></div>`)}
async function loadLessons(){try{return (await api('/api/lessons')).lessons}catch(error){toast(error.message);return []}}
async function lessonsPage(){const lessons=await loadLessons();return sidebarLayout(user?.role||'student',`<div class="welcome"><div><h1>Lekcje</h1><p>Lista wszystkich zaplanowanych zajęć.</p></div><button class="btn btn-primary" data-route="/schedule">Otwórz harmonogram</button></div><div class="panel">${lessons.length?lessons.map(lesson=>{const date=new Date(lesson.starts_at*1000);return `<article class="lesson-row"><div class="lesson-date"><strong>${escapeHtml(date.toLocaleDateString('pl-PL',{day:'2-digit',month:'short'}))}</strong><span>${escapeHtml(date.toLocaleTimeString('pl-PL',{hour:'2-digit',minute:'2-digit'}))}</span></div><div class="lesson-info"><h3>${escapeHtml(lesson.subject)}</h3><p>${escapeHtml(lesson.counterpart)} · ${escapeHtml(lesson.mode||'Online')} · ${lesson.duration_minutes} min</p></div><span class="lesson-status">${escapeHtml(lesson.status==='scheduled'?'Zaplanowana':lesson.status==='completed'?'Ukończona':'Anulowana')}</span></article>`}).join(''):`<div class="empty-state"><div class="empty-illustration" aria-hidden="true"><svg viewBox="0 0 24 24"><rect x="3.5" y="5" width="17" height="16" rx="2.5"/><path d="M7.5 3.5v3M16.5 3.5v3M3.5 9.5h17"/></svg></div><h3>Brak zaplanowanych lekcji</h3><p>Gdy zajęcia zostaną dodane, pojawią się na tej liście.</p></div>`}</div>`)}
async function schedulePage(){const lessons=await loadLessons();const now=new Date();const year=now.getFullYear(),month=now.getMonth();const first=new Date(year,month,1);const start=(first.getDay()+6)%7;const days=new Date(year,month+1,0).getDate();const grouped=new Map();lessons.forEach(l=>{const d=new Date(l.starts_at*1000);const key=`${d.getFullYear()}-${d.getMonth()}-${d.getDate()}`;if(!grouped.has(key))grouped.set(key,[]);grouped.get(key).push(l)});const cells=[];for(let i=0;i<start;i++)cells.push(`<div class="calendar-day outside"></div>`);for(let day=1;day<=days;day++){const key=`${year}-${month}-${day}`;const items=grouped.get(key)||[];cells.push(`<div class="calendar-day${day===now.getDate()?' today':''}"><strong>${day}</strong>${items.map(l=>{const d=new Date(l.starts_at*1000);return `<button class="calendar-event" title="${escapeHtml(l.subject)}"><span>${escapeHtml(d.toLocaleTimeString('pl-PL',{hour:'2-digit',minute:'2-digit'}))}</span>${escapeHtml(l.subject)}</button>`}).join('')}</div>`)}return sidebarLayout(user?.role||'student',`<div class="welcome"><div><h1>Harmonogram</h1><p>${escapeHtml(now.toLocaleDateString('pl-PL',{month:'long',year:'numeric'}))}</p></div><button class="btn btn-primary" data-route="/lessons">Lista lekcji</button></div><div class="panel calendar-panel"><div class="calendar-weekdays">${['Pon','Wt','Śr','Czw','Pt','Sob','Ndz'].map(d=>`<strong>${d}</strong>`).join('')}</div><div class="calendar-grid">${cells.join('')}</div></div>`)}
async function adminPage(path){if(user?.role!=='admin')throw new Error('Brak uprawnień');if(path==='/admin/reports')return adminReports();if(path==='/admin/categories')return adminCategories();if(path==='/admin/users')return adminUsers();return adminDashboard()}
async function adminDashboard(){const data=await api('/api/admin/stats');return sidebarLayout('admin',`<div class="welcome"><div><h1>Panel administracyjny</h1><p>Podstawowe statystyki i kontrola działania platformy.</p></div></div><div class="grid3"><article class="panel"><span class="muted">Użytkownicy</span><h2>${data.stats.users}</h2></article><article class="panel"><span class="muted">Nauczyciele</span><h2>${data.stats.teachers}</h2></article><article class="panel"><span class="muted">Zgłoszenia</span><h2>${data.stats.reports}</h2></article></div>`)}
async function adminUsers(){const data=await api('/api/admin/users');return sidebarLayout('admin',`<div class="welcome"><div><h1>Użytkownicy</h1><p>Zarządzaj kontami i weryfikacją korepetytorów.</p></div></div><div class="panel admin-table-wrap"><table class="admin-table"><thead><tr><th>Użytkownik</th><th>Rola</th><th>Status</th><th>Akcje</th></tr></thead><tbody>${data.users.map(u=>`<tr><td><strong>${escapeHtml(u.name)}</strong><br><span class="muted">${escapeHtml(u.email)}</span></td><td>${u.role}</td><td>${u.active?'Aktywne':'Wyłączone'}${u.role==='teacher'?(u.verified?' · Zweryfikowane':' · Oczekuje'):''}</td><td><button class="btn btn-soft btn-small" data-admin-toggle="${u.id}">${u.active?'Wyłącz':'Włącz'}</button>${u.role==='teacher'?` <button class="btn btn-soft btn-small" data-admin-verify="${u.id}">${u.verified?'Odweryfikuj':'Zweryfikuj'}</button>`:''} <button class="btn btn-outline btn-small" data-admin-delete="${u.id}">Usuń</button></td></tr>`).join('')}</tbody></table></div>`)}
async function adminReports(){const data=await api('/api/admin/reports');return sidebarLayout('admin',`<div class="welcome"><div><h1>Zgłoszenia</h1><p>Przeglądaj i zamykaj zgłoszenia treści.</p></div></div><div class="panel">${data.reports.length?data.reports.map(r=>`<div class="teacher-row"><div class="teacher-row-info"><h4>Zgłoszenie #${r.id} — ${escapeHtml(r.status)}</h4><p>${escapeHtml(r.reason)}</p></div><button class="btn btn-soft btn-small" data-report-close="${r.id}">Zamknij</button></div>`).join(''):'<div class="empty-state"><p>Brak zgłoszeń.</p></div>'}</div>`)}
async function adminCategories(){const data=await api('/api/categories');return sidebarLayout('admin',`<div class="welcome"><div><h1>Przedmioty i kategorie</h1><p>Kontroluj dostępne kategorie nauki.</p></div></div><form class="panel" id="categoryForm" style="max-width:520px"><div class="field"><label>Nowy przedmiot</label><input name="name" required maxlength="60"></div><button class="btn btn-primary" type="submit" style="margin-top:12px">Dodaj kategorię</button></form><div class="panel" style="margin-top:18px">${data.categories.map(c=>`<div class="teacher-row"><div class="teacher-row-info"><strong>${escapeHtml(c.name)}</strong></div><button class="btn btn-outline btn-small" data-category-delete="${c.id}">Usuń</button></div>`).join('')}</div>`)}
function infoPage(title,lead,items){return `<div class="info-page">${headerLanding()}<main class="info-main"><button class="btn btn-outline info-back" data-route="/">← Strona główna</button><h1>${title}</h1><p class="info-lead">${lead}</p><div class="landing-detail-list">${items.map(item=>`<article class="landing-detail-item"><strong>${item[0]}</strong><span>${item[1]}</span></article>`).join('')}</div></main>${footer()}</div>`}
async function privacy(){return `<div class="info-page">${headerLanding()}<main class="info-main"><button class="btn btn-outline info-back" data-route="/">← Strona główna</button><h1>Polityka prywatności</h1><p class="info-lead">Studi przetwarza dane wyłącznie w zakresie niezbędnym do rejestracji, logowania, komunikacji i organizacji zajęć.</p><div class="panel" style="padding:24px"><h2>Hasła i bezpieczeństwo</h2><p>Hasła są haszowane po stronie serwera za pomocą algorytmu scrypt z losową solą i parametrami roboczymi. Studi nie zapisuje ani nie udostępnia haseł w postaci zwykłego tekstu. Podczas kolejnego poprawnego logowania starsze formaty są automatycznie zastępowane bezpieczniejszym formatem, bez zmiany hasła użytkownika.</p><h2>Sesje i uwierzytelnianie</h2><p>Sesje są utrzymywane przez chronione ciasteczko serwera oraz token CSRF. Ciasteczko sesji nie jest dostępne dla JavaScript. Po wygaśnięciu lub wylogowaniu sesja jest usuwana z serwera.</p><h2>Dane użytkownika</h2><p>Przechowujemy dane podane podczas rejestracji i edycji profilu, listę ulubionych korepetytorów, wiadomości oraz informacje o lekcjach. Dane nie są sprzedawane ani wykorzystywane do reklam.</p><h2>Pamięć plików i cookies</h2><p>Studi nie zapisuje haseł ani danych uwierzytelniających w localStorage lub sessionStorage. Ciasteczka służą sesji i ochronie CSRF.</p><h2>Kontakt</h2><p>W sprawach prywatności napisz do <a href="mailto:pawel@topkey.pl"><strong>pawel@topkey.pl</strong></a>.</p></div></main>${footer()}</div>`}
async function render(){const path=location.pathname==='/'?'/' : location.pathname.replace(/\/+$/,'');document.title='Studi';let htmlOut;try{if(path==='/'||path==='')htmlOut=landing();else if(path==='/register'||path==='/login')htmlOut=authPage(path==='/register'?'register':'login');else if(path==='/search'||path==='/favorites')htmlOut=await searchPage(path==='/favorites');else if(path==='/privacy')htmlOut=await privacy();else if(path==='/jak-dziala')htmlOut=infoPage('Jak działa Studi?', 'Studi łączy potrzeby ucznia z doświadczeniem korepetytora w jednym przejrzystym miejscu.', [['Wybierz rolę','Zarejestruj się jako uczeń szukający wsparcia albo jako korepetytor, który chce dzielić się wiedzą.'],['Znajdź właściwą osobę','Przeglądaj profile według przedmiotu, poziomu nauczania, formy zajęć i dostępności.'],['Ustal zajęcia','Wyślij wiadomość, porozmawiaj o potrzebach i uzgodnij termin oraz sposób nauki.'],['Kontynuuj rozwój','Śledź lekcje i wiadomości w przejrzystym harmonogramie.']]);else if(path==='/dla-kogo')htmlOut=infoPage('Dla kogo jest Studi?', 'Studi łączy uczniów, rodziny i korepetytorów wokół wspólnego celu — lepszej i bardziej dostępnej edukacji.', [['Dla uczniów','Znajdź wsparcie w trudnym przedmiocie, przygotuj się do sprawdzianu lub matury i ucz się w wygodnym terminie.'],['Dla korepetytorów','Przedstaw doświadczenie, przedmioty i cenę oraz poznaj uczniów potrzebujących Twojej wiedzy.']]);else if(path==='/misja')htmlOut=infoPage('Nasza misja', 'Studi jest projektem non-profit, który ułatwia ludziom życie i pomaga im rozwijać się poprzez dostęp do wiedzy.', [['Ułatwiać naukę','Tworzymy prostą platformę, w której można szybko znaleźć odpowiednie wsparcie edukacyjne.'],['Łączyć ludzi','Łączymy jasne profile, komunikację i planowanie zajęć w jednej przyjaznej społeczności.'],['Działać bez zysku','Misja Studi opiera się na współpracy, zaufaniu i dostępności edukacji dla każdego.']]);else if(path==='/kontakt')htmlOut=infoPage('Kontakt', 'Masz pytania, uwagi lub potrzebujesz pomocy? Napisz do nas.', [['Adres e-mail','<a href=\"mailto:pawel@topkey.pl\"><strong>pawel@topkey.pl</strong></a>'],['Polityka prywatności','<a href=\"/privacy\"><strong>Przeczytaj, jak Studi chroni Twoje dane</strong></a>']]);else if(path==='/student')htmlOut=await studentDashboard();else if(path==='/teacher')htmlOut=await teacherDashboard();else if(path==='/profile')htmlOut=profilePage();else if(path==='/messages')htmlOut=await messagesPage();else if(path==='/lessons')htmlOut=await lessonsPage();else if(path==='/schedule')htmlOut=await schedulePage();else if(path.startsWith('/admin'))htmlOut=await adminPage(path);else htmlOut=landing();}catch(e){htmlOut=`<div class="auth-wrap"><div class="panel" style="max-width:520px;text-align:center"><h2>Brak dostępnego zasobu</h2><p>${escapeHtml(e.message)}</p><button class="btn btn-primary" data-route="/login">Zaloguj się</button></div></div>`} $('#app').innerHTML=htmlOut;renderBrandLogos();bind();window.scrollTo({top:0,behavior:'instant'})}
function bind(){
$$('[data-route]').forEach(element=>element.addEventListener('click',()=>{history.pushState({},'',element.dataset.route);render()}));
$$('[data-teacher]').forEach(element=>element.addEventListener('click',()=>toast(user?'Profil nauczyciela nie jest jeszcze dostępny.':'Zaloguj się, aby zobaczyć profil i napisać wiadomość.')));
const auth=$('#authForm');
if(auth){mountTurnstile(auth);auth.addEventListener('submit',async event=>{
 event.preventDefault();
 if(auth.dataset.emailVerification==='true'){
  try{
   const data=await api('/api/login/verify',{method:'POST',body:JSON.stringify({challengeId:auth.dataset.challengeId,code:$('#emailCode',auth).value.trim()})});
   const createdAccount=auth.dataset.createdAccount==='true';
   csrf=data.csrf;user=data.user;
   history.pushState({},'',data.user.role==='teacher'?'/teacher':data.user.role==='admin'?'/admin':'/student');
   await render();toast(createdAccount?'Konto zostało potwierdzone':'Zalogowano pomyślnie');
  }catch(error){toast(error.message)}
  return;
 }
 const mode=auth.querySelector('#name')?'register':'login';
 if(turnstileSiteKey&&!auth.dataset.turnstileToken){setTurnstileStatus(auth,'waiting','Trwa sprawdzanie, czy nie jesteś robotem. Dokończ weryfikację powyżej i poczekaj na zielone potwierdzenie.');$('#turnstileStatus',auth)?.scrollIntoView({behavior:'smooth',block:'nearest'});return}
 try{
  const body={email:auth.querySelector('#email').value.trim().toLowerCase(),password:auth.querySelector('#password').value,website:$('#website',auth)?.value||''};
  if(turnstileSiteKey)body.turnstileToken=auth.dataset.turnstileToken;
  if(mode==='register'){body.name=auth.querySelector('#name').value.trim();body.role=$('.role-option.active')?.dataset.role||'student'}
  const data=await api(mode==='register'?'/api/register':'/api/login',{method:'POST',body:JSON.stringify(body)});
  if(data.verificationRequired){showEmailVerification(auth,data);$('#emailCode',auth).focus();return}
  csrf=data.csrf;user=data.user;
  history.pushState({},'',data.user.role==='teacher'?'/teacher':data.user.role==='admin'?'/admin':'/student');
  await render();toast(mode==='register'?'Konto zostało utworzone':'Zalogowano pomyślnie');
 }catch(error){resetTurnstile(auth);toast(error.message)}
})}
const profile=$('#profileForm');
if(profile)profile.addEventListener('submit',async event=>{
 event.preventDefault();
 const fd=new FormData(profile),body={name:fd.get('name')};
 if(user?.role==='teacher'){body.subjects=fd.get('subjects').split(',').map(value=>value.trim()).filter(Boolean);body.level=fd.get('level');body.price=Number(fd.get('price')||0);body.availability=fd.get('availability');body.mode=fd.get('mode');body.location=fd.get('location');body.description=fd.get('description')}
 try{const data=await api('/api/profile',{method:'PUT',body:JSON.stringify(body)});user=data.user;toast('Profil zapisano')}catch(error){toast(error.message)}
});
$$('.role-option').forEach(element=>element.addEventListener('click',()=>{$$('.role-option').forEach(option=>option.classList.remove('active'));element.classList.add('active')}));
$$('[data-admin-toggle]').forEach(element=>element.addEventListener('click',()=>adminAction('/api/admin/user/'+element.dataset.adminToggle+'/toggle')));
$$('[data-admin-verify]').forEach(element=>element.addEventListener('click',()=>adminAction('/api/admin/user/'+element.dataset.adminVerify+'/verify')));
$$('[data-admin-delete]').forEach(element=>element.addEventListener('click',()=>{if(confirm('Usunąć konto użytkownika?'))adminAction('/api/admin/user/'+element.dataset.adminDelete+'/delete')}));
$$('[data-report-close]').forEach(element=>element.addEventListener('click',()=>adminAction('/api/admin/report/'+element.dataset.reportClose+'/close')));
$$('[data-category-delete]').forEach(element=>element.addEventListener('click',()=>{if(confirm('Usunąć kategorię?'))adminAction('/api/admin/category/'+element.dataset.categoryDelete+'/delete')}));
const categoryForm=$('#categoryForm');
if(categoryForm)categoryForm.addEventListener('submit',async event=>{event.preventDefault();try{await api('/api/admin/categories',{method:'POST',body:JSON.stringify({name:new FormData(categoryForm).get('name')})});await render();toast('Dodano kategorię')}catch(error){toast(error.message)}});
const logout=$('#logout');
if(logout)logout.addEventListener('click',async()=>{try{await api('/api/logout',{method:'POST',body:'{}'})}catch(error){toast(error.message);return}user=null;history.pushState({},'','/');render()});
const bell=$('#bell');
if(bell)bell.addEventListener('click',()=>toast('Nie masz nowych powiadomień'));
const filters=$('#filterSubject');
if(filters){filters.addEventListener('change',applyFilters);const level=$('#filterLevel'),price=$('#filterPrice'),mode=$('#filterMode'),location=$('#filterLocation');level?.addEventListener('change',applyFilters);price?.addEventListener('change',applyFilters);mode?.addEventListener('change',applyFilters);location?.addEventListener('input',applyFilters)}
}
async function applyFilters(){const f={};if($('#filterSubject')?.value)f.subject=$('#filterSubject').value;if($('#filterLevel')?.value)f.level=$('#filterLevel').value;if($('#filterPrice')?.value)f.price=$('#filterPrice').value;if($('#filterMode')?.value)f.mode=$('#filterMode').value;if($('#filterLocation')?.value)f.location=$('#filterLocation').value;await loadTeachers(f);const grid=$('.results-grid');if(grid)grid.innerHTML=teachers.length?teachers.map(teacherCard).join(''):`<div class="panel empty-state"><h3>Na Studi nie ma jeszcze korepetytorów.</h3><p>Bądź pierwszą osobą, która dołączy!</p><button class="btn btn-primary" data-route="/register">Zostań korepetytorem</button></div>`;bind()}
async function adminAction(path){try{await api(path,{method:'POST',body:'{}'});await render();toast('Zapisano zmianę')}catch(e){toast(e.message)}}
document.addEventListener('click',event=>{const link=event.target.closest('.mobile-menu-panel a');if(link)link.closest('.mobile-menu').open=false;const button=event.target.closest('[data-toggle-password]');if(!button)return;const input=button.parentElement.querySelector('input');const visible=input.type==='password';input.type=visible?'text':'password';button.textContent=visible?'Ukryj':'Pokaż';button.setAttribute('aria-label',visible?'Ukryj hasło':'Pokaż hasło');button.setAttribute('aria-pressed',String(visible))});
window.addEventListener('popstate',render);
function hideLoadingScreen(){const screen=$('#loadingScreen');if(screen)requestAnimationFrame(()=>screen.classList.add('is-hidden'))}
(async()=>{try{const d=await api('/api/session');csrf=d.csrf||'';user=d.user||null}catch(e){csrf=''}await render();hideLoadingScreen()})();
setTimeout(hideLoadingScreen,8000);
</script></body></html>"""


class StudiHandler(BaseHTTPRequestHandler):
    server_version = "StudiServer/1.0"

    def __init__(self, *args, **kwargs):
        self.cookies = cookies.SimpleCookie()
        self.pending_headers = []
        super().__init__(*args, **kwargs)

    def set_cookie(self, name, value, httponly=True, samesite="Lax", max_age=None):
        morsel = cookies.Morsel()
        morsel.set(name, value, value)
        morsel["Path"] = "/"
        morsel["HttpOnly"] = httponly
        morsel["SameSite"] = samesite
        if max_age is not None:
            morsel["Max-Age"] = str(max_age)
        host = (self.headers.get("Host") or "").lower().split(":")[0]
        is_local = host in ("localhost", "127.0.0.1", "::1")
        if BASE_URL.startswith("https://") and not is_local:
            morsel["Secure"] = True
        self.pending_headers.append(("Set-Cookie", morsel.OutputString()))

    def clear_cookie(self, name):
        host = (self.headers.get("Host") or "").lower().split(":")[0]
        secure = BASE_URL.startswith("https://") and host not in ("localhost", "127.0.0.1", "::1")
        secure_text = "; Secure" if secure else ""
        self.pending_headers.append(("Set-Cookie", f"{name}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax{secure_text}"))

    def parse_cookies(self):
        raw = self.headers.get("Cookie")
        if raw:
            self.cookies.load(raw)

    def current_user(self):
        self.parse_cookies()
        token = self.cookies.get("studi_session")
        return signed_user_id(token.value) if token else None

    def get_csrf(self):
        self.parse_cookies()
        csrf = self.cookies.get("studi_csrf")
        if csrf:
            return csrf.value
        token = secrets.token_urlsafe(32)
        self.set_cookie("studi_csrf", token, httponly=False)
        return token

    def send_json(self, status, payload, extra_headers=None):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in self.pending_headers:
            self.send_header(key, value)
        self.pending_headers = []
        if extra_headers:
            for key, value in extra_headers:
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def send_html(self, body, status=200):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("X-Frame-Options", "DENY")
        for key, value in self.pending_headers:
            self.send_header(key, value)
        self.pending_headers = []
        self.end_headers()
        self.wfile.write(data)

    def read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 100_000:
                return None
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
            return None

    def require_auth(self, admin=False):
        user = self.current_user()
        if not user or not user["active"]:
            return None
        if admin and user["role"] != "admin":
            return None
        return user

    def do_HEAD(self):
        path = urlparse(self.path).path
        if path in ("/logo-studi.svg", "/logo-studi.png", "/favicon.png", "/favicon.ico"):
            self.send_response(200)
            content_type = "image/png" if path.endswith(".png") or path == "/favicon.png" else "image/x-icon" if path.endswith(".ico") else "image/svg+xml; charset=utf-8"
            self.send_header("Content-Type", content_type)
            self.end_headers()
        elif path in ("/robots.txt", "/sitemap.xml") or path in ("/", "/index.html"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8" if path not in ("/robots.txt","/sitemap.xml") else ("text/plain" if path=="/robots.txt" else "application/xml"))
            self.end_headers()
        else:
            self.send_error(404)

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/logo-studi.svg", "/logo-studi.png", "/logo-studi-white.png", "/favicon.png", "/favicon.ico"):
            logo_name = path.lstrip("/")
            with open(os.path.join(os.path.dirname(__file__), logo_name), "rb") as logo_file:
                data = logo_file.read()
            self.send_response(200)
            content_type = "image/png" if logo_name.endswith(".png") else "image/x-icon" if logo_name.endswith(".ico") else "image/svg+xml; charset=utf-8"
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "public, max-age=86400")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)
            return
        if path == "/robots.txt":
            body = f"User-agent: *\nAllow: /\n\nSitemap: {BASE_URL}/sitemap.xml\n"
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if path == "/sitemap.xml":
            urls = ["", "/jak-dziala", "/dla-kogo", "/misja", "/kontakt", "/privacy", "/search"]
            body = '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' + "".join(
                f"<url><loc>{html.escape(BASE_URL+u)}</loc><changefreq>weekly</changefreq></url>" for u in urls
            ) + "</urlset>"
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/xml; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if path.startswith("/api/"):
            self.handle_api("GET")
            return
        allowed = {
            "/", "/index.html", "/register", "/login", "/search", "/favorites",
            "/privacy", "/jak-dziala", "/dla-kogo", "/misja", "/kontakt",
            "/student", "/teacher", "/profile", "/messages", "/lessons", "/schedule",
            "/admin", "/admin/users", "/admin/reports", "/admin/categories"
        }
        if path in allowed:
            csrf = self.get_csrf()
            canonical_path = "" if path in ("/", "/index.html") else path
            page = PAGE.replace("BASE_URL_PLACEHOLDER", html.escape(BASE_URL + canonical_path))
            verification_meta = (
                f'<meta name="google-site-verification" content="{html.escape(GOOGLE_SITE_VERIFICATION, quote=True)}">'
                if GOOGLE_SITE_VERIFICATION else ""
            )
            page = page.replace("GOOGLE_VERIFICATION_META", verification_meta)
            page = page.replace(
                "TURNSTILE_SITE_KEY_PLACEHOLDER",
                html.escape(TURNSTILE_SITE_KEY, quote=True),
            )
            if path in ("/register", "/login", "/student", "/teacher", "/profile", "/messages", "/lessons", "/schedule") or path.startswith("/admin"):
                page = page.replace(
                    '<meta name="robots" content="index,follow">',
                    '<meta name="robots" content="noindex,nofollow">',
                )
            self.send_html(page)
        else:
            self.send_error(404, "Nie znaleziono strony")

    def do_POST(self):
        path = urlparse(self.path).path
        if path.startswith("/api/"):
            self.handle_api("POST")
            return
        self.send_error(404)

    def do_PUT(self):
        path = urlparse(self.path).path
        if path.startswith("/api/"):
            self.handle_api("PUT")
            return
        self.send_error(404)

    def do_DELETE(self):
        path = urlparse(self.path).path
        if path.startswith("/api/"):
            self.handle_api("DELETE")
            return
        self.send_error(404)

    def handle_api(self, method):
        path = urlparse(self.path).path
        query = parse_qs(urlparse(self.path).query)

        if method in ("POST", "PUT", "DELETE") and not csrf_valid(self):
            self.send_json(403, {"error":"Nieprawidłowy token CSRF."})
            return

        if method == "GET" and path == "/api/session":
            user = self.current_user()
            csrf = self.get_csrf()
            self.send_json(200, {"user": user, "csrf": csrf})
            return
        if method == "GET" and path == "/api/categories":
            with db() as conn:
                categories = [dict(r) for r in conn.execute("SELECT id,name FROM categories ORDER BY name")]
            self.send_json(200, {"categories": categories})
            return
        if method == "GET" and path == "/api/teachers":
            subject = query.get("subject", [""])[0].strip()
            level = query.get("level", [""])[0].strip()
            mode = query.get("mode", [""])[0].strip()
            location = query.get("location", [""])[0].strip()
            try:
                max_price = int(query.get("price", ["0"])[0])
            except ValueError:
                max_price = 0
            where = ["role='teacher'", "active=1"]
            args = []
            if subject:
                where.append("subjects LIKE ?"); args.append("%"+subject+"%")
            if level:
                where.append("level LIKE ?"); args.append("%"+level+"%")
            if mode:
                where.append("mode LIKE ?"); args.append("%"+mode+"%")
            if location:
                where.append("location LIKE ?"); args.append("%"+location+"%")
            if max_price:
                where.append("(price=0 OR price<=?)"); args.append(max_price)
            with db() as conn:
                rows = conn.execute("SELECT id,name,subjects,level,mode,location,price,description,availability,verified FROM users WHERE "+" AND ".join(where)+" ORDER BY verified DESC, created_at DESC", args).fetchall()
            teachers = []
            for row in rows:
                item = dict(row)
                item["initials"] = "".join(part[0].upper() for part in item["name"].split()[:2])
                try:
                    parsed = json.loads(item["subjects"])
                    item["subjects"] = ", ".join(parsed) if parsed else ""
                except json.JSONDecodeError:
                    item["subjects"] = item["subjects"]
                item["favorite"] = False
                teachers.append(item)
            self.send_json(200, {"teachers": teachers})
            return

        if method == "POST" and path == "/api/login/verify":
            data = self.read_json()
            if not data:
                self.send_json(400, {"error":"Nieprawidłowe dane."}); return
            challenge_id = str(data.get("challengeId", "")).strip()
            code = str(data.get("code", "")).strip()
            if not challenge_id or len(challenge_id) > 100:
                self.send_json(400, {"error":"Nieprawidłowa próba logowania."}); return

            now = int(time.time())
            error_status = None
            error_message = ""
            user_id = None
            with db() as conn:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute("""
                    SELECT c.*, u.email, u.active
                    FROM email_login_challenges c
                    JOIN users u ON u.id=c.user_id
                    WHERE c.challenge_id=?
                """, (challenge_id,)).fetchone()
                if not row:
                    error_status, error_message = 410, "Ta próba logowania wygasła. Zaloguj się ponownie."
                elif not row["active"]:
                    conn.execute(
                        "UPDATE email_login_challenges SET expires_at=?, code_hash=? WHERE challenge_id=?",
                        (now, "0" * 64, challenge_id),
                    )
                    error_status, error_message = 403, "To konto jest nieaktywne."
                elif row["expires_at"] <= now:
                    error_status, error_message = 410, "Kod wygasł. Zaloguj się ponownie."
                elif re.fullmatch(r"\d{6}", code) and hmac.compare_digest(
                    email_code_hash(challenge_id, code), row["code_hash"]
                ):
                    target_email = row["pending_email"] or row["email"]
                    if target_email != row["email"] and conn.execute(
                        "SELECT 1 FROM users WHERE email=? AND id<>?",
                        (target_email, row["user_id"]),
                    ).fetchone():
                        error_status, error_message = 409, "Konto z tym adresem e-mail już istnieje."
                    else:
                        if target_email != row["email"]:
                            conn.execute("UPDATE users SET email=? WHERE id=?", (target_email, row["user_id"]))
                            conn.execute("DELETE FROM sessions WHERE user_id=?", (row["user_id"],))
                        conn.execute("""
                            UPDATE email_login_challenges
                            SET code_hash=?, pending_email='', expires_at=?
                            WHERE challenge_id=?
                        """, ("0" * 64, now, challenge_id))
                        user_id = row["user_id"]
                else:
                    attempts = row["attempts"] + 1
                    if attempts >= EMAIL_CODE_MAX_ATTEMPTS:
                        conn.execute("""
                            UPDATE email_login_challenges
                            SET code_hash=?, pending_email='', attempts=?, expires_at=?
                            WHERE challenge_id=?
                        """, ("0" * 64, attempts, now, challenge_id))
                        error_status, error_message = 429, "Wykorzystano limit prób. Zaloguj się ponownie."
                    else:
                        conn.execute(
                            "UPDATE email_login_challenges SET attempts=? WHERE challenge_id=?",
                            (attempts, challenge_id),
                        )
                        error_status, error_message = 401, "Nieprawidłowy kod."
            if error_status:
                self.send_json(error_status, {"error":error_message}); return
            self.create_session(user_id)
            return

        if method == "POST" and path in ("/api/login/resend", "/api/login/change-email"):
            data = self.read_json()
            if not data:
                self.send_json(400, {"error":"Nieprawidłowe dane."}); return
            challenge_id = str(data.get("challengeId", "")).strip()
            if not challenge_id or len(challenge_id) > 100:
                self.send_json(400, {"error":"Nieprawidłowa próba logowania."}); return
            new_email = None
            if path == "/api/login/change-email":
                new_email = str(data.get("email", "")).strip().lower()
                if len(new_email) > 254 or not valid_email(new_email):
                    self.send_json(400, {"error":"Podaj poprawny adres e-mail."}); return
            try:
                destination = send_challenge_code(challenge_id, new_email)
            except LoginChallengeError as error:
                self.send_json(error.status, {"error":str(error)}); return
            except EmailDeliveryError as error:
                self.send_json(503, {"error":str(error)}); return
            self.send_json(200, {"email":destination})
            return

        if method == "POST" and path == "/api/register":
            data = self.read_json()
            if not data:
                self.send_json(400, {"error":"Nieprawidłowe dane."}); return
            bot_error = validate_bot_protection(data)
            if bot_error:
                self.send_json(bot_error[0], {"error":bot_error[1]}); return
            ip = self.client_address[0]
            now = int(time.time())
            with db() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "DELETE FROM registration_attempts WHERE created_at<?",
                    (now - 86400,),
                )
                attempts = conn.execute(
                    "SELECT COUNT(*) FROM registration_attempts WHERE ip=? AND created_at>?",
                    (ip, now - REGISTRATION_WINDOW),
                ).fetchone()[0]
                if attempts >= REGISTRATION_MAX_ATTEMPTS:
                    self.send_json(429, {"error":"Zbyt wiele prób rejestracji. Spróbuj ponownie za 15 minut."}); return
                conn.execute(
                    "INSERT INTO registration_attempts(ip,created_at) VALUES(?,?)",
                    (ip, now),
                )
            name = str(data.get("name","")).strip()
            email = str(data.get("email","")).strip().lower()
            password = str(data.get("password",""))
            role = str(data.get("role","student"))
            if len(name)<2 or len(name)>100 or not valid_email(email) or len(email)>254:
                self.send_json(400, {"error":"Podaj poprawne imię i adres e-mail."}); return
            if len(password)<6:
                self.send_json(400, {"error":"Hasło musi mieć co najmniej 6 znaków."}); return
            if role not in ("student","teacher"):
                self.send_json(400, {"error":"Nieprawidłowa rola."}); return
            with db() as conn:
                if conn.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
                    self.send_json(409, {"error":"Konto o tym adresie e-mail już istnieje."}); return
                cursor = conn.execute("""
                    INSERT INTO users(name,email,password_hash,role,subjects,verified,active,created_at)
                    VALUES(?,?,?,?,?,0,1,?)
                """, (name,email,password_hash(password),role,"[]",int(time.time())))
                user_id = cursor.lastrowid
            if EMAIL_OTP_ENABLED:
                try:
                    challenge_id, destination = begin_login_challenge(user_id, email, ip)
                except LoginChallengeError as error:
                    with db() as conn:
                        conn.execute("DELETE FROM users WHERE id=?", (user_id,))
                    self.send_json(error.status, {"error":str(error)}); return
                except EmailDeliveryError as error:
                    with db() as conn:
                        conn.execute("DELETE FROM users WHERE id=?", (user_id,))
                    self.send_json(503, {"error":str(error)}); return
                self.send_json(200, {
                    "verificationRequired":True,
                    "challengeId":challenge_id,
                    "email":destination,
                    "expiresIn":EMAIL_CODE_TTL,
                    "createdAccount":True,
                })
                return
            self.create_session(user_id)
            return

        if method == "POST" and path == "/api/login":
            data = self.read_json()
            if not data:
                self.send_json(400, {"error":"Nieprawidłowe dane."}); return
            bot_error = validate_bot_protection(data)
            if bot_error:
                self.send_json(bot_error[0], {"error":bot_error[1]}); return
            email = str(data.get("email","")).strip().lower()
            password = str(data.get("password",""))
            ip = self.client_address[0]
            with db() as conn:
                cutoff = int(time.time()) - 15*60
                failures = conn.execute("SELECT COUNT(*) FROM login_attempts WHERE ip=? AND email=? AND success=0 AND created_at>?", (ip,email,cutoff)).fetchone()[0]
                if failures >= 5:
                    self.send_json(429, {"error":"Zbyt wiele prób. Spróbuj ponownie za 15 minut."}); return
                row = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
                valid = bool(row and row["active"] and password_check(password,row["password_hash"]))
                conn.execute("INSERT INTO login_attempts(email,ip,success,created_at) VALUES(?,?,?,?)",(email,ip,int(valid),int(time.time())))
                if valid and password_needs_rehash(row["password_hash"]):
                    conn.execute("UPDATE users SET password_hash=? WHERE id=?", (password_hash(password), row["id"]))
            if not valid:
                self.send_json(401, {"error":"Nieprawidłowy e-mail lub hasło."}); return
            if EMAIL_OTP_ENABLED:
                try:
                    challenge_id, destination = begin_login_challenge(row["id"], email, ip)
                except LoginChallengeError as error:
                    self.send_json(error.status, {"error":str(error)}); return
                except EmailDeliveryError as error:
                    self.send_json(503, {"error":str(error)}); return
                self.send_json(200, {
                    "verificationRequired":True,
                    "challengeId":challenge_id,
                    "email":destination,
                    "expiresIn":EMAIL_CODE_TTL,
                    "createdAccount":False,
                })
                return
            self.create_session(row["id"])
            return

        if method == "POST" and path == "/api/logout":
            self.parse_cookies()
            token = self.cookies.get("studi_session")
            if token:
                with db() as conn:
                    conn.execute("DELETE FROM sessions WHERE token=?", (token.value,))
            self.clear_cookie("studi_session")
            self.send_json(200, {"ok":True})
            return

        user = self.require_auth()
        if not user:
            self.send_json(401, {"error":"Wymagane zalogowanie."}); return
        if method=="GET" and path=="/api/lessons":
            with db() as conn:
                if user["role"]=="teacher":
                    rows=conn.execute("""
                        SELECT l.*, u.name AS counterpart_name
                        FROM lessons l JOIN users u ON u.id=l.student_id
                        WHERE l.teacher_id=? ORDER BY l.starts_at ASC
                    """,(user["id"],)).fetchall()
                elif user["role"]=="student":
                    rows=conn.execute("""
                        SELECT l.*, u.name AS counterpart_name
                        FROM lessons l JOIN users u ON u.id=l.teacher_id
                        WHERE l.student_id=? ORDER BY l.starts_at ASC
                    """,(user["id"],)).fetchall()
                else:
                    rows=conn.execute("""
                        SELECT l.*, s.name AS student_name, t.name AS teacher_name
                        FROM lessons l
                        JOIN users s ON s.id=l.student_id
                        JOIN users t ON t.id=l.teacher_id
                        ORDER BY l.starts_at ASC
                    """).fetchall()
            lessons=[]
            for row in rows:
                item=dict(row)
                item["counterpart"]=item.get("counterpart_name") or item.get("student_name") or item.get("teacher_name") or "Uczestnik"
                lessons.append(item)
            self.send_json(200,{"lessons":lessons})
            return
        if method == "PUT" and path == "/api/profile":
            data = self.read_json()
            if not data:
                self.send_json(400, {"error":"Nieprawidłowe dane."}); return
            name = str(data.get("name","")).strip()
            if len(name)<2 or len(name)>100:
                self.send_json(400, {"error":"Imię i nazwisko jest wymagane."}); return
            fields = [name]
            sql = "UPDATE users SET name=?"
            args = fields
            if user["role"]=="teacher":
                subjects = data.get("subjects",[])
                if not isinstance(subjects,list): subjects=[]
                subjects = [str(x).strip()[:60] for x in subjects[:20] if str(x).strip()]
                level=str(data.get("level",""))[:100]
                mode=str(data.get("mode",""))[:100]
                location=str(data.get("location",""))[:100]
                description=str(data.get("description",""))[:2000]
                availability=str(data.get("availability",""))[:200]
                try: price=max(0,min(100000,int(data.get("price",0))))
                except (TypeError,ValueError): price=0
                sql += ",subjects=?,level=?,mode=?,location=?,price=?,description=?,availability=?"
                args=[name,json.dumps(subjects,ensure_ascii=False),level,mode,location,price,description,availability]
            args.append(user["id"])
            with db() as conn:
                conn.execute(sql+" WHERE id=?", args)
                row=conn.execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone()
            self.send_json(200, {"user": public_user(dict(row))})
            return

        if path.startswith("/api/admin/"):
            admin = self.require_auth(admin=True)
            if not admin:
                self.send_json(403, {"error":"Brak uprawnień administratora."}); return
            if method=="GET" and path=="/api/admin/stats":
                with db() as conn:
                    stats={"users":conn.execute("SELECT COUNT(*) FROM users").fetchone()[0],"teachers":conn.execute("SELECT COUNT(*) FROM users WHERE role='teacher'").fetchone()[0],"reports":conn.execute("SELECT COUNT(*) FROM reports WHERE status='open'").fetchone()[0]}
                self.send_json(200,{"stats":stats});return
            if method=="GET" and path=="/api/admin/users":
                with db() as conn:
                    users=[dict(r) for r in conn.execute("SELECT id,name,email,role,verified,active,created_at FROM users ORDER BY created_at DESC")]
                self.send_json(200,{"users":users});return
            if method=="GET" and path=="/api/admin/reports":
                with db() as conn:
                    reports=[dict(r) for r in conn.execute("SELECT id,reason,status,created_at FROM reports ORDER BY created_at DESC")]
                self.send_json(200,{"reports":reports});return
            if method=="POST" and path.startswith("/api/admin/user/") and path.endswith("/toggle"):
                uid=int(path.split("/")[-2])
                with db() as conn:
                    conn.execute("UPDATE users SET active=NOT active WHERE id=? AND role!='admin'",(uid,))
                self.send_json(200,{"ok":True});return
            if method=="POST" and path.startswith("/api/admin/user/") and path.endswith("/verify"):
                uid=int(path.split("/")[-2])
                with db() as conn:
                    conn.execute("UPDATE users SET verified=NOT verified WHERE id=? AND role='teacher'",(uid,))
                self.send_json(200,{"ok":True});return
            if method=="POST" and path.startswith("/api/admin/user/") and path.endswith("/delete"):
                uid=int(path.split("/")[-2])
                with db() as conn:
                    conn.execute("DELETE FROM users WHERE id=? AND role!='admin'",(uid,))
                self.send_json(200,{"ok":True});return
            if method=="POST" and path.startswith("/api/admin/report/") and path.endswith("/close"):
                rid=int(path.split("/")[-2])
                with db() as conn: conn.execute("UPDATE reports SET status='closed' WHERE id=?",(rid,))
                self.send_json(200,{"ok":True});return
            if method=="POST" and path=="/api/admin/categories":
                data=self.read_json()
                name=str(data.get("name","")).strip()[:60] if data else ""
                if len(name)<2:self.send_json(400,{"error":"Podaj nazwę kategorii."});return
                with db() as conn:
                    if conn.execute("SELECT 1 FROM categories WHERE lower(name)=lower(?)",(name,)).fetchone():self.send_json(409,{"error":"Kategoria już istnieje."});return
                    conn.execute("INSERT INTO categories(name) VALUES(?)",(name,))
                self.send_json(200,{"ok":True});return
            if method=="POST" and path.startswith("/api/admin/category/") and path.endswith("/delete"):
                cid=int(path.split("/")[-2])
                with db() as conn: conn.execute("DELETE FROM categories WHERE id=?",(cid,))
                self.send_json(200,{"ok":True});return
            self.send_json(404,{"error":"Nie znaleziono zasobu."});return
        self.send_json(404,{"error":"Nie znaleziono zasobu."})

    def create_session(self, user_id):
        if not csrf_valid(self) and self.headers.get("Cookie"):
            pass
        token = secrets.token_urlsafe(32)
        expires = int(time.time())+SESSION_TTL
        with db() as conn:
            conn.execute("INSERT INTO sessions(token,user_id,expires_at) VALUES(?,?,?)",(token,user_id,expires))
            row=conn.execute("SELECT * FROM users WHERE id=?",(user_id,)).fetchone()
        csrf = secrets.token_urlsafe(32)
        self.set_cookie("studi_session",token,httponly=True,samesite="Lax",max_age=SESSION_TTL)
        self.set_cookie("studi_csrf",csrf,httponly=False,samesite="Lax",max_age=SESSION_TTL)
        self.send_json(200,{"user":public_user(dict(row)),"csrf":csrf})

    def log_message(self, format, *args):
        pass


if __name__=="__main__":
    server=ThreadingHTTPServer((HOST,PORT),StudiHandler)
    print(f"Studi działa pod adresem http://127.0.0.1:{PORT}")
    print("Administrator: ustaw STUDI_ADMIN_EMAIL i STUDI_ADMIN_PASSWORD (min. 12 znaków).")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()
