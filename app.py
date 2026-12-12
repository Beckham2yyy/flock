"""
flockone — follow-exchange network
Single-file Flask app.

MODEL
-----
* Every registered user contributes their cookies to a shared pool.
* When user A clicks "Start", the app uses OTHER members' cookies to
  follow @A, distributed evenly across the pool.
* Rate: 40 followers/hour for A (per recipient), 40 follows/hour per
  donor cookie (per X's own limits), 90s gap between follows for A.
* Each (donor, recipient) pair follows at most once — no unfollow loops.

DISCLAIMER / READ BEFORE RUNNING
--------------------------------
* Automating follows violates X's ToS. Accounts doing this get flagged.
* You are storing users' `auth_token` cookies = full account access.
  They are encrypted at rest with a key next to the DB. Production needs
  proper key management, retention limits, audit logs, and a written
  security policy. Never log raw cookies.
* By registering, a user agrees their cookies will follow other members.
  State this clearly and loudly.

Run:
    pip install flask requests curl_cffi cryptography werkzeug "psycopg[binary]"
    python app.py
"""

import os
import re
import json
import time
import base64
import hashlib
import secrets
import threading
from datetime import datetime, timedelta

import requests
try:
    from curl_cffi import requests as cf_requests
except Exception:
    cf_requests = None

import psycopg
from psycopg.rows import dict_row

from flask import (Flask, request, session, redirect, url_for,
                   render_template_string, jsonify, flash)
from cryptography.fernet import Fernet
from werkzeug.security import generate_password_hash, check_password_hash

# --------------------------------------------------------------------------
# CONFIG
# --------------------------------------------------------------------------
BASE_DIR = "/tmp" if os.environ.get("VERCEL") else os.path.dirname(os.path.abspath(__file__))
DATABASE_URL = (
    os.environ.get("DATABASE_URL")
    or "postgresql://neondb_owner:npg_Ih4UFGdrok2O@ep-lingering-breeze-bek64ep9-pooler.c-9.us-east-2.aws.neon.tech/neondb?sslmode=require&channel_binding=require"
).strip()
KEY_PATH = os.environ.get("KEY_PATH") or os.path.join(BASE_DIR, "fernet.key")
PROXY_URL = (os.environ.get("PROXY_URL") or "").strip()
CRON_SECRET = (os.environ.get("CRON_SECRET") or "").strip()

FOLLOWS_PER_HOUR = 40        # per recipient (the user who clicked Start)
DONOR_MAX_PER_HOUR = 40      # per donor cookie (respects X limits)
MIN_GAP_SECONDS = int(3600 / FOLLOWS_PER_HOUR)   # 90s between follows for one recipient
COOLDOWN_ON_429 = 15 * 60                        # pause a donor after rate limit

MISES_PLAY_URL = "https://play.google.com/store/apps/details?id=site.mises.browser_stable"
MISES_APPSTORE_URL = "https://apps.apple.com/us/app/mises-browser/id6451129542"
COOKIES_EXT_URL = "https://chromewebstore.google.com/detail/cookies-getter/ijmmagcjjddbnllgkdkmjmajfkggbhoo"

X_BEARER = ("AAAAAAAAAAAAAAAAAAAAANRILgAAAAAAnNwIzUejRCOuH5E6I8xnZz4puTs"
            "%3D1Zv7ttfk8LF81IUq16cHjhLTvJu4FA33AGWWjCpTnA")

X_USER_BY_REST_ID_QUERY_ID = "xf3jd90KKBCUxdlI_tNHZw"   # rotate if 404s

USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")

app = Flask(__name__)
app.secret_key = (
    os.environ.get("SECRET_KEY")
    or hashlib.sha256(f"flockone-session:{DATABASE_URL}".encode()).hexdigest()
)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


# --------------------------------------------------------------------------
# CRYPTO
# --------------------------------------------------------------------------
def get_fernet():
    if os.environ.get("FERNET_KEY"):
        return Fernet(os.environ["FERNET_KEY"].encode())
    if not os.environ.get("VERCEL") and os.path.exists(KEY_PATH):
        with open(KEY_PATH, "rb") as f:
            return Fernet(f.read().strip())
    digest = hashlib.sha256(f"flockone-fernet:{DATABASE_URL}".encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


FERNET = get_fernet()


# --------------------------------------------------------------------------
# DATABASE
# --------------------------------------------------------------------------
class PgConnWrapper:
    def __init__(self, conn):
        self._conn = conn

    def _prep_sql(self, sql: str) -> str:
        return sql.replace("?", "%s")

    def execute(self, sql: str, params=()):
        cur = self._conn.cursor()
        cur.execute(self._prep_sql(sql), params)
        return cur

    def executescript(self, script: str):
        cur = self._conn.cursor()
        for stmt in script.split(";"):
            stmt = stmt.strip()
            if stmt:
                cur.execute(self._prep_sql(stmt))
        cur.close()

    def commit(self):
        self._conn.commit()

    def close(self):
        self._conn.close()


def db():
    conn = psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=False)
    return PgConnWrapper(conn)


def init_db():
    c = db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        username TEXT UNIQUE NOT NULL,
        pw_hash TEXT NOT NULL,
        cookies_enc BYTEA NOT NULL,
        x_username TEXT,
        x_user_id TEXT,
        running INTEGER DEFAULT 0,
        cooldown_until TEXT,
        last_error TEXT,
        created_at TEXT
    );
    CREATE TABLE IF NOT EXISTS pool_follows (
        id SERIAL PRIMARY KEY,
        donor_user_id INTEGER NOT NULL,
        recipient_user_id INTEGER NOT NULL,
        status TEXT DEFAULT 'pending',
        err TEXT,
        updated_at TEXT,
        UNIQUE(donor_user_id, recipient_user_id)
    );
    CREATE INDEX IF NOT EXISTS idx_pf_recipient
        ON pool_follows(recipient_user_id, status);
    CREATE INDEX IF NOT EXISTS idx_pf_donor
        ON pool_follows(donor_user_id, status, updated_at);
    """)
    # Recover any donor_dead rows caused by ephemeral /tmp fernet key rotations on Vercel
    c.execute("DELETE FROM pool_follows WHERE status='donor_dead'")
    c.commit()
    c.close()


def now_iso():
    return datetime.utcnow().isoformat()


try:
    init_db()
except Exception as e:
    print("[init_db] warning:", e)


# --------------------------------------------------------------------------
# COOKIE PARSING
# --------------------------------------------------------------------------
def parse_cookies(raw: str) -> dict:
    raw = (raw or "").strip()
    if not raw:
        return {}
    if raw.startswith("{") or raw.startswith("["):
        try:
            data = json.loads(raw)
            if isinstance(data, list):
                out = {}
                for c in data:
                    if "name" in c and "value" in c:
                        out[str(c["name"])] = str(c["value"])
                return out
            return {str(k): str(v) for k, v in data.items()}
        except Exception:
            pass
    out = {}
    for part in re.split(r"[;\n]", raw):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def cookies_valid_shape(c: dict) -> bool:
    return bool(c.get("auth_token")) and bool(c.get("ct0"))


# --------------------------------------------------------------------------
# X API
# --------------------------------------------------------------------------
def x_headers(cookies: dict) -> dict:
    return {
        "authorization": f"Bearer {X_BEARER}",
        "x-csrf-token": cookies.get("ct0", ""),
        "x-twitter-active-user": "yes",
        "x-twitter-auth-type": "OAuth2Session",
        "x-twitter-client-language": "en",
        "accept": "*/*",
        "accept-language": "en-US,en;q=0.9",
        "sec-ch-ua": '"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "origin": "https://x.com",
        "referer": "https://x.com/",
        "user-agent": USER_AGENT,
    }


def _proxies_arg():
    if PROXY_URL:
        return {"http": PROXY_URL, "https": PROXY_URL}
    return None


def _http_get(url: str, headers: dict, cookies: dict, params: dict, timeout: int = 20):
    proxies = _proxies_arg()
    if cf_requests is not None:
        return cf_requests.get(
            url,
            headers=headers,
            cookies=cookies,
            params=params,
            proxies=proxies,
            timeout=timeout,
            impersonate="chrome124",
        )
    return requests.get(
        url,
        headers=headers,
        cookies=cookies,
        params=params,
        proxies=proxies,
        timeout=timeout,
    )


def _http_post(url: str, headers: dict, cookies: dict, data: dict, timeout: int = 25):
    post_headers = dict(headers)
    post_headers["content-type"] = "application/x-www-form-urlencoded"
    proxies = _proxies_arg()
    if cf_requests is not None:
        return cf_requests.post(
            url,
            headers=post_headers,
            cookies=cookies,
            data=data,
            proxies=proxies,
            timeout=timeout,
            impersonate="chrome124",
        )
    return requests.post(
        url,
        headers=post_headers,
        cookies=cookies,
        data=data,
        proxies=proxies,
        timeout=timeout,
    )


def _is_cloudflare_block(resp) -> bool:
    body = (getattr(resp, "text", "") or "")
    return (
        "Attention Required! | Cloudflare" in body
        or "cf-browser-verification" in body
        or ("Cloudflare" in body and "Ray ID" in body)
    )


def _extract_user_id(cookies: dict):
    twid = cookies.get("twid", "")
    if twid.startswith("u%3D"):
        return twid.replace("u%3D", "")
    if twid.startswith("u="):
        return twid.replace("u=", "")
    return None


def x_verify(cookies: dict):
    """Return (ok, x_username, x_user_id, message)."""
    user_id = _extract_user_id(cookies)
    if not user_id:
        return False, None, None, "twid cookie missing or malformed"

    url = f"https://x.com/i/api/graphql/{X_USER_BY_REST_ID_QUERY_ID}/UserByRestId"

    variables = {"userId": user_id, "withSafetyModeUserFields": True}
    features = {
        "hidden_profile_subscriptions_enabled": True,
        "rweb_tipjar_consumption_enabled": True,
        "responsive_web_graphql_exclude_directive_enabled": True,
        "verified_phone_label_enabled": False,
        "subscriptions_verification_info_is_identity_verified_enabled": True,
        "subscriptions_verification_info_verified_since_enabled": True,
        "highlights_tweets_tab_ui_enabled": True,
        "responsive_web_twitter_article_notes_tab_enabled": True,
        "subscriptions_feature_can_gift_premium": True,
        "creator_subscriptions_tweet_preview_api_enabled": True,
        "responsive_web_graphql_skip_user_profile_image_extensions_enabled": False,
        "responsive_web_graphql_timeline_navigation_enabled": True,
    }
    params = {
        "variables": json.dumps(variables, separators=(",", ":")),
        "features": json.dumps(features, separators=(",", ":")),
    }

    try:
        r = _http_get(url, x_headers(cookies), cookies, params, timeout=20)
    except Exception as e:
        return False, None, None, f"Network error: {e}"

    if r.status_code == 200:
        try:
            data = r.json()
            result = data["data"]["user"]["result"]
            if result.get("__typename") != "User":
                return False, None, None, "User not found (suspended/deleted)"
            screen_name = (
                (result.get("core") or {}).get("screen_name")
                or (result.get("legacy") or {}).get("screen_name")
            )
            if not screen_name:
                return False, None, None, "Could not parse screen_name"
            return True, screen_name, user_id, "ok"
        except (KeyError, TypeError):
            return False, None, None, "Bad response shape from X GraphQL"
    if _is_cloudflare_block(r):
        return False, None, None, (
            "Blocked by Cloudflare challenge (install curl_cffi or try another network/IP)."
        )
    if r.status_code in (401, 403):
        return False, None, None, "Cookies rejected by X (expired/invalid)."
    if r.status_code == 404:
        return False, None, None, (
            "GraphQL queryId rotated — update X_USER_BY_REST_ID_QUERY_ID.")
    return False, None, None, f"HTTP {r.status_code}: {r.text[:200]}"


def x_follow(cookies: dict, target: str):
    """
    target: numeric user id or @screen_name.
    Returns (status, msg): ok | skipped | err | notfound | ratelimit | deadauth
    """
    target = target.strip().lstrip("@")
    if not target:
        return "err", "empty target"
    payload = {"user_id": target} if target.isdigit() else {"screen_name": target}

    try:
        r = _http_post(
            "https://x.com/i/api/1.1/friendships/create.json",
            x_headers(cookies), cookies,
            payload, timeout=25,
        )
    except Exception as e:
        return "err", f"network: {e}"

    if r.status_code == 200:
        return "ok", "followed"
    if r.status_code == 429:
        return "ratelimit", "rate limited (429)"
    if _is_cloudflare_block(r):
        return "err", "cloudflare challenge (403)"

    if r.status_code in (401, 403):
        try:
            errors = r.json().get("errors", [])
            codes = {e.get("code") for e in errors}
            messages = [e.get("message") for e in errors if e.get("message")]
        except Exception:
            codes = set()
            messages = []
        if 160 in codes:
            return "skipped", "already following"
        if 162 in codes:
            return "skipped", "blocked by target"
        if 32 in codes or 89 in codes:
            return "deadauth", "cookies invalidated"
        detail = "; ".join(messages) if messages else (r.text or "").strip()[:200]
        if any(c in codes for c in (50, 63, 108)) or "cannot find specified user" in detail.lower():
            return "notfound", detail or "Cannot find specified user"
        return "err", f"HTTP {r.status_code}: {detail}" if detail else f"HTTP {r.status_code}"

    if r.status_code == 404:
        return "err", "follow endpoint 404 (needs GraphQL migration)"

    return "err", f"HTTP {r.status_code}: {r.text[:200]}"


# --------------------------------------------------------------------------
# POOL HELPERS
# --------------------------------------------------------------------------
def pool_size(exclude_uid=None):
    c = db()
    if exclude_uid:
        n = c.execute("SELECT COUNT(*) AS cnt FROM users WHERE id != ?",
                      (exclude_uid,)).fetchone()["cnt"]
    else:
        n = c.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"]
    c.close()
    return n


def followers_received_total(recipient_id):
    c = db()
    n = c.execute(
        "SELECT COUNT(*) AS cnt FROM pool_follows "
        "WHERE recipient_user_id=? AND status IN ('ok','skipped')",
        (recipient_id,)).fetchone()["cnt"]
    c.close()
    return n


def followers_received_hour(recipient_id):
    hour_ago = (datetime.utcnow() - timedelta(hours=1)).isoformat()
    c = db()
    n = c.execute(
        "SELECT COUNT(*) AS cnt FROM pool_follows "
        "WHERE recipient_user_id=? AND status='ok' AND updated_at>?",
        (recipient_id, hour_ago)).fetchone()["cnt"]
    c.close()
    return n


def follows_donated_total(donor_id):
    c = db()
    n = c.execute(
        "SELECT COUNT(*) AS cnt FROM pool_follows WHERE donor_user_id=? AND status='ok'",
        (donor_id,)).fetchone()["cnt"]
    c.close()
    return n


def waiting_donors_count(recipient_id):
    hour_ago = (datetime.utcnow() - timedelta(hours=1)).isoformat()
    now = now_iso()
    c = db()
    n = c.execute(
        """SELECT COUNT(*) AS cnt FROM users u
           WHERE u.id != ?
             AND (u.cooldown_until IS NULL OR u.cooldown_until < ?)
             AND u.id NOT IN (
                 SELECT donor_user_id FROM pool_follows
                 WHERE recipient_user_id=? AND status IN ('ok','skipped','donor_dead')
             )
             AND (
                 SELECT COUNT(*) FROM pool_follows
                 WHERE donor_user_id=u.id
                   AND status='ok'
                   AND updated_at>?
             ) < ?""",
        (recipient_id, now, recipient_id, hour_ago, DONOR_MAX_PER_HOUR)).fetchone()["cnt"]
    c.close()
    return n


def last_follow_ts_for_recipient(recipient_id):
    c = db()
    row = c.execute(
        "SELECT MAX(updated_at) AS t FROM pool_follows "
        "WHERE recipient_user_id=? AND status='ok'",
        (recipient_id,)).fetchone()
    c.close()
    if not row or not row["t"]:
        return None
    try:
        return datetime.fromisoformat(row["t"])
    except Exception:
        return None


def get_next_donor(recipient_id):
    """Pick an eligible pool member who hasn't followed recipient yet, isn't at their
    own hourly cap, and isn't in cooldown, balancing pool usage with randomization."""
    hour_ago = (datetime.utcnow() - timedelta(hours=1)).isoformat()
    now = now_iso()
    c = db()
    row = c.execute(
        """SELECT u.* FROM users u
           WHERE u.id != ?
             AND (u.cooldown_until IS NULL OR u.cooldown_until < ?)
             AND u.id NOT IN (
                 SELECT donor_user_id FROM pool_follows
                 WHERE recipient_user_id=?
                   AND status IN ('ok','skipped','donor_dead')
             )
             AND (
                 SELECT COUNT(*) FROM pool_follows
                 WHERE donor_user_id=u.id
                   AND status='ok'
                   AND updated_at>?
             ) < ?
           ORDER BY
             (SELECT COUNT(*) FROM pool_follows
              WHERE donor_user_id=u.id AND status='ok') ASC,
             RANDOM()
           LIMIT 1""",
        (recipient_id, now, recipient_id, hour_ago, DONOR_MAX_PER_HOUR),
    ).fetchone()
    c.close()
    return row


def record_pool_follow(donor_id, recipient_id, status, err=None):
    c = db()
    try:
        c.execute(
            """INSERT INTO pool_follows
                 (donor_user_id, recipient_user_id, status, err, updated_at)
               VALUES (?,?,?,?,?)
               ON CONFLICT(donor_user_id, recipient_user_id) DO UPDATE SET
                 status=EXCLUDED.status,
                 err=EXCLUDED.err,
                 updated_at=EXCLUDED.updated_at""",
            (donor_id, recipient_id, status, err, now_iso()))
        c.commit()
    except Exception as e:
        print("[record_pool_follow]", e)
    finally:
        c.close()


def set_donor_cooldown(donor_id, seconds, err=None):
    until = (datetime.utcnow() + timedelta(seconds=seconds)).isoformat()
    c = db()
    if err:
        c.execute("UPDATE users SET cooldown_until=?, last_error=? WHERE id=?",
                  (until, err, donor_id))
    else:
        c.execute("UPDATE users SET cooldown_until=? WHERE id=?",
                  (until, donor_id))
    c.commit()
    c.close()


def recent_followers_for(recipient_id, limit=12):
    c = db()
    rows = c.execute(
        """SELECT pf.updated_at, u.x_username
           FROM pool_follows pf
           JOIN users u ON u.id = pf.donor_user_id
           WHERE pf.recipient_user_id=?
             AND pf.status IN ('ok','skipped')
           ORDER BY pf.updated_at DESC
           LIMIT ?""",
        (recipient_id, limit)).fetchall()
    c.close()
    return rows


# --------------------------------------------------------------------------
# BACKGROUND WORKER
# --------------------------------------------------------------------------
worker_lock = threading.Lock()


def process_recipient(recipient):
    rid = recipient["id"]
    target = (recipient["x_user_id"] or "").strip() or \
             (recipient["x_username"] or "").strip()
    if not target:
        return

    if followers_received_hour(rid) >= FOLLOWS_PER_HOUR:
        return

    last = last_follow_ts_for_recipient(rid)
    if last and (datetime.utcnow() - last).total_seconds() < MIN_GAP_SECONDS:
        return

    donor = get_next_donor(rid)
    if not donor:
        return

    try:
        raw_enc = donor["cookies_enc"]
        if isinstance(raw_enc, memoryview):
            raw_enc = raw_enc.tobytes()
        cookies = json.loads(FERNET.decrypt(raw_enc).decode())
    except Exception:
        record_pool_follow(donor["id"], rid, "donor_dead", "cookie decrypt failed")
        return

    status, msg = x_follow(cookies, target)

    if status == "notfound":
        print(f"[worker] recipient={rid} target={target} -> notfound: {msg}; stopping recipient")
        c = db()
        c.execute(
            "UPDATE users SET running=0, last_error=? WHERE id=?",
            (f"Target user not found/suspended ({msg})", rid),
        )
        c.commit()
        c.close()
        record_pool_follow(donor["id"], rid, "err", msg)
        return

    if status == "ratelimit":
        print(f"[worker] donor={donor['id']} recipient={rid} -> ratelimit: {msg}")
        set_donor_cooldown(donor["id"], COOLDOWN_ON_429, msg)
        return

    if status == "deadauth":
        print(f"[worker] donor={donor['id']} recipient={rid} -> deadauth: {msg}")
        record_pool_follow(donor["id"], rid, "donor_dead", msg)
        set_donor_cooldown(donor["id"], 86400 * 365,
                           "Cookies expired — please update in settings")
        return

    if status == "err":
        print(f"[worker] donor={donor['id']} recipient={rid} -> err: {msg}")
        set_donor_cooldown(donor["id"], 120, msg)
        record_pool_follow(donor["id"], rid, status, msg)
        return

    record_pool_follow(donor["id"], rid, status, None)


def run_worker_tick(blocking: bool = True):
    acquired = worker_lock.acquire(blocking=blocking)
    if not acquired:
        return False
    try:
        now = now_iso()
        c = db()
        c.execute(
            """UPDATE users
               SET cooldown_until=NULL, last_error=NULL
               WHERE cooldown_until IS NOT NULL AND cooldown_until < ?""",
            (now,),
        )
        recipients = c.execute(
            """SELECT u.* FROM users u
               WHERE u.running=1
               ORDER BY
                 (SELECT COUNT(*) FROM pool_follows
                  WHERE recipient_user_id=u.id AND status='ok') ASC,
                 COALESCE(
                   (SELECT MAX(updated_at) FROM pool_follows
                    WHERE recipient_user_id=u.id AND status='ok'),
                   '1970-01-01'
                 ) ASC,
                 u.id DESC"""
        ).fetchall()
        c.commit()
        c.close()
        for r in recipients:
            try:
                process_recipient(r)
            except Exception as e:
                print("[worker] recipient error:", e)
        return True
    except Exception as e:
        print("[worker] tick error:", e)
        return False
    finally:
        worker_lock.release()


def worker_loop():
    while True:
        run_worker_tick(blocking=True)
        time.sleep(5)


if not os.environ.get("VERCEL"):
    threading.Thread(target=worker_loop, daemon=True).start()


# --------------------------------------------------------------------------
# STYLING (deep obsidian black + electric purple glass)
# --------------------------------------------------------------------------
CSS = r"""
:root{
  --bg:#030106;
  --surface:#090512;
  --purple:#9333ea;
  --purple-bright:#a855f7;
  --purple-deep:#581c87;
  --purple-soft:#e9d5ff;
  --glass:rgba(14,8,26,0.72);
  --glass-elev:rgba(20,11,38,0.82);
  --glass-brd:rgba(168,85,247,0.18);
  --glass-brd-hi:rgba(192,132,252,0.34);
  --txt:#f3efff;
  --muted:#988bb8;
  --dim:#63587d;
}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
html,body{height:100%}
body{
  margin:0;
  font-family:'Inter',system-ui,-apple-system,'Segoe UI',sans-serif;
  background:var(--bg);
  color:var(--txt);
  overflow-x:hidden;
  min-height:100vh;
  -webkit-font-smoothing:antialiased;
}
.bg{
  position:fixed;inset:0;z-index:-2;overflow:hidden;
  background:
    radial-gradient(1100px 750px at 12% -12%, rgba(88,28,135,0.42) 0%, transparent 62%),
    radial-gradient(950px 700px at 92% 108%, rgba(126,34,206,0.28) 0%, transparent 62%),
    radial-gradient(700px 500px at 50% 45%, rgba(59,7,100,0.22) 0%, transparent 65%),
    #030106;
}
.blob{
  position:absolute;border-radius:50%;filter:blur(120px);opacity:.34;
  animation:drift 24s ease-in-out infinite;will-change:transform;
}
.b1{width:580px;height:580px;background:#581c87;top:-20%;left:-14%}
.b2{width:500px;height:500px;background:#7e22ce;bottom:-24%;right:-12%;animation-delay:-8s}
.b3{width:400px;height:400px;background:#3b0764;top:42%;left:48%;animation-delay:-15s}
@keyframes drift{
  0%,100%{transform:translate3d(0,0,0) scale(1)}
  33%{transform:translate3d(42px,-36px,0) scale(1.08)}
  66%{transform:translate3d(-34px,28px,0) scale(.95)}
}
.grain{
  position:fixed;inset:0;z-index:-1;pointer-events:none;opacity:.04;
  background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='120' height='120'%3E%3Cfilter id='n'%3E%3CfeTurbulence baseFrequency='0.85'/%3E%3C/filter%3E%3Crect width='120' height='120' filter='url(%23n)'/%3E%3C/svg%3E");
}
.glass{
  background:var(--glass);
  border:1px solid var(--glass-brd);
  backdrop-filter:blur(28px) saturate(165%);
  -webkit-backdrop-filter:blur(28px) saturate(165%);
  border-radius:22px;
  box-shadow:0 24px 64px rgba(0,0,0,.72), inset 0 1px 0 rgba(216,180,254,.08);
  position:relative;overflow:hidden;
}
.glass::before{
  content:'';position:absolute;inset:0;border-radius:inherit;pointer-events:none;
  background:linear-gradient(135deg,rgba(147,51,234,.12),transparent 42%,transparent 62%,rgba(88,28,135,.12));
}
.wrap{max-width:1120px;margin:0 auto;padding:24px 20px 76px}
h1,h2,h3{margin:0;letter-spacing:-.025em;font-weight:700}

/* Navbar */
.nav{
  display:flex;justify-content:space-between;align-items:center;gap:14px;
  padding:14px 20px;margin-bottom:24px;border-radius:18px;
  background:rgba(9,5,18,0.84);border:1px solid rgba(168,85,247,0.16);
  backdrop-filter:blur(24px);flex-wrap:wrap;
}
.brand-lockup{display:flex;align-items:center;gap:11px;text-decoration:none}
.brand-mark{
  width:34px;height:34px;border-radius:11px;
  background:linear-gradient(135deg,#9333ea,#3b0764);
  border:1px solid rgba(216,180,254,.28);
  display:grid;place-items:center;font-weight:800;font-size:.95rem;color:#fff;
  box-shadow:0 0 24px -4px rgba(147,51,234,.75);
}
.brand{
  font-size:1.25rem;font-weight:800;letter-spacing:-.035em;
  background:linear-gradient(125deg,#ffffff,#e9d5ff 55%,#a855f7);
  -webkit-background-clip:text;background-clip:text;color:transparent;
}
.nav-links{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.nav-a{
  padding:8px 14px;border-radius:11px;font-size:.84rem;font-weight:600;
  color:var(--muted);text-decoration:none;transition:.2s;border:1px solid transparent;
}
.nav-a:hover{color:#fff;background:rgba(147,51,234,.12);border-color:rgba(168,85,247,.2)}
.nav-a.active{
  color:#fff;background:rgba(147,51,234,.22);
  border-color:rgba(192,132,252,.32);
  box-shadow:0 4px 18px -6px rgba(147,51,234,.8);
}

.sub{color:var(--muted);font-size:.85rem;margin-top:4px;line-height:1.5}
label{
  display:block;font-size:.72rem;text-transform:uppercase;letter-spacing:.09em;
  color:var(--muted);margin:16px 0 7px;font-weight:650;
}
input,textarea,select{
  width:100%;padding:13px 15px;border-radius:14px;font-size:.92rem;
  background:rgba(5,2,11,0.78);color:var(--txt);
  border:1px solid rgba(168,85,247,.18);
  outline:none;transition:.22s;font-family:inherit;
}
input:focus,textarea:focus,select:focus{
  border-color:rgba(192,132,252,.65);
  box-shadow:0 0 0 4px rgba(147,51,234,.18);
  background:rgba(11,5,24,0.92);
}
textarea{
  min-height:108px;resize:vertical;
  font-family:ui-monospace,SFMono-Regular,Menlo,monospace;
  font-size:.81rem;line-height:1.55;
}
::placeholder{color:var(--dim)}

.btn{
  display:inline-flex;align-items:center;justify-content:center;gap:8px;
  padding:11px 20px;border-radius:13px;border:1px solid rgba(168,85,247,.22);
  font-size:.88rem;font-weight:650;cursor:pointer;font-family:inherit;
  background:rgba(20,10,38,0.78);color:var(--txt);
  transition:transform .16s ease,box-shadow .22s,background .22s,border-color .22s;
  text-decoration:none;
}
.btn:hover{transform:translateY(-1.5px);background:rgba(147,51,234,.18);border-color:rgba(192,132,252,.4)}
.btn:active{transform:translateY(0) scale(.985)}
.btn-primary{
  background:linear-gradient(135deg,#9333ea,#581c87);
  border-color:rgba(216,180,254,.32);
  box-shadow:0 10px 28px -8px rgba(147,51,234,.8);
  color:#fff;
}
.btn-primary:hover{box-shadow:0 14px 36px -6px rgba(168,85,247,.95);background:linear-gradient(135deg,#a855f7,#6b21a8)}
.btn-danger{
  background:linear-gradient(135deg,#dc2626,#7f1d1d);
  border-color:rgba(252,165,165,.28);
  box-shadow:0 10px 26px -8px rgba(220,38,38,.55);
  color:#fff;
}
.btn-ghost{background:rgba(10,5,20,0.55);border-color:rgba(168,85,247,.16)}
.btn-sm{padding:8px 13px;font-size:.8rem;border-radius:10px}
.btn-block{width:100%}
.btn:disabled{opacity:.42;cursor:not-allowed;transform:none!important;box-shadow:none}

.row{display:flex;gap:12px;flex-wrap:wrap}
.grid-2{display:grid;grid-template-columns:repeat(2,1fr);gap:16px}
.grid-3{display:grid;grid-template-columns:repeat(3,1fr);gap:14px}
@media(max-width:820px){.grid-2,.grid-3{grid-template-columns:1fr}}

.stat{padding:20px 22px}
.stat .k{font-size:.69rem;text-transform:uppercase;letter-spacing:.11em;color:var(--muted);font-weight:700}
.stat .v{
  font-size:1.85rem;font-weight:800;margin-top:8px;letter-spacing:-.03em;
  background:linear-gradient(120deg,#fff,#d8b4fe);-webkit-background-clip:text;background-clip:text;color:transparent;
}
.stat .v small{font-size:.85rem;font-weight:600;color:var(--muted);-webkit-text-fill-color:var(--muted)}

.bar{height:8px;border-radius:99px;background:rgba(255,255,255,.06);overflow:hidden;margin-top:14px}
.bar > i{
  display:block;height:100%;width:0%;border-radius:99px;
  background:linear-gradient(90deg,#581c87,#9333ea,#d8b4fe);
  transition:width .7s cubic-bezier(.2,.8,.2,1);box-shadow:0 0 18px rgba(147,51,234,.75);
}

.tlist{max-height:340px;overflow-y:auto;margin-top:6px;padding-right:6px}
.tlist::-webkit-scrollbar{width:6px}
.tlist::-webkit-scrollbar-thumb{background:rgba(147,51,234,.45);border-radius:99px}
.trow{
  display:flex;justify-content:space-between;align-items:center;gap:10px;
  padding:11px 14px;border-radius:12px;margin-bottom:7px;
  background:rgba(7,3,15,0.68);border:1px solid rgba(168,85,247,.1);
  font-size:.85rem;
}
.trow .nm{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.trow .when{color:var(--muted);font-size:.74rem;white-space:nowrap}

.pill{
  font-size:.65rem;padding:4px 10px;border-radius:99px;font-weight:700;
  text-transform:uppercase;letter-spacing:.07em;white-space:nowrap;
}
.p-live{background:rgba(52,211,153,.14);color:#6ee7b7;border:1px solid rgba(52,211,153,.28)}
.p-idle{background:rgba(168,85,247,.12);color:#c4b5fd;border:1px solid rgba(168,85,247,.22)}
.p-warn{background:rgba(251,191,36,.14);color:#fcd34d;border:1px solid rgba(251,191,36,.28)}
.p-err{background:rgba(239,68,68,.16);color:#fca5a5;border:1px solid rgba(239,68,68,.3)}

.flash{
  padding:13px 16px;border-radius:14px;margin-bottom:16px;font-size:.86rem;
  background:rgba(127,29,29,.25);border:1px solid rgba(248,113,113,.35);color:#fecaca;
}
.flash.ok{
  background:rgba(6,78,59,.28);border:1px solid rgba(52,211,153,.35);color:#a7f3d0;
}

.who{display:flex;align-items:center;gap:12px}
.avatar{
  width:42px;height:42px;border-radius:13px;
  background:linear-gradient(135deg,#9333ea,#3b0764);
  display:grid;place-items:center;font-weight:800;font-size:.98rem;color:#fff;
  border:1px solid rgba(216,180,254,.28);
  box-shadow:0 8px 22px -6px rgba(147,51,234,.8);
}

/* Cookie Guide Steps */
.guide-card{padding:24px;margin-bottom:18px}
.steps{display:grid;gap:12px;margin-top:16px}
.step{
  display:flex;gap:14px;align-items:flex-start;
  padding:15px 16px;border-radius:15px;
  background:rgba(6,3,13,0.75);border:1px solid rgba(168,85,247,.15);
}
.step-num{
  flex:0 0 28px;height:28px;border-radius:9px;
  background:linear-gradient(135deg,#9333ea,#581c87);
  color:#fff;font-weight:800;font-size:.8rem;
  display:grid;place-items:center;margin-top:1px;
  box-shadow:0 0 16px -4px rgba(147,51,234,.8);
}
.step-body{flex:1;min-width:0}
.step-title{font-weight:700;font-size:.92rem;color:#fff}
.step-desc{color:var(--muted);font-size:.83rem;margin-top:3px;line-height:1.5}
.step-link{
  display:inline-flex;align-items:center;gap:6px;margin-top:8px;margin-right:8px;
  font-size:.8rem;font-weight:650;color:#d8b4fe;text-decoration:none;
  padding:6px 12px;border-radius:9px;
  background:rgba(147,51,234,.16);border:1px solid rgba(192,132,252,.28);
  word-break:break-all;transition:.2s;
}
.step-link:hover{background:rgba(147,51,234,.28);color:#fff}

.auth{max-width:500px;margin:24px auto 0;padding:32px 30px}
.tabs{
  display:flex;gap:6px;background:rgba(5,2,11,0.78);
  padding:5px;border-radius:13px;margin-bottom:8px;
  border:1px solid rgba(168,85,247,.14);
}
.tabs button{
  flex:1;padding:10px;border:0;border-radius:9px;background:transparent;
  color:var(--muted);font-weight:650;font-size:.86rem;cursor:pointer;font-family:inherit;transition:.2s;
}
.tabs button.active{
  background:linear-gradient(135deg,rgba(147,51,234,.42),rgba(88,28,135,.55));
  color:#fff;border:1px solid rgba(216,180,254,.22);
  box-shadow:0 4px 16px -4px rgba(147,51,234,.75);
}
.hint{font-size:.76rem;color:var(--muted);line-height:1.6;margin-top:8px}
.hint code{
  background:rgba(147,51,234,.18);padding:2px 6px;border-radius:5px;
  color:#e9d5ff;font-size:.73rem;border:1px solid rgba(168,85,247,.2);
}
.dot{width:8px;height:8px;border-radius:50%;display:inline-block;margin-right:7px}
.dot.live{background:#34d399;box-shadow:0 0 0 0 rgba(52,211,153,.7);animation:pulse 1.8s infinite}
.dot.idle{background:var(--dim)}
@keyframes pulse{
  0%{box-shadow:0 0 0 0 rgba(52,211,153,.65)}
  70%{box-shadow:0 0 0 11px rgba(52,211,153,0)}
  100%{box-shadow:0 0 0 0 rgba(52,211,153,0)}
}
table{width:100%;border-collapse:collapse;font-size:.84rem}
th{
  text-align:left;font-size:.68rem;text-transform:uppercase;letter-spacing:.09em;
  color:var(--muted);padding:10px 12px;border-bottom:1px solid rgba(168,85,247,.16);
}
td{padding:11px 12px;border-bottom:1px solid rgba(168,85,247,.08);color:var(--txt)}
tr:last-child td{border-bottom:0}
"""


def render(body: str, title: str = "flockone"):
    return render_template_string(
        f"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<style>{CSS}</style>
</head><body>
<div class="bg"><div class="blob b1"></div><div class="blob b2"></div><div class="blob b3"></div></div>
<div class="grain"></div>
{body}
</body></html>"""
    )


# --------------------------------------------------------------------------
# REUSABLE HTML FRAGMENTS
# --------------------------------------------------------------------------
NAV_PUBLIC = """
<nav class="nav">
  <a class="brand-lockup" href="/login">
    <div class="brand-mark">F</div>
    <div>
      <div class="brand">flockone</div>
    </div>
  </a>
  <div class="nav-links">
    <a class="nav-a {{ 'active' if page == 'auth' else '' }}" href="/login">Sign in / Create</a>
    <a class="nav-a {{ 'active' if page == 'guide' else '' }}" href="/guide">Cookie Guide</a>
  </div>
</nav>
"""

NAV_APP = """
<nav class="nav">
  <a class="brand-lockup" href="/dashboard">
    <div class="brand-mark">F</div>
    <div>
      <div class="brand">flockone</div>
    </div>
  </a>
  <div class="nav-links">
    <a class="nav-a {{ 'active' if page == 'dashboard' else '' }}" href="/dashboard">Dashboard</a>
    <a class="nav-a {{ 'active' if page == 'pool' else '' }}" href="/pool">Pool &amp; Activity</a>
    <a class="nav-a {{ 'active' if page == 'guide' else '' }}" href="/guide">Cookie Guide</a>
    <a class="nav-a" href="/logout">Sign out</a>
  </div>
</nav>
"""

NAV_DYNAMIC = """
{% if logged_in %}
""" + NAV_APP + """
{% else %}
""" + NAV_PUBLIC + """
{% endif %}
"""

COOKIE_GUIDE_BLOCK = """
<div class="glass guide-card">
  <div class="row" style="justify-content:space-between;align-items:center">
    <div>
      <h3 style="font-size:1.05rem">How to get your X cookies</h3>
      <div class="sub">Mises Browser supports downloading and opening extensions on mobile — follow these steps to export your cookies for flockone.</div>
    </div>
    <span class="pill p-idle">Setup Guide</span>
  </div>

  <div class="steps">
    <div class="step">
      <div class="step-num">1</div>
      <div class="step-body">
        <div class="step-title">Download Mises Browser</div>
        <div class="step-desc">Install Mises Browser — it supports downloading and opening browser extensions.</div>
        <a class="step-link" href="{{ mises_play_url }}" target="_blank" rel="noopener noreferrer">
          Google Play Store ({{ mises_play_url }})
        </a>
        <a class="step-link" href="{{ mises_appstore_url }}" target="_blank" rel="noopener noreferrer">
          App Store ({{ mises_appstore_url }})
        </a>
      </div>
    </div>

    <div class="step">
      <div class="step-num">2</div>
      <div class="step-body">
        <div class="step-title">Download &amp; open the Cookies Getter extension in Mises Browser</div>
        <div class="step-desc">Open this extension page inside Mises Browser and add/open the extension:</div>
        <a class="step-link" href="{{ ext_url }}" target="_blank" rel="noopener noreferrer">
          Cookies Getter Extension ({{ ext_url }})
        </a>
      </div>
    </div>

    <div class="step">
      <div class="step-num">3</div>
      <div class="step-body">
        <div class="step-title">Log in to X and export your cookies</div>
        <div class="step-desc">
          Log in to X in Mises Browser, then open the Cookies Getter extension to export your cookies and paste them into flockone.
        </div>
      </div>
    </div>
  </div>
</div>
"""


# --------------------------------------------------------------------------
# PAGES
# --------------------------------------------------------------------------
AUTH_HTML = """
<div class="wrap">
  """ + NAV_PUBLIC + """

  <div class="glass auth">
    <div style="margin-bottom:20px">
      <div class="brand" style="font-size:1.5rem">flockone</div>
      <div class="sub">Follow-exchange network for X · Dark obsidian &amp; purple edition</div>
    </div>

    {% with msgs = get_flashed_messages(with_categories=true) %}
      {% for cat, m in msgs %}
        <div class="flash {{ 'ok' if cat == 'ok' else '' }}">{{ m }}</div>
      {% endfor %}
    {% endwith %}

    <div class="tabs">
      <button id="tabLogin" class="active" onclick="tab('login')">Sign in</button>
      <button id="tabReg" onclick="tab('reg')">Create account</button>
    </div>

    <form id="formLogin" method="post" action="/login">
      <label>Username</label>
      <input name="username" required autocomplete="username" placeholder="your username">
      <label>Password</label>
      <input name="password" type="password" required autocomplete="current-password" placeholder="••••••••">
      <div style="height:20px"></div>
      <button class="btn btn-primary btn-block" type="submit">Sign in to flockone</button>
    </form>

    <form id="formReg" method="post" action="/register" style="display:none">
      <label>Username</label>
      <input name="username" required autocomplete="username" placeholder="pick a username">
      <label>Password</label>
      <input name="password" type="password" required minlength="8" placeholder="min 8 characters">

      <label>X cookies</label>
      <textarea name="cookies" required
        placeholder="auth_token=xxxx; ct0=yyyy; twid=u%3D123&#10;or paste the JSON array from Cookies Getter"></textarea>
      <div class="hint">
        Paste the full cookie string or JSON export from Cookies Getter. Must include
        <code>auth_token</code>, <code>ct0</code>, and <code>twid</code>.
        Need help? Check the <a href="/guide" style="color:#d8b4fe">Cookie Guide</a>.<br><br>
        <strong style="color:#fca5a5">By registering, you agree that your
        cookies will be pooled and used to follow other members.</strong>
        In return, other members' cookies follow <em>you</em> when you click Start.
        Cookies are encrypted at rest. Never share them elsewhere.
      </div>

      <div style="height:20px"></div>
      <button class="btn btn-primary btn-block" type="submit">Join flockone pool</button>
    </form>
  </div>

  <div style="max-width:500px;margin:18px auto 0">
    """ + COOKIE_GUIDE_BLOCK + """
  </div>

  <div style="text-align:center;margin-top:16px;color:var(--dim);font-size:.74rem">
    flockone · Automated activity breaks X's ToS. Use only with accounts you control.
  </div>
</div>
<script>
function tab(which){
  const isLogin = which === 'login';
  document.getElementById('formLogin').style.display = isLogin ? 'block' : 'none';
  document.getElementById('formReg').style.display   = isLogin ? 'none' : 'block';
  document.getElementById('tabLogin').classList.toggle('active', isLogin);
  document.getElementById('tabReg').classList.toggle('active', !isLogin);
}
if (window.location.hash === '#register') tab('reg');
</script>
"""


GUIDE_HTML = """
<div class="wrap">
  """ + NAV_DYNAMIC + """

  <div class="glass" style="padding:26px;margin-bottom:18px">
    <h2 style="font-size:1.35rem">flockone Cookie Setup Guide</h2>
    <div class="sub">
      Follow these exact steps using Mises Browser to get your X session cookies and connect your account to flockone.
    </div>
  </div>

  """ + COOKIE_GUIDE_BLOCK + """

  <div class="glass" style="padding:24px">
    <h3 style="font-size:1rem">What happens after you paste your cookies?</h3>
    <div class="sub" style="margin-top:8px">
      1. flockone verifies your X account session and encrypts your cookies at rest.<br>
      2. Your account joins the shared follow-exchange pool (up to 40 follows/hour per donor).<br>
      3. Whenever you click <strong>Start</strong> on your Dashboard, pool members follow you at up to 40/hour (~1 every 90s).
    </div>
    <div style="height:16px"></div>
    <div class="row">
      {% if logged_in %}
        <a class="btn btn-primary" href="/dashboard">Go to Dashboard</a>
      {% else %}
        <a class="btn btn-primary" href="/login#register">Create flockone Account</a>
      {% endif %}
    </div>
  </div>
</div>
"""


DASH_HTML = """
<div class="wrap">
  """ + NAV_APP + """

  <div class="glass" style="padding:20px 24px;margin-bottom:18px">
    <div class="row" style="justify-content:space-between;align-items:center">
      <div class="who">
        <div class="avatar">{{ initial }}</div>
        <div>
          <div style="font-weight:700;font-size:1.02rem">@{{ x_user }} <span class="sub" style="display:inline;font-weight:500">({{ username }})</span></div>
          <div class="sub" style="margin:2px 0 0">
            <span class="dot {{ 'live' if running else 'idle' }}"></span>
            <span id="sStatusText">{{ 'Receiving followers · Engine active' if running else 'Engine stopped' }}</span>
          </div>
        </div>
      </div>
      <div class="row">
        <a class="btn btn-ghost btn-sm" href="/pool">Pool stats</a>
        <a class="btn btn-ghost btn-sm" href="/guide">Cookie guide</a>
      </div>
    </div>
  </div>

  {% if last_error %}
  <div class="flash">{{ last_error }}</div>
  {% endif %}

  <div class="grid-3">
    <div class="glass stat">
      <div class="k">Followers this hour</div>
      <div class="v" id="sDone">{{ hour_count }}<small>/40</small></div>
      <div class="bar"><i id="sBar" style="width:{{ (hour_count / 40 * 100) | round(0) }}%"></i></div>
    </div>
    <div class="glass stat">
      <div class="k">Total received</div>
      <div class="v" id="sTotal">{{ total_received }}</div>
      <div class="sub" id="sWaiting">{{ waiting }} donors haven't followed you yet</div>
    </div>
    <div class="glass stat">
      <div class="k">Your donated follows</div>
      <div class="v" id="sDonated">{{ donated }}</div>
      <div class="sub">active pool donors: <span id="sPool">{{ pool_size }}</span></div>
    </div>
  </div>

  <div style="height:18px"></div>

  <div class="glass" style="padding:26px">
    <div class="row" style="justify-content:space-between;align-items:center">
      <div>
        <h3 style="font-size:1.06rem">flockone Growth Engine</h3>
        <div class="sub">
          Other members' cookies follow @{{ x_user }} · max 40/hour · ~1 every 90s · no unfollow loops
        </div>
      </div>
      <div class="row">
        <button class="btn btn-primary" id="btnStart" onclick="startEngine()"
                {{ 'disabled' if running else '' }}>Start</button>
        <button class="btn btn-danger" id="btnStop" onclick="stopEngine()"
                {{ '' if running else 'disabled' }}>Stop</button>
      </div>
    </div>
    <div class="sub" id="sNext" style="margin-top:12px">
      {% if waiting == 0 %}
        No donors available yet — invite more people to join flockone.
      {% else %}
        {{ waiting }} donors ready to follow you.
      {% endif %}
    </div>
  </div>

  <div style="height:18px"></div>

  <div class="grid-2">
    <div class="glass" style="padding:24px">
      <h3 style="font-size:1.04rem;margin-bottom:4px">Recent followers</h3>
      <div class="sub" style="margin-bottom:12px">Latest pool members who followed your account.</div>
      <div class="tlist" id="followers">
        {% for f in recent %}
          <div class="trow">
            <span class="nm">@{{ f['x_username'] or 'unknown' }}</span>
            <span class="when">{{ f['updated_at'][:16].replace('T',' ') }}</span>
          </div>
        {% else %}
          <div style="color:var(--dim);font-size:.85rem;padding:14px 0">
            Nobody has followed you yet. Click Start to begin.
          </div>
        {% endfor %}
      </div>
    </div>

    <div class="glass" style="padding:24px">
      <h3 style="font-size:1.04rem;margin-bottom:4px">Update your X cookies</h3>
      <div class="sub">Paste a fresh cookie export from Mises + Cookies Getter if your session expired.</div>
      <div style="height:12px"></div>
      <textarea id="cookiesBox" placeholder="auth_token=xxxx; ct0=yyyy; twid=u%3D123&#10;or the JSON array export"></textarea>
      <div style="height:12px"></div>
      <div class="row" style="align-items:center;justify-content:space-between">
        <button class="btn btn-primary" onclick="updateCookies()">Update cookies</button>
        <a href="/guide" style="font-size:.8rem;color:#d8b4fe;text-decoration:none">Need cookie help?</a>
      </div>
    </div>
  </div>

  <div style="height:18px"></div>

  """ + COOKIE_GUIDE_BLOCK + """
</div>

<script>
const $ = id => document.getElementById(id);

async function post(url, body){
  const r = await fetch(url, {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body: JSON.stringify(body || {})
  });
  return r.json();
}

async function startEngine(){ await post('/api/start'); refresh(); }
async function stopEngine(){ await post('/api/stop'); refresh(); }

async function updateCookies(){
  const raw = $('cookiesBox').value;
  if(!raw.trim()) return;
  const res = await post('/api/update-cookies', {cookies: raw});
  if(res.ok){
    $('cookiesBox').value = '';
    alert('Cookies updated for @' + res.x_username);
    refresh();
  } else {
    alert('Failed: ' + (res.error || 'unknown error'));
  }
}

function esc(s){
  return String(s).replace(/[&<>"']/g, c => (
    {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]
  ));
}

async function refresh(){
  let d;
  try { d = await (await fetch('/api/status')).json(); } catch(e){ return; }

  $('sDone').innerHTML  = d.hour_count + '<small>/40</small>';
  $('sTotal').textContent = d.total_received;
  $('sWaiting').textContent = d.waiting + " donors haven't followed you yet";
  $('sDonated').textContent = d.donated;
  $('sPool').textContent = d.pool_size;
  $('sBar').style.width = Math.min(100, d.hour_count / 40 * 100) + '%';

  $('btnStart').disabled = d.running;
  $('btnStop').disabled  = !d.running;
  $('sStatusText').textContent = d.running ? 'Receiving followers · Engine active' : 'Engine stopped';

  if(d.waiting === 0){
    $('sNext').textContent = 'No donors available yet — invite more people to join flockone.';
  } else if(d.running){
    if(d.next_in !== null && d.next_in > 0){
      $('sNext').textContent = 'Next follow from pool in ' + d.next_in + 's · ' +
                               d.waiting + ' donors waiting';
    } else {
      $('sNext').textContent = 'Ready to follow · ' + d.waiting + ' donors waiting';
    }
  } else {
    $('sNext').textContent = d.waiting + ' donors ready — click Start.';
  }

  const box = $('followers');
  if(d.recent && d.recent.length){
    box.innerHTML = d.recent.map(f =>
      `<div class="trow"><span class="nm">@${esc(f.handle)}</span>
       <span class="when">${esc(f.when)}</span></div>`
    ).join('');
  } else {
    box.innerHTML = '<div style="color:var(--dim);font-size:.85rem;padding:14px 0">' +
                    'Nobody has followed you yet. Click Start to begin.</div>';
  }
}

setInterval(refresh, 3000);
refresh();
</script>
"""


POOL_HTML = """
<div class="wrap">
  """ + NAV_APP + """

  <div class="grid-3" style="margin-bottom:18px">
    <div class="glass stat">
      <div class="k">Total pool members</div>
      <div class="v">{{ total_users }}</div>
      <div class="sub">registered accounts in flockone</div>
    </div>
    <div class="glass stat">
      <div class="k">Active engines</div>
      <div class="v">{{ active_engines }}</div>
      <div class="sub">currently receiving pool follows</div>
    </div>
    <div class="glass stat">
      <div class="k">Completed pool follows</div>
      <div class="v">{{ total_follows }}</div>
      <div class="sub">successful follows across network</div>
    </div>
  </div>

  <div class="glass" style="padding:24px">
    <h3 style="font-size:1.05rem;margin-bottom:4px">Network Pool Members</h3>
    <div class="sub" style="margin-bottom:14px">Live status of accounts contributing to flockone.</div>
    <div style="overflow-x:auto">
      <table>
        <thead>
          <tr>
            <th>X Handle</th>
            <th>Engine</th>
            <th>Donated</th>
            <th>Received</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          {% for m in members %}
          <tr>
            <td style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace">@{{ m.x_username or 'unknown' }}</td>
            <td>
              {% if m.running %}
                <span class="pill p-live">Running</span>
              {% else %}
                <span class="pill p-idle">Idle</span>
              {% endif %}
            </td>
            <td>{{ m.donated }}</td>
            <td>{{ m.received }}</td>
            <td>
              {% if m.last_error %}
                <span class="pill p-err">{{ m.last_error[:36] }}</span>
              {% elif m.cooldown_active %}
                <span class="pill p-warn">Cooldown</span>
              {% else %}
                <span class="pill p-live">Ready</span>
              {% endif %}
            </td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    </div>
  </div>
</div>
"""


# --------------------------------------------------------------------------
# ROUTES
# --------------------------------------------------------------------------
@app.route("/")
def index():
    if "uid" not in session:
        return redirect(url_for("login_page"))
    return redirect(url_for("dashboard"))


@app.route("/guide")
def guide_page():
    logged_in = "uid" in session
    return render(
        render_template_string(
            GUIDE_HTML,
            page="guide",
            logged_in=logged_in,
            mises_play_url=MISES_PLAY_URL,
            mises_appstore_url=MISES_APPSTORE_URL,
            ext_url=COOKIES_EXT_URL,
        ),
        "Cookie Guide · flockone",
    )


@app.route("/login")
def login_page():
    if "uid" in session:
        return redirect(url_for("dashboard"))
    return render(
        render_template_string(
            AUTH_HTML,
            page="auth",
            mises_play_url=MISES_PLAY_URL,
            mises_appstore_url=MISES_APPSTORE_URL,
            ext_url=COOKIES_EXT_URL,
        ),
        "Sign in · flockone",
    )


@app.route("/register", methods=["POST"])
def register():
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    raw = request.form.get("cookies") or ""

    if not re.match(r"^[a-zA-Z0-9_]{3,24}$", username):
        flash("Username must be 3–24 chars, letters/digits/underscore.", "err")
        return redirect(url_for("login_page"))
    if len(password) < 8:
        flash("Password must be at least 8 characters.", "err")
        return redirect(url_for("login_page"))

    cookies = parse_cookies(raw)
    if not cookies_valid_shape(cookies):
        flash("Cookies must include auth_token and ct0.", "err")
        return redirect(url_for("login_page"))

    ok, x_user, x_id, msg = x_verify(cookies)
    if not ok:
        flash(f"Cookie check failed: {msg}", "err")
        return redirect(url_for("login_page"))

    enc = FERNET.encrypt(json.dumps(cookies).encode())

    c = db()
    try:
        c.execute(
            "INSERT INTO users (username,pw_hash,cookies_enc,x_username,x_user_id,created_at)"
            " VALUES (?,?,?,?,?,?)",
            (username, generate_password_hash(password), enc, x_user, x_id, now_iso()),
        )
        c.commit()
        uid = c.execute("SELECT id FROM users WHERE username=?",
                        (username,)).fetchone()["id"]
    except psycopg.errors.UniqueViolation:
        c.close()
        flash("That username is already taken.", "err")
        return redirect(url_for("login_page"))
    c.close()

    session.clear()
    session["uid"] = uid
    return redirect(url_for("dashboard"))


@app.route("/login", methods=["POST"])
def do_login():
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""

    c = db()
    row = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    c.close()

    if not row or not check_password_hash(row["pw_hash"], password):
        flash("Invalid username or password.", "err")
        return redirect(url_for("login_page"))

    session.clear()
    session["uid"] = row["id"]
    return redirect(url_for("dashboard"))


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login_page"))


@app.route("/dashboard")
def dashboard():
    if "uid" not in session:
        return redirect(url_for("login_page"))

    c = db()
    u = c.execute("SELECT * FROM users WHERE id=?", (session["uid"],)).fetchone()
    c.close()
    if not u:
        session.clear()
        return redirect(url_for("login_page"))

    x_user = u["x_username"] or "unknown"

    return render(
        render_template_string(
            DASH_HTML,
            page="dashboard",
            username=u["username"],
            initial=(x_user[0] or "?").upper(),
            x_user=x_user,
            running=bool(u["running"]),
            hour_count=followers_received_hour(u["id"]),
            total_received=followers_received_total(u["id"]),
            waiting=waiting_donors_count(u["id"]),
            donated=follows_donated_total(u["id"]),
            pool_size=pool_size(exclude_uid=u["id"]),
            recent=recent_followers_for(u["id"]),
            last_error=u["last_error"],
            mises_play_url=MISES_PLAY_URL,
            mises_appstore_url=MISES_APPSTORE_URL,
            ext_url=COOKIES_EXT_URL,
        ),
        "Dashboard · flockone",
    )


@app.route("/pool")
def pool_page():
    if "uid" not in session:
        return redirect(url_for("login_page"))

    now = now_iso()
    c = db()
    rows = c.execute("SELECT * FROM users ORDER BY id ASC").fetchall()
    total_follows = c.execute(
        "SELECT COUNT(*) AS cnt FROM pool_follows WHERE status='ok'"
    ).fetchone()["cnt"]
    c.close()

    members = []
    active_engines = 0
    for r in rows:
        if r["running"]:
            active_engines += 1
        cd = bool(r["cooldown_until"] and r["cooldown_until"] > now)
        members.append({
            "x_username": r["x_username"],
            "running": bool(r["running"]),
            "donated": follows_donated_total(r["id"]),
            "received": followers_received_total(r["id"]),
            "last_error": r["last_error"],
            "cooldown_active": cd,
        })

    return render(
        render_template_string(
            POOL_HTML,
            page="pool",
            total_users=len(rows),
            active_engines=active_engines,
            total_follows=total_follows,
            members=members,
        ),
        "Pool & Activity · flockone",
    )


# ------------------------------ JSON API ----------------------------------
@app.route("/api/tick", methods=["GET", "POST"])
def api_tick():
    if CRON_SECRET:
        auth = request.headers.get("Authorization", "")
        token = auth.removeprefix("Bearer ").strip() or (request.args.get("secret") or "").strip()
        if token != CRON_SECRET:
            return jsonify({"error": "unauthorized"}), 401
    ran = run_worker_tick(blocking=True)
    return jsonify({"ok": True, "ran": ran})


@app.route("/api/status")
def api_status():
    if "uid" not in session:
        return jsonify({"error": "auth"}), 401

    if os.environ.get("VERCEL"):
        run_worker_tick(blocking=True)

    c = db()
    u = c.execute("SELECT * FROM users WHERE id=?", (session["uid"],)).fetchone()
    c.close()
    if not u:
        return jsonify({"error": "auth"}), 401

    next_in = None
    last = last_follow_ts_for_recipient(u["id"])
    if last:
        elapsed = (datetime.utcnow() - last).total_seconds()
        next_in = max(0, int(MIN_GAP_SECONDS - elapsed))

    recent_rows = recent_followers_for(u["id"], limit=12)
    recent = []
    for r in recent_rows:
        try:
            dt = datetime.fromisoformat(r["updated_at"])
            delta = datetime.utcnow() - dt
            s = int(delta.total_seconds())
            when = f"{s}s ago" if s < 60 else \
                   f"{s//60}m ago" if s < 3600 else \
                   f"{s//3600}h ago"
        except Exception:
            when = ""
        recent.append({"handle": r["x_username"] or "unknown", "when": when})

    return jsonify({
        "running": bool(u["running"]),
        "hour_count": followers_received_hour(u["id"]),
        "total_received": followers_received_total(u["id"]),
        "waiting": waiting_donors_count(u["id"]),
        "donated": follows_donated_total(u["id"]),
        "pool_size": pool_size(exclude_uid=u["id"]),
        "next_in": next_in,
        "recent": recent,
    })


@app.route("/api/start", methods=["POST"])
def api_start():
    if "uid" not in session:
        return jsonify({"error": "auth"}), 401
    c = db()
    c.execute("UPDATE users SET running=1, last_error=NULL WHERE id=?",
              (session["uid"],))
    c.commit()
    c.close()
    if os.environ.get("VERCEL"):
        run_worker_tick(blocking=True)
    return jsonify({"ok": True})


@app.route("/api/stop", methods=["POST"])
def api_stop():
    if "uid" not in session:
        return jsonify({"error": "auth"}), 401
    c = db()
    c.execute("UPDATE users SET running=0 WHERE id=?", (session["uid"],))
    c.commit()
    c.close()
    return jsonify({"ok": True})


@app.route("/api/update-cookies", methods=["POST"])
def api_update_cookies():
    if "uid" not in session:
        return jsonify({"error": "auth"}), 401

    data = request.get_json(silent=True) or {}
    cookies = parse_cookies(data.get("cookies", ""))
    if not cookies_valid_shape(cookies):
        return jsonify({"ok": False, "error": "Missing auth_token or ct0"})

    ok, x_user, x_id, msg = x_verify(cookies)
    if not ok:
        return jsonify({"ok": False, "error": msg})

    enc = FERNET.encrypt(json.dumps(cookies).encode())
    c = db()
    c.execute(
        "UPDATE users SET cookies_enc=?, x_username=?, x_user_id=?, "
        "cooldown_until=NULL, last_error=NULL WHERE id=?",
        (enc, x_user, x_id, session["uid"]))
    c.execute("DELETE FROM pool_follows WHERE donor_user_id=? AND status='donor_dead'",
              (session["uid"],))
    c.commit()
    c.close()
    return jsonify({"ok": True, "x_username": x_user})


# --------------------------------------------------------------------------
if __name__ == "__main__":
    init_db()
    print("=" * 62)
    print("  flockone  ·  http://127.0.0.1:5000")
    print(f"  Per recipient: {FOLLOWS_PER_HOUR}/hr  ·  per donor: {DONOR_MAX_PER_HOUR}/hr")
    print("  Reminder: automated following violates X's ToS.")
    print("=" * 62)
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
