"""論壇自己的登入憑證。

登入時 Google 只負責證明「這個人是誰」。證明完之後發一張論壇自己的憑證給瀏覽器，
之後每個請求都帶這張憑證，不再經過 Google。

- 憑證是一串隨機的字，後面接一段簽章，本身不帶任何資訊；它代表誰，要查 sessions 表才知道。
- 簽章是用只有後端知道的金鑰算出來的。隨便編的憑證算不出對的簽章，所以不用連資料庫就能擋掉
  （is_genuine）。簽章對了只代表「是這裡發的」，還能不能用一樣要查 sessions 表。
- 資料庫只存憑證的 SHA-256，不存原文：資料庫外洩時，別人拿不到能用的憑證。
- 有效期是「滑動」的：有在用就一直有效，連續好幾天完全沒用才失效。
- 這張憑證只回答「這是誰」。這個人現在能不能用論壇（審核過了沒、被停用了沒）是另一件事，
  每個請求都另外查 users 表（見 access.py），所以停用帳號馬上生效，不用等憑證過期。
"""

import hashlib
import hmac
import secrets

# 最後使用時間不用每個請求都寫一次，超過這麼久才更新。
TOUCH_INTERVAL_SECONDS = 60


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def load_key(conn) -> bytes:
    """簽憑證用的金鑰，服務啟動時讀一次。

    第一次啟動時自動產生，存在 session_key 表，之後都讀到同一把，所以服務重啟或換版之後，
    大家的登入都還在。它只用來認出「這張憑證是這裡發的」，能不能用由 sessions 表決定，
    光有它也登入不了，所以放在同一個資料庫就好，不用多一個要另外保管的設定。
    """
    conn.execute(
        "INSERT INTO session_key (key) VALUES (%s) ON CONFLICT DO NOTHING",
        (secrets.token_hex(32),),
    )
    return conn.execute("SELECT key FROM session_key").fetchone()["key"].encode("utf-8")


def _signature(random_part: str, key: bytes) -> str:
    return hmac.new(key, random_part.encode("utf-8"), hashlib.sha256).hexdigest()


def is_genuine(token: str, key: bytes) -> bool:
    """這張憑證是不是這裡發的。只算一次簽章，不連資料庫。

    回傳 True 不代表它還有效：可能已經登出、太久沒用，或被作廢了，要再用 resolve 查。
    """
    random_part, _, signature = token.partition(".")
    return hmac.compare_digest(signature.encode("utf-8"), _signature(random_part, key).encode("utf-8"))


def create(conn, email: str, key: bytes) -> str:
    """發一張新的憑證，回傳原文。原文只有這一次拿得到。"""
    random_part = secrets.token_urlsafe(32)
    token = f"{random_part}.{_signature(random_part, key)}"
    conn.execute(
        "INSERT INTO sessions (token_hash, email) VALUES (%s, %s)",
        (_hash(token), email),
    )
    return token


def resolve(conn, token: str, idle_days: int) -> str | None:
    """憑證有效就回傳它代表的 email，無效（查不到，或太久沒用）回傳 None。"""
    token_hash = _hash(token)
    row = conn.execute(
        """
        SELECT email,
               last_seen_at < now() - make_interval(secs => %s) AS needs_touch
        FROM sessions
        WHERE token_hash = %s
          AND last_seen_at > now() - make_interval(days => %s)
        """,
        (TOUCH_INTERVAL_SECONDS, token_hash, idle_days),
    ).fetchone()
    if row is None:
        return None
    if row["needs_touch"]:
        conn.execute(
            "UPDATE sessions SET last_seen_at = now() WHERE token_hash = %s",
            (token_hash,),
        )
    return row["email"]


def delete(conn, token: str) -> None:
    """登出：讓這張憑證失效。憑證本來就不存在也沒關係，結果一樣是「它不能用了」。"""
    conn.execute("DELETE FROM sessions WHERE token_hash = %s", (_hash(token),))


def delete_for_email(conn, email: str) -> int:
    """作廢一個帳號所有的憑證（等於讓他在每一台裝置上都登出），回傳作廢了幾張。"""
    return conn.execute("DELETE FROM sessions WHERE email = %s", (email,)).rowcount


def trim(conn, email: str, keep: int) -> None:
    """一個帳號只留最近用過的 keep 張憑證，其餘的作廢。登入時呼叫。

    一個人通常只有手機、電腦幾台裝置。不設上限的話，同一個帳號一直重複登入，
    可以把 sessions 表塞滿。
    """
    conn.execute(
        """
        DELETE FROM sessions
        WHERE email = %s
          AND token_hash NOT IN (
              SELECT token_hash FROM sessions
              WHERE email = %s
              ORDER BY last_seen_at DESC, created_at DESC
              LIMIT %s
          )
        """,
        (email, email, keep),
    )


def delete_idle(conn, idle_days: int) -> None:
    """清掉太久沒用的憑證。有人登入時順手做，不另外開排程。"""
    conn.execute(
        "DELETE FROM sessions WHERE last_seen_at <= now() - make_interval(days => %s)",
        (idle_days,),
    )
