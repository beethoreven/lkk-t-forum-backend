"""每個帳號最近一天從這裡拿走了多少資料（download_usage 表），用來限制每個人能拿走的量。

記在資料庫，不記在記憶體：主機閒置一陣子就會休眠，醒來時記憶體是空的。記在那裡的話，
拿到上限之後等一下，又可以從頭再拿一次。
"""

DAY_SECONDS = 86400


def add(conn, email: str, size: int) -> None:
    """加上這一次拿走的位元組。上一次開始算已經超過一天的話，從這一次重新算。"""
    conn.execute(
        """
        INSERT INTO download_usage AS usage (email, bytes) VALUES (%(email)s, %(size)s)
        ON CONFLICT (email) DO UPDATE SET
            bytes = CASE WHEN usage.since > now() - make_interval(secs => %(day)s)
                         THEN usage.bytes ELSE 0 END + excluded.bytes,
            since = CASE WHEN usage.since > now() - make_interval(secs => %(day)s)
                         THEN usage.since ELSE now() END
        """,
        {"email": email, "size": size, "day": DAY_SECONDS},
    )


def used(conn, email: str) -> tuple[int, int]:
    """這個帳號這一天已經拿走多少位元組，以及幾秒之後會重新計算。"""
    row = conn.execute(
        """
        SELECT bytes, ceil(extract(epoch FROM since - now()) + %(day)s)::int AS seconds_left
        FROM download_usage
        WHERE email = %(email)s AND since > now() - make_interval(secs => %(day)s)
        """,
        {"email": email, "day": DAY_SECONDS},
    ).fetchone()
    return (row["bytes"], row["seconds_left"]) if row else (0, DAY_SECONDS)
