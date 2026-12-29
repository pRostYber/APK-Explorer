import sqlite3 as sql
from pathlib import Path


"""Подключает базу данных к работе"""
def init_db(db_path: str | Path) -> None:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)

    with sql.connect(db_path) as con:
        con.execute("""
        CREATE TABLE IF NOT EXISTS apk(
            apk_hash TEXT PRIMARY KEY,
            cert_hash TEXT,
            file_size INTEGER,
            build_timestamp TEXT,
            package_name TEXT,
            app_name TEXT,
            version_code INTEGER,
            version_name TEXT,
            min_sdk INTEGER,
            target_sdk INTEGER,
            max_sdk INTEGER,
            architectures TEXT
        )""")


"""Заносит данные в базу данных"""
def insert_db(db_path: str | Path, apk_data: dict) -> None:
    with sql.connect(db_path) as con:
        query = """
            INSERT OR IGNORE INTO
            apk (
                apk_hash, cert_hash, file_size, build_timestamp,
                package_name, app_name, version_code, version_name,
                min_sdk, target_sdk, max_sdk, architectures
            )
            VALUES (
                :apk_hash, :cert_hash, :file_size, :build_timestamp,
                :package_name, :app_name, :version_code, :version_name,
                :min_sdk, :target_sdk, :max_sdk, :architectures
            )"""

        con.execute(query, apk_data)


# -----------------------------------------------
# Получение данных о APK
# -----------------------------------------------

"""Возвращает строку из базы по apk_hash"""
def get_apk_by_hash(db_path: str | Path, apk_hash: str) -> dict | None:
    with sql.connect(db_path) as con:
        con.row_factory = sql.Row
        cur = con.execute("""SELECT * FROM apk WHERE apk_hash = ?""", (apk_hash,))
        row = cur.fetchone()
        return dict(row) if row else None


"""Возвращает строку из базы по номеру объекта"""
def get_apk_by_index(db_path: str | Path, index: int) -> dict | None:
    if not index > 0:
        return None

    with sql.connect(db_path) as con:
        con.row_factory = sql.Row
        cur = con.execute("""SELECT * FROM apk ORDER BY apk_hash LIMIT 1 OFFSET ?""", (index - 1,))
        row = cur.fetchone()
        return dict(row) if row else None


"""Возвращает все строки из базы"""
def get_all_apk(db_path: str | Path, apk_keys: dict) -> list[dict]:
    keys = [key for key, value in apk_keys.items() if value]
    if not keys:
        return []
    keys = ", ".join(keys)

    with sql.connect(db_path) as con:
        con.row_factory = sql.Row
        cur = con.execute(f"SELECT {keys} FROM apk ORDER BY apk_hash ")
        return [dict(row) for row in cur.fetchall()]


# -----------------------------------------------
# Удаление APK
# -----------------------------------------------

"""Удаляет строку из базы по apk_hash"""
def delete_apk_by_hash(db_path: str | Path, apk_hash: str) -> bool:
    with sql.connect(db_path) as con:
        cur = con.execute("""DELETE FROM apk WHERE apk_hash = ?""", (apk_hash,))
        return cur.rowcount > 0


"""Удаляет строку из базы по номеру объекта"""
def delete_apk_by_index(db_path: str | Path, index: int) -> bool | None:
    apk_data = get_apk_by_index(db_path, index)
    if not apk_data:
        return False
    return delete_apk_by_hash(db_path, apk_data["apk_hash"])