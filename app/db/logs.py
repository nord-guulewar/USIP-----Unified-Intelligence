import sqlite3

DB_NAME = "usip.db"

def init_logs_table():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT,
    endpoint TEXT,
    status_code INTEGER,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
)
""")
    conn.commit()
    conn.close()


def insert_log(ip, endpoint, status_code):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
    INSERT INTO logs (ip, endpoint, status_code)
    VALUES (?, ?, ?)
    """, (ip, endpoint, status_code))

    conn.commit()
    conn.close()
