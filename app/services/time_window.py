import sqlite3
from datetime import datetime, timedelta

DB_NAME = "usip.db"


def get_recent_logs(seconds=60):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    time_threshold = datetime.now() - timedelta(seconds=seconds)

    cursor.execute("""
        SELECT ip, endpoint, timestamp
        FROM logs
        WHERE timestamp >= ?
    """, (time_threshold,))

    rows = cursor.fetchall()
    conn.close()

    return rows