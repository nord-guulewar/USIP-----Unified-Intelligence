import sqlite3
from collections import Counter

DB_NAME = "usip.db"

def detect_anomalies():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("SELECT ip FROM logs")
    rows = cursor.fetchall()

    conn.close()

    ips = [r[0] for r in rows]
    counts = Counter(ips)

    suspicious = []

    for ip, count in counts.items():
        if count > 5:  # threshold
            suspicious.append({
                "ip": ip,
                "requests": count,
                "reason": "High request frequency"
            })

    return suspicious