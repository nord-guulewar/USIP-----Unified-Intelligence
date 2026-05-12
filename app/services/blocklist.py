BLOCKED_IPS = set()

def block_ip(ip):
    BLOCKED_IPS.add(ip)
    print(f"🚫 BLOCKED IP: {ip}")


def is_blocked(ip):
    return ip in BLOCKED_IPS