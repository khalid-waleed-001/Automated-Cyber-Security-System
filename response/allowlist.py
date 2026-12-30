PROTECTED_IPS = [
    "127.0.0.1",
    "localhost",
    "192.168.56.1",
]


def is_protected(ip):
    if not ip:
        return False
    return str(ip).strip() in PROTECTED_IPS