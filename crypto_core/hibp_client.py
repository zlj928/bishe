import hashlib
from typing import Optional

import requests


HIBP_API_URL = "https://api.pwnedpasswords.com/range/{}"


def check_password_pwned(password: str, timeout: float = 5.0) -> Optional[int]:
    """
    Check if the given password appears in HIBP password dumps.
    Returns count if pwned, 0 if not, None on network error.
    """
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    try:
        resp = requests.get(HIBP_API_URL.format(prefix), timeout=timeout)
        resp.raise_for_status()
    except Exception:
        return None

    for line in resp.text.splitlines():
        try:
            sfx, count = line.split(":")
        except ValueError:
            continue
        if sfx == suffix:
            try:
                return int(count)
            except ValueError:
                return None
    return 0

