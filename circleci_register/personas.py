"""Persona / credential generation helpers."""

import random
import string


def generate_password(length: int = 16) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    # guarantee at least one of each class
    parts = [
        random.choice(string.ascii_uppercase),
        random.choice(string.ascii_lowercase),
        random.choice(string.digits),
        random.choice("!@#$%^&*"),
    ]
    parts += [random.choice(alphabet) for _ in range(length - len(parts))]
    random.shuffle(parts)
    return "".join(parts)


def username_from_email(email: str) -> str:
    local = email.split("@", 1)[0]
    # keep only alphanumerics
    out = "".join(ch for ch in local if ch.isalnum())
    if not out:
        out = "user" + "".join(random.choice(string.digits) for _ in range(4))
    if len(out) < 3:
        out = out + "user"
    return out[:20]