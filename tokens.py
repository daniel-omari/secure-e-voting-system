# Access tokens for the admin and the five trustees. The server creates them on its first
# start, one file each, so they can be handed to different people.
import hmac
import os
import secrets

TOKEN_DIR = "tokens"


def _path(name: str) -> str:
    return os.path.join(TOKEN_DIR, f"{name}.token")


# Read the token for `name`, creating it if `create` is set. None if there isn't one.
def load_token(name: str, create: bool = False):
    if not os.path.exists(_path(name)):
        if not create:
            return None
        os.makedirs(TOKEN_DIR, exist_ok=True)
        fd = os.open(_path(name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # owner only
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_urlsafe(32))
    with open(_path(name)) as f:
        return f.read().strip()


# Check an "Authorization: Bearer ..." header against the expected token.
def header_matches(header, token: str) -> bool:
    return hmac.compare_digest((header or "").encode(), f"Bearer {token}".encode())
