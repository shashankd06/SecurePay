"""Generate local credentials once, preserving existing database access."""

import os
from secrets import token_hex

with open(".env", "x", opener=lambda path, flags: os.open(path, flags, 0o600)) as file:
    file.write(f"DB_PASSWORD={token_hex(32)}\nJWT_SECRET={token_hex(32)}\n")
