"""
hash_password.py — Secure password hashing and verification using Argon2id.

Why Argon2id?
- Argon2id is the winner of the Password Hashing Competition (PHC, 2015).
- It is memory-hard (configurable memory cost), making GPU/ASIC attacks expensive.
- It automatically generates a cryptographically random salt per hash call,
  so two calls with the same plaintext always produce different digests.
- Unlike MD5 or SHA-1, it is intentionally slow (tunable time cost), 
  which drastically raises the cost of offline brute-force attacks.
"""

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError

# ---------------------------------------------------------------------------
# Argon2id configuration
# ---------------------------------------------------------------------------
# OWASP recommended minimums (2024):
#   time_cost   >= 1  (number of iterations)
#   memory_cost >= 64 MB  (64 * 1024 KiB)
#   parallelism >= 4 threads
# We use slightly higher defaults for a good security/performance balance.
_hasher = PasswordHasher(
    time_cost=2,        # 2 passes over memory
    memory_cost=65536,  # 64 MiB
    parallelism=2,      # 2 parallel threads
    hash_len=32,        # 256-bit output
    salt_len=16,        # 128-bit random salt (generated automatically)
    encoding="utf-8",
)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def hash_password(plain_text: str) -> str:
    """
    Hash *plain_text* with Argon2id and return the encoded hash string.

    The returned string embeds the algorithm identifier, version, parameters,
    the randomly-generated salt, and the hash — everything needed for future
    verification.  A new random salt is generated on every call, so two
    invocations with identical input will always produce distinct strings.

    Args:
        plain_text: The raw password supplied by the user at registration.

    Returns:
        An Argon2id hash string of the form:
        $argon2id$v=19$m=65536,t=2,p=2$<base64-salt>$<base64-hash>
    """
    return _hasher.hash(plain_text)


def verify_password(plain_text: str, stored_hash: str) -> bool:
    """
    Verify *plain_text* against *stored_hash* (an Argon2id encoded string).

    Returns True if the plaintext matches; False otherwise.
    Never raises — all Argon2 exceptions are caught and mapped to False.

    Args:
        plain_text:  The raw password supplied by the user at login.
        stored_hash: The Argon2id-encoded string retrieved from the database.

    Returns:
        True  — password is correct.
        False — password is wrong or the hash is invalid / corrupted.
    """
    try:
        _hasher.verify(stored_hash, plain_text)
        return True
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


# ---------------------------------------------------------------------------
# Demo — run directly to verify unique-salt behaviour
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    password = "SuperSecret@123"

    hash1 = hash_password(password)
    hash2 = hash_password(password)

    print("=== Argon2id Unique-Salt Demo ===\n")
    print(f"Input password : {password!r}\n")
    print(f"Hash 1:\n  {hash1}\n")
    print(f"Hash 2:\n  {hash2}\n")
    print(f"Hashes are different : {hash1 != hash2}")
    print(f"Hash 1 verifies OK   : {verify_password(password, hash1)}")
    print(f"Hash 2 verifies OK   : {verify_password(password, hash2)}")
    print(f"Wrong password check : {verify_password('wrongpassword', hash1)}")
