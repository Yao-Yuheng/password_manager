from __future__ import annotations

import base64
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from hashlib import pbkdf2_hmac


PBKDF2_ITERATIONS = 600_000
KEY_LEN = 32
SALT_LEN = 16
NONCE_LEN = 12


class InvalidMasterPasswordError(ValueError):
    """Raised when decrypting with an invalid master password."""


@dataclass(frozen=True)
class KdfConfig:
    salt: bytes
    iterations: int = PBKDF2_ITERATIONS


def new_kdf_config() -> KdfConfig:
    return KdfConfig(salt=os.urandom(SALT_LEN), iterations=PBKDF2_ITERATIONS)


def derive_key(master_password: str, kdf_config: KdfConfig) -> bytes:
    if not master_password:
        raise ValueError("Master password cannot be empty")

    return pbkdf2_hmac(
        "sha256",
        master_password.encode("utf-8"),
        kdf_config.salt,
        kdf_config.iterations,
        dklen=KEY_LEN,
    )


def encrypt_value(key: bytes, plaintext: str) -> str:
    aesgcm = AESGCM(key)
    nonce = os.urandom(NONCE_LEN)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), associated_data=None)
    payload = nonce + ciphertext
    return base64.b64encode(payload).decode("ascii")


def decrypt_value(key: bytes, encrypted_value: str) -> str:
    data = base64.b64decode(encrypted_value.encode("ascii"))
    nonce = data[:NONCE_LEN]
    ciphertext = data[NONCE_LEN:]
    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data=None)
    except InvalidTag as exc:
        raise InvalidMasterPasswordError("Master password is invalid") from exc

    return plaintext.decode("utf-8")
