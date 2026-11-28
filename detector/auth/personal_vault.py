"""
Zero-knowledge personal API key vault.

Each user has one random 256-bit data-encryption key (DEK). The browser wraps it with a
PBKDF2-derived passphrase key and, optionally, WebAuthn PRF-derived passkey keys; only those
wrapped copies, the KDF salt and DEK-encrypted API keys are stored. The raw DEK reaches the server
only inside an HttpOnly per-device cookie and is never persisted, so DB plus server env access is
not enough to decrypt personal keys.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings
from django.db import transaction

from ..core.runtime_config import (
    PERSONAL_SETTING_NAMES,
    RUNTIME_SETTINGS_BY_NAME,
    RuntimeConfigError,
    parse_setting_value,
)
from ..models import PersonalApiKey, PersonalVault

VAULT_COOKIE_NAME = "proxycheck_vault_key"
MIN_PBKDF2_ITERATIONS = 600_000
MAX_PBKDF2_ITERATIONS = 10_000_000
MAX_PASSKEYS = 10
_DEK_LENGTH = 32
_KEY_CHECK_PLAINTEXT = b"proxycheck-personal-vault-check-v1"
_COOKIE_PREFIX = "v1."
_B64_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")

LOCKED_REASON = "Personal vault locked on this device"
UNREADABLE_REASON = "Saved personal key could not be decrypted"


class VaultError(ValueError):
    """Raised for invalid vault requests; the message is safe to show to the owner."""


@dataclass
class PersonalCredentialContext:
    """Per-request personal credentials: decrypted keys plus saved keys that must fail closed."""

    keys: Dict[str, str] = field(default_factory=dict)
    blocked: Dict[str, str] = field(default_factory=dict)

    @property
    def setting_names(self) -> frozenset:
        return frozenset(self.keys) | frozenset(self.blocked)


def _b64decode(value: Any, *, name: str, min_len: int, max_len: int) -> bytes:
    if not isinstance(value, str) or not value or len(value) > 4096 or not _B64_RE.match(value):
        raise VaultError(f"{name} must be base64 encoded.")
    padded = value.replace("-", "+").replace("_", "/")
    padded += "=" * (-len(padded) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise VaultError(f"{name} must be base64 encoded.") from exc
    if not (min_len <= len(raw) <= max_len):
        raise VaultError(f"{name} has an invalid length.")
    return raw


def _b64encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def parse_dek(value: Any) -> bytes:
    return _b64decode(value, name="Vault key", min_len=_DEK_LENGTH, max_len=_DEK_LENGTH)


def _aead_encrypt(dek: bytes, plaintext: bytes, aad: bytes) -> str:
    nonce = os.urandom(12)
    return _b64encode(nonce + AESGCM(dek).encrypt(nonce, plaintext, aad))


def _aead_decrypt(dek: bytes, token: str, aad: bytes) -> bytes:
    blob = base64.b64decode(token, validate=True)
    if len(blob) < 29:
        raise ValueError("ciphertext too short")
    return AESGCM(dek).decrypt(blob[:12], blob[12:], aad)


def _check_aad(username: str) -> bytes:
    return f"vault-check\x00{username}".encode("utf-8")


def _key_aad(username: str, setting_name: str) -> bytes:
    return f"personal-key\x00{username}\x00{setting_name}".encode("utf-8")


def build_key_check(dek: bytes, username: str) -> str:
    return _aead_encrypt(dek, _KEY_CHECK_PLAINTEXT, _check_aad(username))


def verify_dek(vault: PersonalVault, dek: Optional[bytes]) -> bool:
    if not dek or len(dek) != _DEK_LENGTH:
        return False
    try:
        return _aead_decrypt(dek, vault.key_check, _check_aad(vault.username)) == _KEY_CHECK_PLAINTEXT
    except InvalidTag, ValueError, binascii.Error:
        return False


def encrypt_personal_key(dek: bytes, username: str, setting_name: str, plaintext: str) -> str:
    return _aead_encrypt(dek, plaintext.encode("utf-8"), _key_aad(username, setting_name))


def decrypt_personal_key(dek: bytes, username: str, setting_name: str, token: str) -> str:
    return _aead_decrypt(dek, token, _key_aad(username, setting_name)).decode("utf-8")


# --- cookie --------------------------------------------------------------------------------------


def read_cookie_dek(request: Any) -> Optional[bytes]:
    raw = getattr(request, "COOKIES", {}).get(VAULT_COOKIE_NAME, "")
    if not isinstance(raw, str) or not raw.startswith(_COOKIE_PREFIX):
        return None
    try:
        return parse_dek(raw[len(_COOKIE_PREFIX) :])
    except VaultError:
        return None


def set_dek_cookie(response: Any, dek: bytes) -> None:
    response.set_cookie(
        VAULT_COOKIE_NAME,
        _COOKIE_PREFIX + base64.urlsafe_b64encode(dek).decode("ascii"),
        max_age=int(getattr(settings, "SESSION_COOKIE_AGE", 1209600)),
        httponly=True,
        secure=not settings.DEBUG,
        samesite="Lax",
        path="/",
    )


def clear_dek_cookie(response: Any) -> None:
    response.delete_cookie(VAULT_COOKIE_NAME, path="/", samesite="Lax")


# --- DB operations (sync; call through sync_to_async) -------------------------------------------


def get_vault(username: str) -> Optional[PersonalVault]:
    return PersonalVault.objects.filter(username=username).first()


def _validate_wrapped(value: Any, name: str) -> str:
    raw = _b64decode(value, name=name, min_len=_DEK_LENGTH + 12 + 16, max_len=_DEK_LENGTH + 64)
    return _b64encode(raw)


def create_vault(username: str, payload: Mapping[str, Any]) -> bytes:
    salt = _b64decode(payload.get("salt"), name="Salt", min_len=16, max_len=64)
    iterations = payload.get("iterations")
    if (
        not isinstance(iterations, int)
        or isinstance(iterations, bool)
        or not MIN_PBKDF2_ITERATIONS <= iterations <= MAX_PBKDF2_ITERATIONS
    ):
        raise VaultError(f"Iterations must be between {MIN_PBKDF2_ITERATIONS} and {MAX_PBKDF2_ITERATIONS}.")
    wrapped = _validate_wrapped(payload.get("wrappedDek"), "Wrapped vault key")
    dek = parse_dek(payload.get("dek"))
    with transaction.atomic():
        if PersonalVault.objects.select_for_update().filter(username=username).exists():
            raise VaultError("A personal vault already exists. Unlock it or reset it first.")
        PersonalApiKey.objects.filter(username=username).delete()
        PersonalVault.objects.create(
            username=username,
            kdf_salt=_b64encode(salt),
            kdf_iterations=iterations,
            wrapped_dek=wrapped,
            passkeys=[],
            key_check=build_key_check(dek, username),
        )
    return dek


def require_unlocked(username: str, dek: Optional[bytes]) -> PersonalVault:
    vault = get_vault(username)
    if vault is None:
        raise VaultError("Create a personal vault first.")
    if not verify_dek(vault, dek):
        raise VaultError("Unlock your personal vault on this device first.")
    return vault


def unlock_vault(username: str, payload: Mapping[str, Any]) -> bytes:
    dek = parse_dek(payload.get("dek"))
    require_unlocked(username, dek)
    return dek


def reset_vault(username: str) -> None:
    with transaction.atomic():
        PersonalApiKey.objects.filter(username=username).delete()
        PersonalVault.objects.filter(username=username).delete()


def add_passkey(username: str, dek: Optional[bytes], payload: Mapping[str, Any]) -> None:
    vault = require_unlocked(username, dek)
    credential_id = payload.get("id")
    if not isinstance(credential_id, str) or not credential_id or len(credential_id) > 1024:
        raise VaultError("Passkey credential ID is invalid.")
    _b64decode(credential_id, name="Passkey credential ID", min_len=1, max_len=768)
    prf_salt = _b64decode(payload.get("prfSalt"), name="Passkey PRF salt", min_len=32, max_len=32)
    wrapped = _validate_wrapped(payload.get("wrappedDek"), "Passkey wrapped vault key")
    label = str(payload.get("label") or "Passkey").strip()[:64] or "Passkey"
    passkeys: List[Dict[str, Any]] = [pk for pk in (vault.passkeys or []) if pk.get("id") != credential_id]
    if len(passkeys) >= MAX_PASSKEYS:
        raise VaultError(f"At most {MAX_PASSKEYS} passkeys can be registered.")
    passkeys.append(
        {
            "id": credential_id,
            "label": label,
            "prfSalt": _b64encode(prf_salt),
            "wrappedDek": wrapped,
            "createdAt": datetime.now(timezone.utc).isoformat(),
        }
    )
    vault.passkeys = passkeys
    vault.save(update_fields=["passkeys", "updated_at"])


def remove_passkey(username: str, dek: Optional[bytes], credential_id: Any) -> None:
    vault = require_unlocked(username, dek)
    vault.passkeys = [pk for pk in (vault.passkeys or []) if pk.get("id") != credential_id]
    vault.save(update_fields=["passkeys", "updated_at"])


def save_personal_keys(username: str, dek: Optional[bytes], changes: Any) -> List[str]:
    require_unlocked(username, dek)
    if not isinstance(changes, Mapping) or not changes:
        raise VaultError("No keys were submitted.")
    prepared = []
    for name, raw in changes.items():
        if name not in PERSONAL_SETTING_NAMES:
            raise VaultError(f"Unknown personal key: {str(name)[:96]}")
        if raw is None:
            prepared.append((name, None))
            continue
        try:
            value = parse_setting_value(RUNTIME_SETTINGS_BY_NAME[name], raw)
        except RuntimeConfigError as exc:
            raise VaultError(str(exc)) from exc
        prepared.append((name, encrypt_personal_key(dek, username, name, value)))  # type: ignore[arg-type]
    with transaction.atomic():
        for name, ciphertext in prepared:
            if ciphertext is None:
                PersonalApiKey.objects.filter(username=username, setting_name=name).delete()
            else:
                PersonalApiKey.objects.update_or_create(
                    username=username, setting_name=name, defaults={"ciphertext": ciphertext}
                )
    return [name for name, _ in prepared]


def build_personal_payload(username: str, dek: Optional[bytes]) -> Dict[str, Any]:
    """Owner-only view: wrapped DEK copies for client-side unwrapping and which keys are saved (never values)."""
    vault = get_vault(username)
    saved = set(PersonalApiKey.objects.filter(username=username).values_list("setting_name", flat=True))
    keys = [
        {"name": name, "label": RUNTIME_SETTINGS_BY_NAME[name].label, "saved": name in saved}
        for name in PERSONAL_SETTING_NAMES
    ]
    if vault is None:
        return {"vaultExists": False, "unlocked": False, "keys": keys, "passkeys": []}
    return {
        "vaultExists": True,
        "unlocked": verify_dek(vault, dek),
        "kdf": {"salt": vault.kdf_salt, "iterations": vault.kdf_iterations, "wrappedDek": vault.wrapped_dek},
        "passkeys": [
            {
                "id": pk.get("id"),
                "label": pk.get("label"),
                "prfSalt": pk.get("prfSalt"),
                "wrappedDek": pk.get("wrappedDek"),
                "createdAt": pk.get("createdAt"),
            }
            for pk in (vault.passkeys or [])
        ],
        "keys": keys,
    }


def load_personal_context(username: str, dek: Optional[bytes]) -> Optional[PersonalCredentialContext]:
    """Decrypts the user's saved keys for one request; saved keys that cannot be used fail closed."""
    if not username:
        return None
    rows = list(PersonalApiKey.objects.filter(username=username, setting_name__in=PERSONAL_SETTING_NAMES))
    if not rows:
        return None
    ctx = PersonalCredentialContext()
    vault = get_vault(username)
    unlocked = vault is not None and verify_dek(vault, dek)
    for row in rows:
        if not unlocked or dek is None:
            ctx.blocked[row.setting_name] = LOCKED_REASON
            continue
        try:
            ctx.keys[row.setting_name] = decrypt_personal_key(dek, username, row.setting_name, row.ciphertext)
        except InvalidTag, ValueError, binascii.Error, UnicodeDecodeError:
            ctx.blocked[row.setting_name] = UNREADABLE_REASON
    return ctx
