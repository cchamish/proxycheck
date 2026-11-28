"""
Browser-editable global runtime configuration (audit sections 4-9).

Precedence for every catalogued setting: saved DB value > environment variable > code default.
Saved values are applied onto ``django.conf.settings`` by ``refresh_runtime_settings`` so existing
readers pick them up without restarts; sensitive values are AES-GCM encrypted at rest.
"""

from __future__ import annotations

import asyncio
import base64
import logging
import math
import os
import re
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from django.conf import settings

from ..provider_registry import PROVIDER_REGISTRY

logger = logging.getLogger(__name__)

SECTION_TITLES: Dict[int, str] = {
    4: "Provider API credentials",
    5: "Offline database credentials",
    6: "App rate limits",
    7: "Provider quota guards",
    8: "Cache, cooldown and DNS tuning",
    9: "Offline database paths and staleness",
}

KIND_SECRET = "secret"  # noqa: S105
KIND_INT = "int"
KIND_FLOAT = "float"
KIND_BOOL = "bool"
KIND_CSV = "csv"
KIND_TEXT = "text"
KIND_PATH = "path"

_MAX_TEXT_LENGTH = 4096
_CIPHERTEXT_PREFIX = "v1:"
_REFRESH_TTL_SECONDS = 5.0
_MISSING = object()


@dataclass(frozen=True)
class RuntimeSettingSpec:
    name: str
    section: int
    kind: str
    label: str
    default: Any
    minimum: Optional[float] = None
    personal: bool = False

    @property
    def is_secret(self) -> bool:
        return self.kind == KIND_SECRET


class RuntimeConfigError(ValueError):
    """Raised when a submitted runtime setting is unknown or invalid."""


class RuntimeSecretDecryptError(RuntimeError):
    """Raised when a saved encrypted value cannot be decrypted with the current key."""


def _build_catalog() -> Tuple[RuntimeSettingSpec, ...]:
    specs: List[RuntimeSettingSpec] = []
    for meta in PROVIDER_REGISTRY:
        if meta.credential_setting:
            specs.append(
                RuntimeSettingSpec(
                    meta.credential_setting, 4, KIND_SECRET, f"{meta.label} credential", "", personal=True
                )
            )
    specs += [
        RuntimeSettingSpec("MAXMIND_ACCOUNT_ID", 5, KIND_SECRET, "MaxMind account ID", ""),
        RuntimeSettingSpec("MAXMIND_LICENSE_KEY", 5, KIND_SECRET, "MaxMind licence key", ""),
    ]
    for name, default, label in (
        ("DETECT_USER_RPM_LIMIT", 120, "Single lookups per user per minute"),
        ("DETECT_GLOBAL_RPM_LIMIT", 600, "Single lookups globally per minute"),
        ("DETECT_BATCH_USER_RPM_LIMIT", 20, "Batch lookups per user per minute"),
        ("DETECT_BATCH_GLOBAL_RPM_LIMIT", 100, "Batch lookups globally per minute"),
        ("RANGEBLOCK_USER_RPM_LIMIT", 120, "Rangeblock queries per user per minute"),
        ("RANGEBLOCK_GLOBAL_RPM_LIMIT", 600, "Rangeblock queries globally per minute"),
        ("GADGET_TOKEN_USER_RPM_LIMIT", 15, "Gadget token issues per user per minute"),
        ("GADGET_TOKEN_GLOBAL_RPM_LIMIT", 240, "Gadget token issues globally per minute"),
        ("REFRESH_USER_RPM_LIMIT", 6, "Forced refreshes per user per minute"),
        ("REFRESH_USER_RPH_LIMIT", 60, "Forced refreshes per user per hour"),
        ("REFRESH_GLOBAL_RPM_LIMIT", 30, "Forced refreshes globally per minute"),
    ):
        specs.append(RuntimeSettingSpec(name, 6, KIND_INT, label, default, minimum=0))
    for meta in PROVIDER_REGISTRY:
        if meta.has_quota_env_vars:
            specs.append(
                RuntimeSettingSpec(
                    meta.rpm_setting, 7, KIND_INT, f"{meta.label} requests per minute", meta.default_rpm_limit, 0
                )
            )
            specs.append(
                RuntimeSettingSpec(
                    meta.daily_setting, 7, KIND_INT, f"{meta.label} requests per day", meta.default_daily_limit, 0
                )
            )
    specs += [
        RuntimeSettingSpec("PROVIDER_STATIC_CACHE_TTL_SECONDS", 8, KIND_INT, "Static provider cache TTL (s)", 86400, 1),
        RuntimeSettingSpec(
            "PROVIDER_DYNAMIC_CACHE_TTL_SECONDS", 8, KIND_INT, "Dynamic provider cache TTL (s)", 7200, 1
        ),
        RuntimeSettingSpec("GETIPINTEL_STABLE_CACHE_TTL_SECONDS", 8, KIND_INT, "GetIPIntel stable TTL (s)", 259200, 1),
        RuntimeSettingSpec("PROVIDER_COOLDOWN_DEFAULT_SECONDS", 8, KIND_INT, "Default provider cooldown (s)", 120, 1),
        RuntimeSettingSpec("PROVIDER_COOLDOWN_MIN_SECONDS", 8, KIND_INT, "Minimum provider cooldown (s)", 60, 1),
        RuntimeSettingSpec("PROVIDER_COOLDOWN_MAX_SECONDS", 8, KIND_INT, "Maximum provider cooldown (s)", 300, 1),
        RuntimeSettingSpec("DNS_QUERY_TIMEOUT_SECONDS", 8, KIND_FLOAT, "DNS attempt timeout (s)", 2.0, 0.001),
        RuntimeSettingSpec("DNS_QUERY_LIFETIME_SECONDS", 8, KIND_FLOAT, "DNS query lifetime (s)", 2.0, 0.001),
        RuntimeSettingSpec("ENABLE_L2_TOOLSDB_CACHE", 8, KIND_BOOL, "Enable L2 ToolsDB cache", True),
        RuntimeSettingSpec("CACHE_SWR_STALE_DAYS", 8, KIND_INT, "L2 stale-while-revalidate age (days)", 90, 1),
        RuntimeSettingSpec("RANGEBLOCK_REALTIME_WIKIS", 8, KIND_TEXT, "Realtime rangeblock wikis", "enwiki"),
    ]
    for name, label in (
        ("STOPFORUMSPAM_TOXIC_CIDR_PATH", "StopForumSpam toxic CIDR file"),
        ("STOPFORUMSPAM_LISTED_90_PATH", "StopForumSpam 90-day archive"),
        ("STOPFORUMSPAM_LISTED_1_PATH", "StopForumSpam 1-day archive"),
        ("STOPFORUMSPAM_SQLITE_PATH", "StopForumSpam SQLite index"),
        ("OPENASN_MMDB_PATH", "OpenASN MMDB file"),
        ("SHARED_CIDRS_BIN_PATH", "Shared CIDRs binary"),
        ("HOSTING_ASN_RULES_PATH", "Hosting ASN rules file"),
    ):
        specs.append(RuntimeSettingSpec(name, 9, KIND_PATH, label, ""))
    for name, default, label in (
        ("OFFLINE_DB_MAXMIND_STALE_SECONDS", 14 * 86400, "MaxMind staleness (s)"),
        ("OFFLINE_DB_SFS_TOXIC_STALE_SECONDS", 7 * 86400, "SFS toxic staleness (s)"),
        ("OFFLINE_DB_SFS_90_STALE_SECONDS", 2 * 86400, "SFS 90-day staleness (s)"),
        ("OFFLINE_DB_SFS_1_STALE_SECONDS", 6 * 3600, "SFS 1-day staleness (s)"),
        ("OFFLINE_DB_OPENASN_STALE_SECONDS", 14 * 86400, "OpenASN staleness (s)"),
        ("OFFLINE_DB_SHARED_CIDRS_STALE_SECONDS", 7 * 86400, "Shared CIDRs staleness (s)"),
        ("OFFLINE_DB_RULES_STALE_SECONDS", 90 * 86400, "Hosting ASN rules staleness (s)"),
    ):
        specs.append(RuntimeSettingSpec(name, 9, KIND_INT, label, default, minimum=1))
    specs += [
        RuntimeSettingSpec("HOSTING_ASNS", 9, KIND_CSV, "Extra hosting ASNs", ()),
        RuntimeSettingSpec("HOSTING_ORG_KEYWORDS", 9, KIND_CSV, "Extra hosting organisation keywords", ()),
    ]
    for meta in PROVIDER_REGISTRY:
        specs.append(
            RuntimeSettingSpec(meta.enabled_setting, 9 if meta.is_offline else 4, KIND_BOOL, f"Use {meta.label}", True)
        )
    return tuple(specs)


RUNTIME_SETTING_SPECS: Tuple[RuntimeSettingSpec, ...] = _build_catalog()
RUNTIME_SETTINGS_BY_NAME: Dict[str, RuntimeSettingSpec] = {spec.name: spec for spec in RUNTIME_SETTING_SPECS}
PERSONAL_SETTING_NAMES: Tuple[str, ...] = tuple(spec.name for spec in RUNTIME_SETTING_SPECS if spec.personal)


# --- value parsing -----------------------------------------------------------------------------


def _parse_text(spec: RuntimeSettingSpec, text: str) -> str:
    if not text:
        raise RuntimeConfigError(f"{spec.name} cannot be empty; clear it instead.")
    if any(ord(ch) < 32 for ch in text):
        raise RuntimeConfigError(f"{spec.name} contains control characters.")
    return text


def _parse_int(spec: RuntimeSettingSpec, text: str) -> int:
    if not re.fullmatch(r"\d{1,12}", text):
        raise RuntimeConfigError(f"{spec.name} must be a whole number.")
    value = int(text)
    if spec.minimum is not None and value < spec.minimum:
        raise RuntimeConfigError(f"{spec.name} must be at least {int(spec.minimum)}.")
    return value


def _parse_float(spec: RuntimeSettingSpec, text: str) -> float:
    try:
        value = float(text)
    except ValueError as exc:
        raise RuntimeConfigError(f"{spec.name} must be a number.") from exc
    if not math.isfinite(value) or (spec.minimum is not None and value < spec.minimum):
        raise RuntimeConfigError(f"{spec.name} must be a positive number.")
    return value


def _parse_bool(spec: RuntimeSettingSpec, text: str) -> bool:
    lowered = text.lower()
    if lowered in ("1", "true", "yes", "on"):
        return True
    if lowered in ("0", "false", "no", "off"):
        return False
    raise RuntimeConfigError(f"{spec.name} must be true or false.")


def _parse_csv(spec: RuntimeSettingSpec, text: str) -> Tuple[str, ...]:
    items = tuple(part.strip() for part in text.split(",") if part.strip())
    if any(any(ord(ch) < 32 for ch in item) for item in items):
        raise RuntimeConfigError(f"{spec.name} contains control characters.")
    return items


_PARSERS = {
    KIND_SECRET: _parse_text,
    KIND_TEXT: _parse_text,
    KIND_PATH: _parse_text,
    KIND_INT: _parse_int,
    KIND_FLOAT: _parse_float,
    KIND_BOOL: _parse_bool,
    KIND_CSV: _parse_csv,
}


def parse_setting_value(spec: RuntimeSettingSpec, raw: Any) -> Any:
    """Validates and converts a submitted or stored string into the typed setting value."""
    if isinstance(raw, bool):
        if spec.kind == KIND_BOOL:
            return raw
        raise RuntimeConfigError(f"{spec.name} must be a string.")
    if isinstance(raw, (int, float)) and spec.kind in (KIND_INT, KIND_FLOAT):
        raw = str(raw)
    if not isinstance(raw, str):
        raise RuntimeConfigError(f"{spec.name} must be a string.")
    text = raw.strip()
    if len(text) > _MAX_TEXT_LENGTH:
        raise RuntimeConfigError(f"{spec.name} is too long.")
    parser = _PARSERS.get(spec.kind)
    if parser is None:
        raise RuntimeConfigError(f"Unsupported setting kind for {spec.name}.")
    return parser(spec, text)


def serialise_setting_value(spec: RuntimeSettingSpec, value: Any) -> str:
    if spec.kind == KIND_BOOL:
        return "true" if value else "false"
    if spec.kind == KIND_CSV:
        return ",".join(value)
    return str(value)


# --- global secret encryption ------------------------------------------------------------------


def _global_key_material() -> bytes:
    configured = (
        os.environ.get("CONFIG_ENCRYPTION_KEY", "").strip()
        or str(getattr(settings, "CONFIG_ENCRYPTION_KEY", "") or "").strip()
    )
    material = configured or str(getattr(settings, "SECRET_KEY", "") or "")
    if not material:
        raise RuntimeSecretDecryptError("No encryption key material is configured.")
    return material.encode("utf-8")


def _global_aead() -> AESGCM:
    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"proxycheck-runtime-config-v1",
        info=b"global-runtime-settings",
    ).derive(_global_key_material())
    return AESGCM(key)


def encrypt_global_secret(name: str, plaintext: str) -> str:
    nonce = os.urandom(12)
    ciphertext = _global_aead().encrypt(nonce, plaintext.encode("utf-8"), name.encode("utf-8"))
    return _CIPHERTEXT_PREFIX + base64.b64encode(nonce + ciphertext).decode("ascii")


def decrypt_global_secret(name: str, token: str) -> str:
    if not isinstance(token, str) or not token.startswith(_CIPHERTEXT_PREFIX):
        raise RuntimeSecretDecryptError(f"{name} has an unrecognised ciphertext format.")
    try:
        blob = base64.b64decode(token[len(_CIPHERTEXT_PREFIX) :], validate=True)
        if len(blob) < 29:
            raise ValueError("ciphertext too short")
        plaintext = _global_aead().decrypt(blob[:12], blob[12:], name.encode("utf-8"))
        return plaintext.decode("utf-8")
    except (InvalidTag, ValueError, UnicodeDecodeError) as exc:
        raise RuntimeSecretDecryptError(f"{name} could not be decrypted with the current key.") from exc


# --- snapshot + settings patching --------------------------------------------------------------


@dataclass(frozen=True)
class _Snapshot:
    values: Mapping[str, Any]
    errors: Mapping[str, str]
    meta: Mapping[str, Mapping[str, str]]


_state_lock = threading.RLock()
_snapshot = _Snapshot(values={}, errors={}, meta={})
_loaded_at = 0.0
_originals: Dict[str, Any] = {}


def _load_rows_sync() -> List[Any]:
    from ..models import RuntimeSetting

    return list(RuntimeSetting.objects.all())


def _in_event_loop() -> bool:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


def _load_rows() -> List[Any]:
    return _load_rows_sync()


def _build_snapshot(rows: Iterable[Any]) -> _Snapshot:
    values: Dict[str, Any] = {}
    errors: Dict[str, str] = {}
    meta: Dict[str, Dict[str, str]] = {}
    for row in rows:
        spec = RUNTIME_SETTINGS_BY_NAME.get(row.name)
        if spec is None:
            continue
        meta[row.name] = {
            "updatedBy": row.updated_by or "",
            "updatedAt": row.updated_at.isoformat() if getattr(row, "updated_at", None) else "",
        }
        try:
            raw = decrypt_global_secret(row.name, row.value) if row.is_encrypted else row.value
            values[row.name] = parse_setting_value(spec, raw)
        except (RuntimeSecretDecryptError, RuntimeConfigError) as exc:
            errors[row.name] = str(exc)
            logger.error("Saved runtime setting %s is invalid: %s", row.name, type(exc).__name__)
    return _Snapshot(values=values, errors=errors, meta=meta)


def _apply_snapshot(new: _Snapshot) -> None:
    applied_now = set(new.values)
    for name in list(_originals):
        if name not in applied_now:
            original = _originals.pop(name)
            if original is _MISSING:
                if hasattr(settings._wrapped, name):
                    delattr(settings, name)
            else:
                setattr(settings, name, original)
    for name, value in new.values.items():
        spec = RUNTIME_SETTINGS_BY_NAME[name]
        if spec.is_secret:
            continue
        if name not in _originals:
            _originals[name] = getattr(settings, name, _MISSING)
        setattr(settings, name, value)


def refresh_runtime_settings(*, force: bool = False) -> None:
    """Reloads saved settings from the DB at most every few seconds; DB failures keep the last snapshot."""
    global _snapshot, _loaded_at
    now = time.monotonic()
    if not force and now - _loaded_at < _REFRESH_TTL_SECONDS:
        return
    if _in_event_loop():
        # ORM access is forbidden on the event loop; RuntimeConfigMiddleware refreshes before each request.
        return
    with _state_lock:
        if not force and time.monotonic() - _loaded_at < _REFRESH_TTL_SECONDS:
            return
        _loaded_at = time.monotonic()
        try:
            rows = _load_rows()
        except Exception as exc:  # noqa: BLE001
            logger.warning("Runtime settings refresh failed (%s); keeping previous values.", type(exc).__name__)
            return
        new_snapshot = _build_snapshot(rows)
        _apply_snapshot(new_snapshot)
        _snapshot = new_snapshot


def reset_runtime_settings_cache() -> None:
    """Restores patched settings and forgets the cached snapshot (used by tests and after writes)."""
    global _snapshot, _loaded_at
    with _state_lock:
        _apply_snapshot(_Snapshot(values={}, errors={}, meta={}))
        _snapshot = _Snapshot(values={}, errors={}, meta={})
        _loaded_at = 0.0


def get_snapshot() -> _Snapshot:
    refresh_runtime_settings()
    return _snapshot


@dataclass(frozen=True)
class ResolvedSetting:
    value: Any
    source: str
    error: Optional[str] = None


def resolve_setting(name: str) -> ResolvedSetting:
    """Resolves a catalogued setting: saved DB value (or its error) > env > Django setting/code default."""
    spec = RUNTIME_SETTINGS_BY_NAME.get(name)
    snap = get_snapshot()
    if name in snap.errors:
        return ResolvedSetting(None, "db", snap.errors[name])
    if name in snap.values:
        return ResolvedSetting(snap.values[name], "db")
    env_raw = os.environ.get(name)
    if env_raw is not None and env_raw.strip():
        if spec is None:
            return ResolvedSetting(env_raw.strip(), "env")
        try:
            return ResolvedSetting(parse_setting_value(spec, env_raw), "env")
        except RuntimeConfigError:
            pass
    current = getattr(settings, name, _MISSING)
    if current is not _MISSING and current not in ("", None):
        return ResolvedSetting(current, "settings")
    return ResolvedSetting(spec.default if spec else "", "default")


def is_source_enabled(provider_key: str) -> bool:
    """Admin on/off switch for one source; a saved value that cannot be read counts as off."""
    resolved = resolve_setting(f"{provider_key.upper()}_ENABLED")
    return resolved.error is None and bool(resolved.value)


def resolve_global_secret(name: str) -> ResolvedSetting:
    resolved = resolve_setting(name)
    if resolved.error is None and not isinstance(resolved.value, str):
        return ResolvedSetting(str(resolved.value or ""), resolved.source)
    return resolved


def get_saved_override(name: str) -> Tuple[bool, Any]:
    """Returns (is_saved, value) for a saved DB override; invalid saved values report (True, None)."""
    snap = get_snapshot()
    if name in snap.errors:
        return True, None
    if name in snap.values:
        return True, snap.values[name]
    return False, None


# --- admin read/write --------------------------------------------------------------------------


def _env_display(spec: RuntimeSettingSpec) -> Dict[str, Any]:
    env_raw = os.environ.get(spec.name)
    env_set = env_raw is not None and bool(env_raw.strip())
    payload: Dict[str, Any] = {"envSet": env_set}
    if not spec.is_secret:
        payload["envValue"] = env_raw.strip() if env_set and env_raw is not None else None
        payload["defaultValue"] = serialise_setting_value(spec, spec.default)
    return payload


def build_global_settings_payload() -> Dict[str, Any]:
    """Builds the admin view; secret values are never included, only whether they are saved/valid."""
    refresh_runtime_settings(force=True)
    snap = _snapshot
    sections: List[Dict[str, Any]] = []
    for section_id, title in SECTION_TITLES.items():
        items = []
        for spec in RUNTIME_SETTING_SPECS:
            if spec.section != section_id:
                continue
            saved = spec.name in snap.values or spec.name in snap.errors
            item: Dict[str, Any] = {
                "name": spec.name,
                "label": spec.label,
                "kind": spec.kind,
                "saved": saved,
                "error": snap.errors.get(spec.name),
                "source": "browser" if saved else ("env" if _env_display(spec)["envSet"] else "default"),
                **_env_display(spec),
                **dict(snap.meta.get(spec.name, {})),
            }
            if not spec.is_secret:
                item["value"] = (
                    serialise_setting_value(spec, snap.values[spec.name]) if spec.name in snap.values else None
                )
            if spec.minimum is not None:
                item["minimum"] = spec.minimum
            items.append(item)
        sections.append({"id": section_id, "title": title, "settings": items})
    return {"sections": sections}


def save_global_settings_sync(changes: Mapping[str, Any], *, username: str) -> List[str]:
    """Validates every change first, then upserts/deletes atomically. ``None`` clears a saved value."""
    from django.db import transaction

    from ..models import RuntimeSetting

    if not isinstance(changes, Mapping) or not changes:
        raise RuntimeConfigError("No settings were submitted.")
    prepared: List[Tuple[str, Optional[str], bool]] = []
    for name, raw in changes.items():
        spec = RUNTIME_SETTINGS_BY_NAME.get(name) if isinstance(name, str) else None
        if spec is None:
            raise RuntimeConfigError(f"Unknown setting: {str(name)[:96]}")
        if raw is None:
            prepared.append((name, None, False))
            continue
        value = parse_setting_value(spec, raw)
        text = serialise_setting_value(spec, value)
        if spec.is_secret:
            prepared.append((name, encrypt_global_secret(name, text), True))
        else:
            prepared.append((name, text, False))
    with transaction.atomic():
        for name, stored, encrypted in prepared:
            if stored is None:
                RuntimeSetting.objects.filter(name=name).delete()
            else:
                RuntimeSetting.objects.update_or_create(
                    name=name,
                    defaults={"value": stored, "is_encrypted": encrypted, "updated_by": username[:255]},
                )
    refresh_runtime_settings(force=True)
    return [name for name, _, _ in prepared]
