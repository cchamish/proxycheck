"""Per-request provider credential resolution: personal key > global browser value > env > default."""

from __future__ import annotations

import contextlib
from contextvars import ContextVar
from typing import Dict, FrozenSet, Iterator, Optional, Tuple

from ..provider_registry import PROVIDER_CREDENTIAL_SETTINGS
from .runtime_config import resolve_global_secret

_personal_context: ContextVar[Optional[object]] = ContextVar("proxycheck_personal_credentials", default=None)

_SETTING_TO_PROVIDER: Dict[str, str] = {setting: key for key, setting in PROVIDER_CREDENTIAL_SETTINGS.items()}

PERSONAL_LOCKED_STATUS = 401
SAVED_KEY_INVALID_STATUS = 422


def get_personal_context():
    return _personal_context.get()


@contextlib.contextmanager
def personal_credentials(ctx) -> Iterator[None]:
    token = _personal_context.set(ctx)
    try:
        yield
    finally:
        with contextlib.suppress(ValueError):
            _personal_context.reset(token)


def private_provider_keys() -> FrozenSet[str]:
    """Providers answered with a personal credential (or failing because one is unusable); never share caches."""
    ctx = _personal_context.get()
    if ctx is None:
        return frozenset()
    return frozenset(_SETTING_TO_PROVIDER[name] for name in ctx.setting_names if name in _SETTING_TO_PROVIDER)


def credential_block_reason(provider_key: str) -> Optional[Tuple[int, str]]:
    """Returns (status, message) when a saved browser credential exists but cannot be used; no fallback applies."""
    setting_name = PROVIDER_CREDENTIAL_SETTINGS.get(provider_key)
    if not setting_name:
        return None
    ctx = _personal_context.get()
    if ctx is not None:
        if setting_name in ctx.blocked:
            return PERSONAL_LOCKED_STATUS, ctx.blocked[setting_name]
        if setting_name in ctx.keys:
            return None
    resolved = resolve_global_secret(setting_name)
    if resolved.error is not None:
        return SAVED_KEY_INVALID_STATUS, "Saved browser key is unreadable"
    return None


def resolve_provider_secret(setting_name: str) -> str:
    ctx = _personal_context.get()
    if ctx is not None:
        if setting_name in ctx.blocked:
            return ""
        if setting_name in ctx.keys:
            return ctx.keys[setting_name]
    resolved = resolve_global_secret(setting_name)
    if resolved.error is not None or not isinstance(resolved.value, str):
        return ""
    return resolved.value.strip()


def is_credential_configured(setting_name: str) -> bool:
    """Saved-but-broken credentials count as configured so the provider reports an error, not 'No API Key'."""
    ctx = _personal_context.get()
    if ctx is not None and setting_name in ctx.setting_names:
        return True
    resolved = resolve_global_secret(setting_name)
    if resolved.error is not None:
        return True
    return isinstance(resolved.value, str) and bool(resolved.value.strip())
