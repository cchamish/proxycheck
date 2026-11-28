"""Detects missing bootstrap (env-only) configuration that must be fixed before the app can serve users."""

from __future__ import annotations

import logging
from typing import List

from django.conf import settings

from ..auth.oauth import get_allowed_wiki_users

logger = logging.getLogger(__name__)

MAINTAINER_CONTACT = "tools.proxycheck@toolforge.org"

_OAUTH_SETTINGS = ("WIKIMEDIA_CLIENT_ID", "WIKIMEDIA_CLIENT_SECRET", "WIKIMEDIA_REDIRECT_URI")


def is_secret_key_missing() -> bool:
    return bool(getattr(settings, "BOOTSTRAP_SECRET_KEY_MISSING", False))


def missing_bootstrap_settings() -> List[str]:
    """Lists required env-only variables that are empty; never raises."""
    missing: List[str] = []
    try:
        if is_secret_key_missing():
            missing.append("DJANGO_SECRET_KEY")
        for name in _OAUTH_SETTINGS:
            value = getattr(settings, name, "")
            if not isinstance(value, str) or not value.strip():
                missing.append(name)
        if not get_allowed_wiki_users():
            missing.append("ALLOWED_WIKI_USERS")
    except Exception as exc:  # noqa: BLE001
        logger.error("Bootstrap configuration check failed: %s", type(exc).__name__)
        missing.append("UNREADABLE_CONFIGURATION")
    return missing


def is_setup_gate_enabled() -> bool:
    return bool(getattr(settings, "SETUP_GATE_ENABLED", False))
