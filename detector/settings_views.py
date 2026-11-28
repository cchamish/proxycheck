"""
/api/v1/settings endpoints.

Every endpoint requires a signed-in Wikimedia session with access (gadget Bearer tokens are refused).
Global settings (sections 4-9) are restricted to ALLOWED_WIKI_USERS; everyone else can only manage
their own personal provider keys. POSTs require a valid CSRF token.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Awaitable, Callable, Dict, Optional, Tuple

from asgiref.sync import sync_to_async
from django.http import JsonResponse
from django.middleware.csrf import get_token

from .auth import personal_vault
from .auth.session import get_session_user, is_admin_user, validate_session_csrf
from .core import runtime_config
from .setup_diag.bootstrap import MAINTAINER_CONTACT, is_setup_gate_enabled, missing_bootstrap_settings

logger = logging.getLogger(__name__)

_MAX_BODY_BYTES = 64 * 1024


def _json(payload: Dict[str, Any], status: int = 200) -> JsonResponse:
    response = JsonResponse(payload, status=status)
    response["Cache-Control"] = "no-store"
    return response


def _denied(message: str = "Access denied. Signed-in Wikimedia users with access only.") -> JsonResponse:
    return _json({"error": "forbidden", "message": message}, status=403)


async def _authorize(
    request, *, method: str, require_admin: bool
) -> Tuple[Optional[Tuple[str, bool]], Optional[JsonResponse]]:
    if request.method != method:
        return None, _json({"error": "method_not_allowed"}, status=405)
    auth_header = request.headers.get("Authorization")
    if auth_header is not None and str(auth_header).strip():
        return None, _denied("Settings require a browser session; tokens are not accepted.")
    session_user = await get_session_user(request, context="settings")
    if not isinstance(session_user, dict) or not session_user.get("isLoggedIn") or not session_user.get("hasAccess"):
        return None, _denied()
    username = str(session_user.get("username") or "").strip()
    if not username or username.startswith("~"):
        return None, _denied()
    is_admin = is_admin_user(session_user)
    if require_admin and not is_admin:
        return None, _denied("Access denied. Allowlisted administrator privileges required.")
    if method == "POST":
        csrf_error = validate_session_csrf(request)
        if csrf_error is not None:
            return None, csrf_error
    return (username, is_admin), None


def _parse_body(request) -> Tuple[Optional[Dict[str, Any]], Optional[JsonResponse]]:
    body = request.body or b""
    if len(body) > _MAX_BODY_BYTES:
        return None, _json({"error": "invalid_request", "message": "Request body is too large."}, status=413)
    try:
        parsed = json.loads(body.decode("utf-8") or "{}")
    except UnicodeDecodeError, json.JSONDecodeError:
        return None, _json({"error": "invalid_request", "message": "Request body must be JSON."}, status=400)
    if not isinstance(parsed, dict):
        return None, _json({"error": "invalid_request", "message": "Request body must be a JSON object."}, status=400)
    return parsed, None


def _bad_request(exc: Exception) -> JsonResponse:
    return _json({"error": "invalid_request", "message": str(exc)}, status=400)


async def settings_overview(request):
    identity, error = await _authorize(request, method="GET", require_admin=False)
    if error is not None or identity is None:
        return error
    username, is_admin = identity
    dek = personal_vault.read_cookie_dek(request)
    personal = await sync_to_async(personal_vault.build_personal_payload)(username, dek)
    payload: Dict[str, Any] = {"username": username, "isAdmin": is_admin, "personal": personal}
    if is_admin:
        payload["global"] = await sync_to_async(runtime_config.build_global_settings_payload)()
    return _json(payload)


async def settings_global_update(request):
    identity, error = await _authorize(request, method="POST", require_admin=True)
    if error is not None or identity is None:
        return error
    body, body_error = _parse_body(request)
    if body_error is not None or body is None:
        return body_error
    try:
        saved = await sync_to_async(runtime_config.save_global_settings_sync)(body.get("values"), username=identity[0])
    except runtime_config.RuntimeConfigError as exc:
        return _bad_request(exc)
    logger.info("Global runtime settings changed by an administrator: %s", ", ".join(saved))
    global_payload = await sync_to_async(runtime_config.build_global_settings_payload)()
    return _json({"status": "saved", "changed": saved, "global": global_payload})


async def _vault_action(
    request,
    action: Callable[[str, Optional[bytes], Dict[str, Any]], Any],
    *,
    cookie_mode: str = "keep",
) -> JsonResponse:
    identity, error = await _authorize(request, method="POST", require_admin=False)
    if error is not None or identity is None:
        return error
    body, body_error = _parse_body(request)
    if body_error is not None or body is None:
        return body_error
    username = identity[0]
    dek = personal_vault.read_cookie_dek(request)
    try:
        result = await sync_to_async(action)(username, dek, body)
    except personal_vault.VaultError as exc:
        return _bad_request(exc)
    new_dek = result if isinstance(result, bytes) else dek
    personal = await sync_to_async(personal_vault.build_personal_payload)(
        username, None if cookie_mode == "clear" else new_dek
    )
    response = _json({"status": "ok", "personal": personal})
    if cookie_mode == "set" and isinstance(result, bytes):
        personal_vault.set_dek_cookie(response, result)
    elif cookie_mode == "clear":
        personal_vault.clear_dek_cookie(response)
    return response


def _do_create(username: str, _dek: Optional[bytes], body: Dict[str, Any]) -> bytes:
    return personal_vault.create_vault(username, body)


def _do_unlock(username: str, _dek: Optional[bytes], body: Dict[str, Any]) -> bytes:
    return personal_vault.unlock_vault(username, body)


def _do_reset(username: str, _dek: Optional[bytes], body: Dict[str, Any]) -> None:
    if body.get("confirm") != "RESET":
        raise personal_vault.VaultError('Send {"confirm": "RESET"} to delete your vault and personal keys.')
    personal_vault.reset_vault(username)


def _do_add_passkey(username: str, dek: Optional[bytes], body: Dict[str, Any]) -> None:
    personal_vault.add_passkey(username, dek, body)


def _do_remove_passkey(username: str, dek: Optional[bytes], body: Dict[str, Any]) -> None:
    personal_vault.remove_passkey(username, dek, body.get("id"))


def _do_save_keys(username: str, dek: Optional[bytes], body: Dict[str, Any]) -> None:
    personal_vault.save_personal_keys(username, dek, body.get("values"))


def _make_view(action, cookie_mode: str = "keep") -> Callable[[Any], Awaitable[JsonResponse]]:
    async def view(request):
        return await _vault_action(request, action, cookie_mode=cookie_mode)

    return view


vault_create = _make_view(_do_create, "set")
vault_unlock = _make_view(_do_unlock, "set")
vault_reset = _make_view(_do_reset, "clear")
vault_add_passkey = _make_view(_do_add_passkey)
vault_remove_passkey = _make_view(_do_remove_passkey)
personal_keys_update = _make_view(_do_save_keys)


async def setup_status(request):
    """Public setup state; missing variable names are only shown to allowlisted administrators."""
    if request.method != "GET":
        return _json({"error": "method_not_allowed"}, status=405)
    get_token(request)
    missing = missing_bootstrap_settings() if is_setup_gate_enabled() else []
    session_user = None
    if "DJANGO_SECRET_KEY" not in missing:
        try:
            session_user = await get_session_user(request, context="setup_status")
        except Exception as exc:  # noqa: BLE001
            logger.warning("Setup status session read failed: %s", type(exc).__name__)
    is_admin = is_admin_user(session_user)
    payload: Dict[str, Any] = {
        "configured": not missing,
        "isAdmin": is_admin,
        "maintainerContact": MAINTAINER_CONTACT,
    }
    if is_admin:
        payload["missing"] = missing
    return _json(payload)
