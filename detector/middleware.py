"""Middleware utilities for async static file serving and resilient session persistence."""

import asyncio
import contextlib
import logging

from asgiref.sync import iscoroutinefunction, markcoroutinefunction
from django.contrib.sessions.middleware import SessionMiddleware
from django.utils.cache import patch_vary_headers
from whitenoise.middleware import WhiteNoiseFileResponse, WhiteNoiseMiddleware

from .provider_registry import REDIS_TRANSPORT_ERRORS

logger = logging.getLogger(__name__)

_GADGET_TOKEN_PATHS = ("/api/v1/auth/gadget-token", "/api/v1/auth/gadget-token/")
_STATIC_STREAM_CHUNK_SIZE = 65536


def is_session_backend_error(exc: BaseException) -> bool:
    """Returns True when an exception indicates cache or Redis backend unavailability."""
    if isinstance(exc, REDIS_TRANSPORT_ERRORS):
        return True
    # Django's cache SessionStore raises RuntimeError after exhausting retries when cache writes fail.
    return isinstance(exc, RuntimeError) and "cache is unavailable" in str(exc).lower()


class ResilientSessionMiddleware(SessionMiddleware):
    """Prevents cache session backend outages from raising HTTP 500 during response persistence."""

    def process_response(self, request, response):
        try:
            return super().process_response(request, response)
        except Exception as exc:
            if not is_session_backend_error(exc):
                raise
            with contextlib.suppress(AttributeError):
                request.session.modified = False
            logger.warning(
                "Response session persistence skipped due to cache backend unavailability (%s)",
                type(exc).__name__,
            )
            patch_vary_headers(response, ("Cookie",))
            return response

    async def __acall__(self, request):
        method = (getattr(request, "method", None) or "").upper()
        path = getattr(request, "path_info", None) or getattr(request, "path", "") or ""
        is_stateless = (method == "OPTIONS" and path.startswith("/api/v1/")) or path in _GADGET_TOKEN_PATHS
        if not is_stateless and path.startswith(("/api/v1/detect", "/api/v1/rangeblock")):
            headers = getattr(request, "headers", None)
            auth_header = ""
            if hasattr(headers, "get"):
                auth_header = headers.get("Authorization")
                if auth_header is None:
                    auth_header = headers.get("authorization", "")
            if isinstance(auth_header, bytes):
                auth_header = auth_header.decode("latin1", errors="ignore")
            is_stateless = str(auth_header).strip().lower().startswith("bearer ")

        if is_stateless:
            # Attach an untouched session handle so downstream middleware checks pass without sync bridging.
            request.session = self.SessionStore()
            return await self.get_response(request)
        return await super().__acall__(request)


class AsyncWhiteNoiseMiddleware(WhiteNoiseMiddleware):
    """Async-capable WhiteNoise middleware that avoids sync bridging on the ASGI event loop."""

    sync_capable = True
    async_capable = True

    def __init__(self, get_response=None, *args, **kwargs):
        super().__init__(get_response, *args, **kwargs)
        self.async_mode = iscoroutinefunction(self.get_response)
        if self.async_mode:
            markcoroutinefunction(self)

    def __call__(self, request):
        if self.async_mode:
            return self.__acall__(request)
        return super().__call__(request)

    async def __acall__(self, request):
        if self.autorefresh:
            static_file = await asyncio.to_thread(self.find_file, request.path_info)
        else:
            static_file = self.files.get(request.path_info)
        if static_file is None:
            return await self.get_response(request)

        response = await asyncio.to_thread(static_file.get_response, request.method, request.META)
        filelike = response.file

        # Provide an async iterator even for empty bodies so ASGIHandler avoids sync fallback warnings.
        async def empty_stream():
            if False:
                yield b""

        async def iter_file():
            try:
                while chunk := await asyncio.to_thread(filelike.read, _STATIC_STREAM_CHUNK_SIZE):
                    yield chunk
            finally:
                await asyncio.to_thread(filelike.close)

        stream = empty_stream() if filelike is None else iter_file()
        http_response = WhiteNoiseFileResponse(stream, status=int(response.status))
        if filelike is not None and hasattr(filelike, "close"):
            http_response._resource_closers.append(filelike.close)
        del http_response["content-type"]
        for key, value in response.headers:
            http_response[key] = value
        return http_response


def _request_path(request) -> str:
    return getattr(request, "path_info", None) or getattr(request, "path", "") or ""


class _AsyncCapableMiddleware:
    """Base for middleware that supports both sync and async request handling."""

    sync_capable = True
    async_capable = True

    def __init__(self, get_response):
        self.get_response = get_response
        if iscoroutinefunction(self.get_response):
            markcoroutinefunction(self)

    def __call__(self, request):
        if iscoroutinefunction(self):
            return self.__acall__(request)
        early = self.before_sync(request)
        return early if early is not None else self.get_response(request)

    async def __acall__(self, request):
        early = await self.before_async(request)
        if early is not None:
            return early
        return await self.get_response(request)

    def before_sync(self, request):
        return None

    async def before_async(self, request):
        return self.before_sync(request)


class RuntimeConfigMiddleware(_AsyncCapableMiddleware):
    """Reloads browser-edited runtime settings (throttled) outside the event loop before each request."""

    def before_sync(self, request):
        from .core.runtime_config import refresh_runtime_settings

        try:
            refresh_runtime_settings()
        except Exception as exc:  # noqa: BLE001
            logger.warning("Runtime settings refresh raised %s", type(exc).__name__)
        return None

    async def before_async(self, request):
        from asgiref.sync import sync_to_async

        await sync_to_async(self.before_sync)(request)
        return None


_GATE_ALWAYS_ALLOWED_PREFIXES = ("/api/v1/setup-status",)
_GATE_ALLOWED_WHEN_KEYED_PREFIXES = ("/api/v1/auth/", "/api/v1/settings", "/oauth/", "/api/oauth/")


class BootstrapGateMiddleware(_AsyncCapableMiddleware):
    """
    Returns a JSON 503 for API calls while required env-only configuration is missing, so the SPA
    can show the setup page instead of failing. Without DJANGO_SECRET_KEY even sign-in is closed.
    """

    def before_sync(self, request):
        from django.http import JsonResponse

        from .setup_diag.bootstrap import is_secret_key_missing, is_setup_gate_enabled, missing_bootstrap_settings

        path = _request_path(request)
        if not is_setup_gate_enabled() or not path.startswith(("/api/", "/oauth/")):
            return None
        if path.startswith(_GATE_ALWAYS_ALLOWED_PREFIXES):
            return None
        if not missing_bootstrap_settings():
            return None
        if not is_secret_key_missing() and path.startswith(_GATE_ALLOWED_WHEN_KEYED_PREFIXES):
            return None
        response = JsonResponse(
            {
                "error": "setup_required",
                "message": "Proxycheck is not fully configured yet. Please contact the project maintainer.",
            },
            status=503,
        )
        response["Cache-Control"] = "no-store"
        return response


class SafeErrorMiddleware(_AsyncCapableMiddleware):
    """Turns unhandled view exceptions into a JSON error (API) or the SPA shell (pages) instead of a crash page."""

    def process_exception(self, request, exception):
        from django.http import HttpResponse, JsonResponse

        logger.exception("Unhandled exception for %s", _request_path(request), exc_info=exception)
        if _request_path(request).startswith("/api/"):
            response = JsonResponse(
                {"error": "internal_error", "message": "Something went wrong. Please try again later."},
                status=500,
            )
        else:
            from proxycheck.urls import read_spa_index_html

            response = HttpResponse(read_spa_index_html(), content_type="text/html; charset=utf-8", status=200)
        response["Cache-Control"] = "no-store"
        return response
