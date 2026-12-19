"""Interactive OAuth login helpers (device grant + browser PKCE loopback).

Uses only the Python standard library and is provider-agnostic: endpoints and
client IDs come from `--client-id/--device-url/--authorize-url/--token-url`
flags or a provider entry under `oauth.providers` in the harness config.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Callable

DEVICE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"


class OAuthError(RuntimeError):
    pass


def _post_form(url: str, data: dict[str, str], timeout: float = 30.0) -> dict[str, Any]:
    encoded = urllib.parse.urlencode(data).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=encoded,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "User-Agent": "vr-harness",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            status = resp.status
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        status = exc.code
    except Exception as exc:
        raise OAuthError(f"request to {url} failed: {exc}") from exc
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise OAuthError(f"non-JSON response from {url} (HTTP {status}): {raw[:300]}") from exc
    if not isinstance(payload, dict):
        raise OAuthError(f"unexpected JSON response from {url}: {raw[:300]}")
    if status >= 400 and "error" not in payload:
        payload["error"] = f"http_{status}"
    return payload


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge


def device_authorization_start(
    *,
    client_id: str,
    device_authorization_endpoint: str,
    scope: str | None = None,
) -> dict[str, Any]:
    """Start RFC 8628 device authorization and return the user-code challenge."""
    if not client_id:
        raise OAuthError("client_id is required for device flow")
    form = {"client_id": client_id}
    if scope:
        form["scope"] = scope
    start = _post_form(device_authorization_endpoint, form)
    if start.get("error"):
        raise OAuthError(
            f"device authorization failed: {start.get('error')}: {start.get('error_description', '')}"
        )
    device_code = start.get("device_code")
    user_code = start.get("user_code")
    verify_uri = (
        start.get("verification_uri_complete")
        or start.get("verification_uri")
        or start.get("verification_url")
    )
    if not device_code or not user_code or not verify_uri:
        raise OAuthError(f"incomplete device authorization response: {start}")
    return {
        "device_code": str(device_code),
        "user_code": str(user_code),
        "verification_uri": str(verify_uri),
        "verification_uri_complete": start.get("verification_uri_complete"),
        "expires_in": float(start.get("expires_in") or 600),
        "interval": float(start.get("interval") or 5),
        "scope": scope,
        "client_id": client_id,
    }


def device_authorization_poll(
    *,
    client_id: str,
    device_code: str,
    token_endpoint: str,
) -> dict[str, Any]:
    """Poll the token endpoint once for a pending device authorization."""
    form = {
        "grant_type": DEVICE_GRANT_TYPE,
        "device_code": str(device_code),
        "client_id": client_id,
    }
    token = _post_form(token_endpoint, form)
    err = token.get("error")
    if not err:
        if not token.get("access_token"):
            raise OAuthError(f"token response missing access_token: {token}")
        token.setdefault("token_type", "Bearer")
        token["_oauth_flow"] = "device"
        return token
    if err in ("authorization_pending", "slow_down"):
        return {"pending": True, "error": err, "interval": token.get("interval")}
    if err in ("expired_token", "access_denied"):
        raise OAuthError(f"device authorization {err}: {token.get('error_description', '')}")
    raise OAuthError(f"token polling failed: {err}: {token.get('error_description', '')}")


def device_authorization_flow(
    *,
    client_id: str,
    device_authorization_endpoint: str,
    token_endpoint: str,
    scope: str | None = None,
    open_browser: bool = True,
    timeout: float = 600.0,
    print_fn: Callable[[str], None] = print,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """RFC 8628 device authorization grant (user code + browser URL)."""
    start = device_authorization_start(
        client_id=client_id,
        device_authorization_endpoint=device_authorization_endpoint,
        scope=scope,
    )
    device_code = start["device_code"]
    verify_uri = start["verification_uri"]
    user_code = start["user_code"]
    expires_in = float(start["expires_in"] or timeout)
    interval = float(start["interval"] or 5)
    print_fn(f"Open this URL in a browser: {verify_uri}")
    print_fn(f"Enter code: {user_code}")
    print_fn("Waiting for authorization...")
    if open_browser:
        try:
            webbrowser.open(str(verify_uri))
        except Exception:
            pass
    deadline = time.monotonic() + min(timeout, expires_in)
    while time.monotonic() < deadline:
        sleep_fn(interval)
        token = device_authorization_poll(
            client_id=client_id,
            device_code=device_code,
            token_endpoint=token_endpoint,
        )
        if token.get("pending"):
            if token.get("error") == "slow_down":
                interval = float(token.get("interval") or interval + 5)
            continue
        return token
    raise OAuthError("device authorization timed out")


class _LoopbackServer(HTTPServer):
    result: dict[str, str] | None = None
    error: str | None = None
    event: threading.Event


def authorization_code_flow(
    *,
    client_id: str,
    authorization_endpoint: str,
    token_endpoint: str,
    scope: str | None = None,
    open_browser: bool = True,
    timeout: float = 300.0,
    redirect_host: str = "127.0.0.1",
    redirect_port: int = 0,
    extra_authorize_params: dict[str, str] | None = None,
    print_fn: Callable[[str], None] = print,
) -> dict[str, Any]:
    """OAuth 2.0 authorization code + PKCE via a local loopback redirect."""
    if not client_id:
        raise OAuthError("client_id is required for browser flow")
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((redirect_host, int(redirect_port)))
        port = sock.getsockname()[1]
        sock.close()
    except OSError as exc:
        raise OAuthError(f"could not bind loopback port on {redirect_host}: {exc}") from exc
    redirect_uri = f"http://{redirect_host}:{port}/callback"
    state = secrets.token_urlsafe(24)
    verifier, challenge = _pkce_pair()
    server_result: dict[str, Any] = {"code": None, "state": None, "error": None, "done": threading.Event()}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != "/callback":
                self.send_response(404)
                self.end_headers()
                return
            query = urllib.parse.parse_qs(parsed.query)
            state_val = (query.get("state") or [None])[0]
            if state_val != state:
                server_result["error"] = "state_mismatch"
                body = b"Invalid OAuth state. You can close this window."
                self.send_response(400)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                server_result["done"].set()
                return
            err = (query.get("error") or [None])[0]
            code = (query.get("code") or [None])[0]
            if err:
                server_result["error"] = f"{err}: {(query.get('error_description') or [''])[0]}"
                body = b"Authorization failed. You can close this window."
                self.send_response(400)
            elif not code:
                server_result["error"] = "missing_code"
                body = b"Authorization code missing. You can close this window."
                self.send_response(400)
            else:
                server_result["code"] = code
                server_result["state"] = state_val
                body = b"Authorization complete. You can close this window and return to the terminal."
                self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            server_result["done"].set()

    httpd = HTTPServer((redirect_host, port), Handler)
    httpd.timeout = 0.5
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    thread.start()
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    if scope:
        params["scope"] = scope
    if extra_authorize_params:
        for key, value in extra_authorize_params.items():
            params[str(key)] = str(value)
    auth_url = authorization_endpoint + ("&" if "?" in authorization_endpoint else "?") + urllib.parse.urlencode(params)
    print_fn(f"Open this URL in a browser to authorize: {auth_url}")
    if open_browser:
        try:
            webbrowser.open(auth_url)
        except Exception:
            pass
    print_fn("Waiting for browser callback on loopback...")
    try:
        if not server_result["done"].wait(timeout):
            raise OAuthError("browser authorization timed out")
        if server_result["error"]:
            raise OAuthError(f"authorization failed: {server_result['error']}")
        code = server_result["code"]
    finally:
        httpd.shutdown()
        httpd.server_close()
    token = _post_form(
        token_endpoint,
        {
            "grant_type": "authorization_code",
            "code": str(code),
            "redirect_uri": redirect_uri,
            "client_id": client_id,
            "code_verifier": verifier,
        },
    )
    if token.get("error"):
        raise OAuthError(
            f"token exchange failed: {token.get('error')}: {token.get('error_description', '')}"
        )
    if not token.get("access_token"):
        raise OAuthError(f"token response missing access_token: {token}")
    token.setdefault("token_type", "Bearer")
    token["_oauth_flow"] = "browser"
    return token


def refresh_access_token(
    *,
    token_endpoint: str,
    client_id: str,
    refresh_token: str,
    scope: str | None = None,
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Exchange a refresh token for a new access token."""
    if not token_endpoint or not client_id or not refresh_token:
        raise OAuthError("token_endpoint, client_id and refresh_token are required")
    form = {
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": client_id,
    }
    if scope:
        form["scope"] = scope
    payload = _post_form(token_endpoint, form, timeout=timeout)
    if payload.get("error"):
        raise OAuthError(
            f"token refresh failed: {payload.get('error')}: {payload.get('error_description', '')}"
        )
    if not payload.get("access_token"):
        raise OAuthError(f"refresh response missing access_token: {payload}")
    payload.setdefault("token_type", "Bearer")
    payload["_oauth_flow"] = "refresh"
    return payload


def oauth_metadata(config: dict[str, Any], provider: str) -> dict[str, Any]:
    oauth_cfg = (config or {}).get("oauth", {}) if isinstance(config, dict) else {}
    providers = oauth_cfg.get("providers", {}) if isinstance(oauth_cfg, dict) else {}
    if not isinstance(providers, dict):
        return {}
    entry = providers.get(provider)
    return dict(entry) if isinstance(entry, dict) else {}
