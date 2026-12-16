
"""Standalone API and admin dashboard for account verification."""
import base64
import hashlib
import hmac
import json
import logging
import sqlite3
import threading
import time
from contextlib import asynccontextmanager
from datetime import date, datetime, time as datetime_time, timezone
from typing import Dict, Optional

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.trustedhost import TrustedHostMiddleware

# Updated imports for flat GitHub repository structure
import config
from signing import sign_entitlement
from store import (
    VerificationStore,
    subscription_active,
    validate_targets,
)

logger = logging.getLogger("verification_service")

templates = Jinja2Templates(directory=str(config.ROOT / "templates"))
store = VerificationStore(config.DATABASE_PATH)

ADMIN_COOKIE = "verification_admin"
ADMIN_SESSION_SECONDS = 8 * 60 * 60
ACCESS_TOKEN_SECONDS = 24 * 60 * 60
ENTITLEMENT_SECONDS = 60


class LoginLimiter:
    def __init__(self):
        self._lock = threading.Lock()
        self._hits: Dict[str, list] = {}

    def allow(self, key: str) -> bool:
        now = time.monotonic()

        with self._lock:
            hits = [
                stamp
                for stamp in self._hits.get(key, [])
                if now - stamp < 300
            ]

            self._hits[key] = hits

            if len(hits) >= 10:
                return False

            hits.append(now)
            return True


login_limiter = LoginLimiter()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(
        value + "=" * (-len(value) % 4)
    )


def _admin_session(csrf: str, expires_at: int) -> str:
    payload = _b64(
        json.dumps(
            {"csrf": csrf, "exp": expires_at},
            separators=(",", ":"),
        ).encode()
    )

    signature = hmac.new(
        config.ADMIN_SESSION_SECRET.encode(),
        payload.encode(),
        hashlib.sha256,
    ).digest()

    return payload + "." + _b64(signature)


def _read_admin_session(request: Request) -> Optional[Dict]:
    if len(config.ADMIN_SESSION_SECRET) < 32:
        return None

    try:
        payload, encoded_signature = request.cookies.get(
            ADMIN_COOKIE, ""
        ).split(".", 1)

        signature = _unb64(encoded_signature)

        expected = hmac.new(
            config.ADMIN_SESSION_SECRET.encode(),
            payload.encode(),
            hashlib.sha256,
        ).digest()

        if not hmac.compare_digest(signature, expected):
            return None

        data = json.loads(_unb64(payload).decode())

        if (
            data.get("exp", 0) <= time.time()
            or not isinstance(data.get("csrf"), str)
        ):
            return None

        return data

    except (ValueError, TypeError, UnicodeError, json.JSONDecodeError):
        return None


def _require_admin(request: Request) -> Dict:
    session = _read_admin_session(request)

    if not session:
        raise HTTPException(
            status_code=401,
            detail="Administrator login required.",
        )

    account = next(
        (
            user
            for user in store.list_users()
            if user["is_admin"]
            and user["username"].casefold()
            == config.ADMIN_USERNAME.casefold()
        ),
        None,
    )

    if account is None or not account["active"]:
        raise HTTPException(
            status_code=401,
            detail="Administrator account unavailable.",
        )

    return account


def _check_csrf(request: Request, submitted: str) -> None:
    session = _read_admin_session(request)

    if (
        not session
        or not submitted
        or not hmac.compare_digest(submitted, session["csrf"])
    ):
        raise HTTPException(
            status_code=403,
            detail="Invalid or expired request token.",
        )


def _admin_login_page(
    request: Request,
    error: Optional[str] = None,
    status: int = 200,
) -> HTMLResponse:

    session = _read_admin_session(request)

    csrf = (
        session["csrf"]
        if session
        else _b64(__import__("secrets").token_bytes(24))
    )

    response = templates.TemplateResponse(
        request,
        "login.html",
        {
            "error": error,
            "csrf": csrf,
            "configured": bool(
                config.ADMIN_USERNAME
                and config.ADMIN_PASSWORD
                and len(config.ADMIN_SESSION_SECRET) >= 32
            ),
        },
        status_code=status,
    )

    if not session and len(config.ADMIN_SESSION_SECRET) >= 32:
        response.set_cookie(
            ADMIN_COOKIE,
            _admin_session(
                csrf,
                int(time.time()) + ADMIN_SESSION_SECONDS,
            ),
            max_age=ADMIN_SESSION_SECONDS,
            httponly=True,
            secure=config.COOKIE_SECURE,
            samesite="strict",
            path="/",
        )

    return response


@asynccontextmanager
async def lifespan(_: FastAPI):

    if config.ADMIN_USERNAME and config.ADMIN_PASSWORD:
        store.ensure_admin(
            config.ADMIN_USERNAME,
            config.ADMIN_PASSWORD,
            config.ADMIN_ALLOWED_TARGETS,
        )

    if len(config.ADMIN_SESSION_SECRET) < 32:
        logger.warning(
            "VERIFICATION_ADMIN_SESSION_SECRET must contain at least 32 characters."
        )

    if not config.SIGNING_PRIVATE_KEY:
        logger.warning(
            "VERIFICATION_PRIVATE_KEY is missing; "
            "entitlement requests will be unavailable."
        )

    yield


app = FastAPI(
    title="VulnScope Verification",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=config.ALLOWED_HOSTS,
)

app.mount(
    "/static",
    StaticFiles(directory=str(config.ROOT / "static")),
    name="static",
)

@app.get("/", include_in_schema=False)
async def home():
    return RedirectResponse(
        url="/admin/login",
        status_code=302,
    )

@app.get("/healthz")
async def health():
    return {"status": "ok"}


@app.post("/api/v1/login")
async def api_login(request: Request):

    if not login_limiter.allow(
        request.client.host if request.client else "unknown"
    ):
        raise HTTPException(
            status_code=429,
            detail="Too many login attempts.",
        )

    try:
        body = await request.json()
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail="Invalid JSON.",
        )

    if not isinstance(body, dict):
        raise HTTPException(
            status_code=400,
            detail="Invalid JSON.",
        )

    username = body.get("username")
    password = body.get("password")

    if not isinstance(username, str) or not isinstance(password, str):
        raise HTTPException(
            status_code=400,
            detail="Username and password are required.",
        )

    user = store.check_credentials(username, password)

    if user is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials.",
        )

    if not subscription_active(user):
        raise HTTPException(
            status_code=403,
            detail="Subscription ended or account is on hold.",
        )

    return {
        "access_token": store.issue_token(
            user["id"],
            ACCESS_TOKEN_SECONDS,
        ),
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_SECONDS,
    }


def _bearer(request: Request) -> str:

    auth = request.headers.get("authorization", "")
    scheme, _, token = auth.partition(" ")

    if scheme.lower() != "bearer" or not token:
        raise HTTPException(
            status_code=401,
            detail="Bearer token required.",
        )

    return token


@app.post("/api/v1/entitlement")
async def api_entitlement(request: Request):

    user = store.get_by_token(_bearer(request))

    if user is None:
        raise HTTPException(
            status_code=401,
            detail="Verification token is invalid or expired.",
        )

    if not subscription_active(user):
        raise HTTPException(
            status_code=403,
            detail="Subscription ended or account is on hold.",
        )

    if not config.SIGNING_PRIVATE_KEY:
        raise HTTPException(
            status_code=503,
            detail="Entitlement signing is not configured.",
        )

    try:
        entitlement = sign_entitlement(
            user,
            config.SIGNING_PRIVATE_KEY,
            ENTITLEMENT_SECONDS,
        )

    except ValueError:
        raise HTTPException(
            status_code=503,
            detail="Entitlement signing key is invalid.",
        )

    return {
        "entitlement": entitlement,
        "expires_in": ENTITLEMENT_SECONDS,
    }


@app.post("/api/v1/logout")
async def api_logout(request: Request):

    store.revoke_token(_bearer(request))

    return {"ok": True}


@app.get("/admin/login", response_class=HTMLResponse)
async def admin_login_page(request: Request):

    if _read_admin_session(request):
        return RedirectResponse("/admin", status_code=303)

    return _admin_login_page(request)


@app.post("/admin/login", response_class=HTMLResponse)
async def admin_login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    csrf: str = Form(""),
):

    session = _read_admin_session(request)

    if not session or not hmac.compare_digest(
        csrf, session["csrf"]
    ):
        raise HTTPException(
            status_code=403,
            detail="Invalid or expired request token.",
        )

    if not login_limiter.allow(
        request.client.host if request.client else "unknown"
    ):
        return _admin_login_page(
            request,
            "Too many login attempts. Try again in five minutes.",
            429,
        )

    user = store.check_credentials(username, password)

    if user is None or not user["is_admin"] or not user["active"]:
        return _admin_login_page(
            request,
            "Invalid administrator credentials.",
            401,
        )

    response = RedirectResponse("/admin", status_code=303)

    csrf = _b64(__import__("secrets").token_bytes(24))

    response.set_cookie(
        ADMIN_COOKIE,
        _admin_session(
            csrf,
            int(time.time()) + ADMIN_SESSION_SECONDS,
        ),
        max_age=ADMIN_SESSION_SECONDS,
        httponly=True,
        secure=config.COOKIE_SECURE,
        samesite="strict",
        path="/",
    )

    return response


@app.post("/admin/logout")
async def admin_logout(
    request: Request,
    csrf: str = Form(""),
):

    _require_admin(request)
    _check_csrf(request, csrf)

    response = RedirectResponse(
        "/admin/login",
        status_code=303,
    )

    response.delete_cookie(
        ADMIN_COOKIE,
        httponly=True,
        secure=config.COOKIE_SECURE,
        samesite="strict",
        path="/",
    )

    return response


@app.get("/admin", response_class=HTMLResponse)
async def admin_dashboard(request: Request):

    account = _require_admin(request)
    session = _read_admin_session(request)
    users = store.list_users()
    now = time.time()

    for user in users:

        user["expires_on"] = (
            datetime.fromtimestamp(
                user["expires_at"],
                timezone.utc,
            ).date().isoformat()
            if user["expires_at"] is not None
            else ""
        )

        user["status"] = (
            "Administrator"
            if user["is_admin"]
            else (
                "On hold"
                if not user["active"]
                else (
                    "Active"
                    if subscription_active(user, now)
                    else "Expired"
                )
            )
        )

    return templates.TemplateResponse(
        request,
        "admin.html",
        {
            "account": account,
            "users": users,
            "csrf": session["csrf"],
            "error": None,
        },
    )


def _admin_page(
    request: Request,
    error: str,
    status: int,
):

    account = _require_admin(request)
    session = _read_admin_session(request)
    users = store.list_users()

    for user in users:

        user["expires_on"] = (
            datetime.fromtimestamp(
                user["expires_at"],
                timezone.utc,
            ).date().isoformat()
            if user["expires_at"] is not None
            else ""
        )

        user["status"] = (
            "Administrator"
            if user["is_admin"]
            else (
                "On hold"
                if not user["active"]
                else (
                    "Active"
                    if subscription_active(user)
                    else "Expired"
                )
            )
        )

    return templates.TemplateResponse(
        request,
        "admin.html",
        {
            "account": account,
            "users": users,
            "csrf": session["csrf"],
            "error": error,
        },
        status_code=status,
    )


def _expiry(raw: str) -> float:

    day = date.fromisoformat(raw)

    return datetime.combine(
        day,
        datetime_time.max,
        tzinfo=timezone.utc,
    ).timestamp()


@app.post("/admin/users")
async def add_user(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    expires_on: str = Form(...),
    targets: str = Form(...),
    csrf: str = Form(""),
):

    _require_admin(request)
    _check_csrf(request, csrf)

    try:
        grants = validate_targets(targets)

        store.create_user(
            username,
            password,
            _expiry(expires_on),
            grants,
        )

    except sqlite3.IntegrityError:
        return _admin_page(
            request,
            "That username is already in use.",
            409,
        )

    except ValueError as exc:
        return _admin_page(
            request,
            str(exc),
            400,
        )

    return RedirectResponse("/admin", status_code=303)


@app.post("/admin/users/{user_id}")
async def edit_user(
    request: Request,
    user_id: int,
    expires_on: str = Form(...),
    targets: str = Form(...),
    active: str = Form(""),
    csrf: str = Form(""),
):

    _require_admin(request)
    _check_csrf(request, csrf)

    if store.get_user(user_id) is None:
        raise HTTPException(
            status_code=404,
            detail="Account not found.",
        )

    try:
        store.update_user(
            user_id,
            active == "on",
            _expiry(expires_on),
            validate_targets(targets),
        )

    except ValueError as exc:
        return _admin_page(
            request,
            str(exc),
            400,
        )

    return RedirectResponse("/admin", status_code=303)


@app.post("/admin/users/{user_id}/delete")
async def remove_user(
    request: Request,
    user_id: int,
    csrf: str = Form(""),
):

    _require_admin(request)
    _check_csrf(request, csrf)

    if not store.delete_user(user_id):
        raise HTTPException(
            status_code=404,
            detail="Account not found or cannot be deleted.",
        )

    return RedirectResponse("/admin", status_code=303)
