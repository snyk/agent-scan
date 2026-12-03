"""SNYK_TOKEN auth for the v2026-11-27 tenant CLI route.

The scan uploads skills to a sealed upload revision in a tenant the user owns,
then posts the analysis to
``/hidden/tenants/{tenant_id}/agent-scan/cli/analysis-machine``. Each user owns
one tenant, created at signup; that is the scan's tenant. The token is never
logged.
"""

import logging
from dataclasses import dataclass, field
from urllib.parse import quote
from uuid import UUID

import aiohttp

_REST_API_VERSION = "2024-10-15"
_TIMEOUT_S = 30
_MAX_TENANT_PAGES = 10


logger = logging.getLogger(__name__)


def _say(message: str, style: str = "yellow") -> None:
    level = logging.INFO if style == "dim" else logging.WARNING
    logger.log(level, "SNYK_TOKEN tenant: %s", message)


@dataclass(frozen=True)
class SnykTokenCredential:
    """SNYK_TOKEN for one tenant's routes on one Snyk API."""

    base_url: str
    tenant_id: str
    token: str = field(repr=False)

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"token {self.token}"}

    def tenant_path(self, path: str) -> str:
        """``{base_url}/hidden/tenants/{tenant_id}{path}``, without a query."""
        tenant = quote(self.tenant_id, safe="")
        return f"{self.base_url.rstrip('/')}/hidden/tenants/{tenant}{path}"


def _as_uuid(value: object) -> str | None:
    try:
        return str(UUID(str(value)))
    except ValueError:
        return None


class _RestError(Exception):
    pass


async def _get_json(session: aiohttp.ClientSession, url: str, token: str) -> dict:
    try:
        async with session.get(
            url,
            headers={"Authorization": f"token {token}"},
            timeout=aiohttp.ClientTimeout(total=_TIMEOUT_S),
        ) as response:
            if response.status != 200:
                request_id = response.headers.get("snyk-request-id", "-")
                raise _RestError(f"{response.status} (snyk-request-id={request_id})")
            body = await response.json(content_type=None)
    except (aiohttp.ClientError, TimeoutError, ValueError) as e:
        raise _RestError(f"{type(e).__name__}: {e}") from e
    if not isinstance(body, dict):
        raise _RestError("unexpected response body")
    return body


async def _user_id(session: aiohttp.ClientSession, base_url: str, token: str) -> str | None:
    body = await _get_json(session, f"{base_url}/rest/self?version={_REST_API_VERSION}", token)
    return _as_uuid((body.get("data") or {}).get("id"))


async def _owned_tenants(
    session: aiohttp.ClientSession, base_url: str, token: str, user_id: str
) -> list[tuple[str, str, str]]:
    """(created_at, id, name) of the tenants ``user_id`` owns, from the tenants the token can see."""
    owned: list[tuple[str, str, str]] = []
    url: str | None = f"{base_url}/rest/tenants?version={_REST_API_VERSION}&limit=100"
    for _ in range(_MAX_TENANT_PAGES):
        if url is None:
            break
        body = await _get_json(session, url, token)
        for item in body.get("data") or []:
            if not isinstance(item, dict):
                continue
            owner = ((item.get("relationships") or {}).get("owner") or {}).get("data") or {}
            tenant_id = _as_uuid(item.get("id"))
            if tenant_id and _as_uuid(owner.get("id")) == user_id:
                attributes = item.get("attributes") or {}
                owned.append((str(attributes.get("created_at", "")), tenant_id, str(attributes.get("name", ""))))
        next_link = (body.get("links") or {}).get("next")
        # Only follow relative links, so the token is never sent to another host.
        url = f"{base_url}{next_link}" if isinstance(next_link, str) and next_link.startswith("/") else None
    return owned


async def resolve_cli_tenant(session: aiohttp.ClientSession, base_url: str, token: str) -> str | None:
    """The tenant the token's user owns, or None when there is none."""
    base_url = base_url.rstrip("/")
    try:
        user_id = await _user_id(session, base_url, token)
        if user_id is None:
            _say("GET /rest/self returned no user id")
            return None
        owned = await _owned_tenants(session, base_url, token, user_id)
    except _RestError as e:
        _say(f"looking up your tenants failed: {e}")
        return None

    if not owned:
        _say("you do not own a tenant")
        return None
    # Expected to be exactly one; otherwise the oldest, the one created at signup.
    _created_at, tenant_id, name = min(owned)
    if len(owned) > 1:
        _say(f"you own {len(owned)} tenants; using the oldest")
    _say(f"using tenant {name} ({tenant_id})", "dim")
    return tenant_id
