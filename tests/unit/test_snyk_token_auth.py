import pytest

from agent_scan.snyk_token_auth import SnykTokenCredential, resolve_cli_tenant

BASE = "https://api.example"
USER = "11111111-1111-1111-1111-111111111111"
OTHER = "22222222-2222-2222-2222-222222222222"
T1 = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
T2 = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
T3 = "cccccccc-cccc-cccc-cccc-cccccccccccc"


def _tenant(tenant_id: str, owner: str | None, created_at: str = "2026-01-01T00:00:00Z") -> dict:
    item: dict = {
        "id": tenant_id,
        "type": "tenant",
        "attributes": {"name": f"n-{tenant_id[:4]}", "created_at": created_at},
    }
    if owner:
        item["relationships"] = {"owner": {"data": {"id": owner, "type": "user"}}}
    return item


class _Response:
    def __init__(self, status: int, body: dict) -> None:
        self.status = status
        self._body = body
        self.headers: dict[str, str] = {}

    async def json(self, content_type=None):
        return self._body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class _Session:
    def __init__(self, pages: list[dict], self_status: int = 200) -> None:
        self._pages = list(pages)
        self._self_status = self_status
        self.urls: list[str] = []
        self.headers: list[dict] = []

    def get(self, url, headers, timeout):
        self.urls.append(url)
        self.headers.append(headers)
        if "/rest/self" in url:
            return _Response(self._self_status, {"data": {"id": USER, "type": "user"}})
        return _Response(200, self._pages.pop(0))


def _page(*tenants: dict, next_link: str | None = None) -> dict:
    return {"data": list(tenants), "links": {"next": next_link} if next_link else {}}


@pytest.mark.asyncio
async def test_picks_the_only_owned_tenant_ignoring_member_tenants():
    session = _Session([_page(_tenant(T1, OTHER), _tenant(T2, USER), _tenant(T3, None))])
    assert await resolve_cli_tenant(session, BASE, "tok") == T2
    assert all(h == {"Authorization": "token tok"} for h in session.headers)


@pytest.mark.asyncio
async def test_member_only_tenant_is_not_picked():
    session = _Session([_page(_tenant(T1, OTHER))])
    assert await resolve_cli_tenant(session, BASE, "tok") is None


@pytest.mark.asyncio
async def test_several_owned_tenants_pick_the_oldest():
    pages = [_page(_tenant(T1, USER, "2026-05-01T00:00:00Z"), _tenant(T2, USER, "2025-01-01T00:00:00Z"))]
    assert await resolve_cli_tenant(_Session(pages), BASE, "tok") == T2


@pytest.mark.asyncio
async def test_follows_relative_next_links_only():
    pages = [
        _page(_tenant(T1, OTHER), next_link="/rest/tenants?starting_after=x"),
        _page(_tenant(T2, USER), next_link="https://evil.example/rest/tenants"),
    ]
    session = _Session(pages)
    assert await resolve_cli_tenant(session, BASE, "tok") == T2
    assert session.urls[-1] == f"{BASE}/rest/tenants?starting_after=x"
    assert not any("evil" in url for url in session.urls)


@pytest.mark.asyncio
async def test_lookup_failure_returns_none():
    assert await resolve_cli_tenant(_Session([], self_status=401), BASE, "tok") is None


def test_credential_headers_and_path():
    credential = SnykTokenCredential(base_url=f"{BASE}/", tenant_id=T1, token="tok")
    assert credential.headers == {"Authorization": "token tok"}
    assert credential.tenant_path("/x") == f"{BASE}/hidden/tenants/{T1}/x"
    assert "tok" not in repr(credential)
