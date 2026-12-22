from __future__ import annotations

import asyncio

from cryptography.fernet import Fernet

from multi_account import MultiAccountSessionManager


class FakeClient:
    def __init__(self, cookies):
        self.cookies=dict(cookies)
        self.session=None
        self.closed=False

    async def init(self):
        self.session=object()

    def sync_cookies_from_session(self):
        return False

    async def close(self):
        self.closed=True


def test_sessions_are_isolated_and_encrypted(tmp_path):
    clients=[]
    key=Fernet.generate_key().decode()

    def factory(cookies, proxy_url=""):
        client=FakeClient(cookies)
        client.proxy_url=proxy_url
        clients.append(client)
        return client

    manager=MultiAccountSessionManager(tmp_path / "sessions.json", key, factory)

    async def exercise():
        await manager.put_session("a", "token-a")
        await manager.put_session("b", "token-b")
        a=await manager.get_client("a")
        b=await manager.get_client("b")
        assert a is not b
        assert a.cookies["__Secure-next-auth.session-token"] == "token-a"
        assert b.cookies["__Secure-next-auth.session-token"] == "token-b"
        assert "token-a" not in (tmp_path / "sessions.json").read_text()
        assert "token-b" not in (tmp_path / "sessions.json").read_text()
        assert {item["account_id"] for item in manager.list_accounts()} == {"a", "b"}
        await manager.close()

    asyncio.run(exercise())


def test_missing_key_disables_multi_account(tmp_path):
    manager=MultiAccountSessionManager(tmp_path / "sessions.json", "", lambda cookies, proxy_url="": FakeClient(cookies))
    assert manager.enabled is False


def test_new_sessions_rotate_and_existing_session_stays_sticky(tmp_path):
    key=Fernet.generate_key().decode()
    manager=MultiAccountSessionManager(tmp_path / "sessions.json", key, lambda cookies, proxy_url="": FakeClient(cookies))

    async def exercise():
        await manager.put_session("a", "token-a")
        await manager.put_session("b", "token-b")
        assert await manager.resolve_account("chat-1") == "a"
        assert await manager.resolve_account("chat-1") == "a"
        assert await manager.resolve_account("chat-2") == "b"
        assert await manager.resolve_account("chat-3") == "a"
        stats=manager.session_stats()
        assert stats["sticky_sessions"] == 3
        await manager.close()

    asyncio.run(exercise())


def test_affinity_survives_restart_without_exposing_cookie(tmp_path):
    key=Fernet.generate_key().decode()

    async def create():
        manager=MultiAccountSessionManager(tmp_path / "sessions.json", key, lambda cookies, proxy_url="": FakeClient(cookies))
        await manager.put_session("a", "token-a")
        await manager.put_session("b", "token-b")
        assert await manager.resolve_account("chat-1") == "a"
        await manager.close()

    asyncio.run(create())
    restored=MultiAccountSessionManager(tmp_path / "sessions.json", key, lambda cookies, proxy_url="": FakeClient(cookies))

    async def check():
        assert await restored.resolve_account("chat-1") == "a"
        assert "token-a" not in (tmp_path / "sessions.json").read_text()
        await restored.close()

    asyncio.run(check())
