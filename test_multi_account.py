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

    def factory(cookies):
        client=FakeClient(cookies)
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
    manager=MultiAccountSessionManager(tmp_path / "sessions.json", "", FakeClient)
    assert manager.enabled is False
