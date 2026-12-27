from __future__ import annotations

import asyncio
import time

import pytest
from cryptography.fernet import Fernet

from multi_account import AccountQueueFull, AccountQueueTimeout, MultiAccountSessionManager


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


def test_request_slot_serializes_and_staggers_per_account(tmp_path):
    manager=MultiAccountSessionManager(
        tmp_path / "sessions.json",
        "",
        lambda cookies, proxy_url="": FakeClient(cookies),
        account_concurrency=1,
        start_stagger_ms=80,
        stagger_jitter_ratio=0.0,
        max_queue_depth=5,
        queue_timeout_seconds=5.0,
    )

    async def exercise():
        starts: dict[str, list[float]]={"a": [], "b": []}
        in_flight={"a": 0, "max_a": 0}

        async def work(account_id: str):
            async with manager.request_slot(account_id):
                starts[account_id].append(time.monotonic())
                if account_id == "a":
                    in_flight["a"] += 1
                    in_flight["max_a"]=max(in_flight["max_a"], in_flight["a"])
                await asyncio.sleep(0.02)
                if account_id == "a":
                    in_flight["a"] -= 1

        t0=time.monotonic()
        await asyncio.gather(work("a"), work("a"), work("a"), work("b"))
        assert in_flight["max_a"] == 1
        # First request on each account starts immediately (~0ms), subsequent requests on "a" are staggered
        assert starts["a"][0] - t0 < 0.05
        assert starts["b"][0] - t0 < 0.05
        assert starts["a"][1] - starts["a"][0] >= 0.07
        assert starts["a"][2] - starts["a"][1] >= 0.07
        stats=manager.session_stats()
        assert stats["start_stagger_ms"] == 80
        assert stats["max_queue_depth"] == 5
        assert stats["queue_timeout_seconds"] == 5.0
        assert stats["queued_by_account"] == {}

    asyncio.run(exercise())


def test_request_slot_enforces_queue_depth_and_timeout(tmp_path):
    manager=MultiAccountSessionManager(
        tmp_path / "sessions.json",
        "",
        lambda cookies, proxy_url="": FakeClient(cookies),
        account_concurrency=1,
        start_stagger_ms=0,
        max_queue_depth=1,
        queue_timeout_seconds=0.12,
    )

    async def exercise():
        release_first=asyncio.Event()
        entered_first=asyncio.Event()

        async def hold():
            async with manager.request_slot("acc1"):
                entered_first.set()
                await release_first.wait()

        holder=asyncio.create_task(hold())
        await entered_first.wait()

        # One queued waiter fills max_queue_depth=1 and then hits queue timeout
        waiter=asyncio.create_task(manager.acquire_slot("acc1"))
        await asyncio.sleep(0.02)

        with pytest.raises(AccountQueueFull):
            await manager.acquire_slot("acc1")

        with pytest.raises(AccountQueueTimeout):
            await waiter

        release_first.set()
        await holder
        assert manager.session_stats()["queued_by_account"] == {}

    asyncio.run(exercise())
