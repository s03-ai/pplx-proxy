"""Per-account Perplexity session isolation for the external proxy."""

from __future__ import annotations

import asyncio
import json
import os
import time
from pathlib import Path
from typing import Any, Callable

from cryptography.fernet import Fernet, InvalidToken


class MultiAccountDisabled(RuntimeError):
    """Raised when multi-account mode has not been configured safely."""


class MultiAccountSessionManager:
    """Keep encrypted cookies and live clients isolated by account ID."""

    def __init__(self, store_path: Path, encryption_key: str, client_factory: Callable[[dict[str, str]], Any]):
        self.store_path=store_path
        self.client_factory=client_factory
        self._fernet=Fernet(encryption_key.encode()) if encryption_key else None
        self._records: dict[str, dict[str, Any]]={}
        self._clients: dict[str, Any]={}
        self._locks: dict[str, asyncio.Lock]={}
        self._store_lock=asyncio.Lock()
        self._load()

    @property
    def enabled(self) -> bool:
        return self._fernet is not None

    def _load(self) -> None:
        if not self.enabled or not self.store_path.exists():
            return
        try:
            raw=json.loads(self.store_path.read_text(encoding="utf-8"))
            self._records=raw if isinstance(raw, dict) else {}
        except (OSError, json.JSONDecodeError):
            self._records={}

    def _save(self) -> None:
        if not self.enabled:
            raise MultiAccountDisabled("multi-account session storage is not configured")
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        temp=self.store_path.with_suffix(f"{self.store_path.suffix}.tmp")
        payload=json.dumps(self._records, ensure_ascii=False)
        fd=os.open(temp, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            output.write(payload)
        temp.replace(self.store_path)
        os.chmod(self.store_path, 0o600)

    def _lock_for(self, account_id: str) -> asyncio.Lock:
        return self._locks.setdefault(account_id, asyncio.Lock())

    @staticmethod
    def _cookie_dict(session_token: str) -> dict[str, str]:
        value=str(session_token or "").strip()
        if not value:
            raise ValueError("session_token is required")
        return {"__Secure-next-auth.session-token": value}

    async def put_session(self, account_id: str, session_token: str) -> dict[str, Any]:
        if not self.enabled:
            raise MultiAccountDisabled("multi-account session storage is not configured")
        aid=str(account_id or "").strip()
        if not aid:
            raise ValueError("account_id is required")
        cookies=self._cookie_dict(session_token)
        client=self.client_factory(cookies)
        await client.init()
        client.sync_cookies_from_session()
        cookies=dict(client.cookies)
        encrypted=self._fernet.encrypt(json.dumps(cookies, ensure_ascii=False).encode()).decode()
        async with self._store_lock:
            self._records[aid]={"cookie": encrypted, "updated_at": time.time(), "state": "active"}
            self._save()
            old=self._clients.pop(aid, None)
            if old is not None and old is not client:
                await old.close()
            self._clients[aid]=client
        return {"account_id": aid, "state": "active", "updated_at": self._records[aid]["updated_at"]}

    def _decrypt(self, account_id: str) -> dict[str, str]:
        if not self.enabled:
            raise MultiAccountDisabled("multi-account session storage is not configured")
        record=self._records.get(account_id)
        if not record or not record.get("cookie"):
            raise KeyError(account_id)
        try:
            raw=self._fernet.decrypt(str(record["cookie"]).encode())
            cookies=json.loads(raw.decode())
        except (InvalidToken, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("stored Perplexity session is invalid") from exc
        if not isinstance(cookies, dict) or not cookies.get("__Secure-next-auth.session-token"):
            raise ValueError("stored Perplexity session is missing its session token")
        return {str(k): str(v) for k, v in cookies.items() if k and v}

    async def get_client(self, account_id: str):
        aid=str(account_id or "").strip()
        if not aid:
            raise ValueError("account_id is required")
        async with self._lock_for(aid):
            client=self._clients.get(aid)
            if client is None:
                client=self.client_factory(self._decrypt(aid))
                await client.init()
                self._clients[aid]=client
            return client

    async def health(self, account_id: str) -> dict[str, Any]:
        client=await self.get_client(account_id)
        return {
            "account_id": str(account_id),
            "state": "active",
            "cookie_age_seconds": max(0, int(time.time()-float(self._records[str(account_id)].get("updated_at", time.time())))),
            "models_available": True,
            "session_initialized": bool(client.session),
        }

    def list_accounts(self) -> list[dict[str, Any]]:
        return [
            {"account_id": aid, "state": rec.get("state", "unknown"), "updated_at": rec.get("updated_at")}
            for aid, rec in sorted(self._records.items())
        ]

    async def close(self) -> None:
        clients=list(self._clients.values())
        self._clients.clear()
        for client in clients:
            await client.close()
