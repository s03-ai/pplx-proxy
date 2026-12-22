"""Per-account Perplexity session isolation for the external proxy."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Callable

from cryptography.fernet import Fernet, InvalidToken


class MultiAccountDisabled(RuntimeError):
    """Raised when multi-account mode has not been configured safely."""


class MultiAccountSessionManager:
    """Keep encrypted cookies and live clients isolated by account ID."""

    def __init__(
        self,
        store_path: Path,
        encryption_key: str,
        client_factory: Callable[[dict[str, str], str], Any],
        affinity_ttl_seconds: int | None = None,
        account_concurrency: int | None = None,
    ):
        self.store_path=store_path
        self.client_factory=client_factory
        self._fernet=Fernet(encryption_key.encode()) if encryption_key else None
        self._records: dict[str, dict[str, Any]]={}
        self._clients: dict[str, Any]={}
        self._locks: dict[str, asyncio.Lock]={}
        self._slots: dict[str, asyncio.Semaphore]={}
        self._affinity: dict[str, dict[str, Any]]={}
        self._round_robin_cursor=0
        self._affinity_ttl_seconds=max(60, int(affinity_ttl_seconds or os.getenv("PPLX_SESSION_AFFINITY_TTL_SECONDS", "1800")))
        self._account_concurrency=max(1, int(account_concurrency or os.getenv("PPLX_ACCOUNT_CONCURRENCY", "1")))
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
            if isinstance(raw, dict) and isinstance(raw.get("accounts"), dict):
                self._records=raw["accounts"]
                self._affinity=raw.get("affinity") if isinstance(raw.get("affinity"), dict) else {}
                self._round_robin_cursor=max(0, int(raw.get("next_cursor", 0) or 0))
            else:
                # Read the original single-level store written by the first
                # multi-account release.
                self._records=raw if isinstance(raw, dict) else {}
        except (OSError, json.JSONDecodeError):
            self._records={}

    def _save(self) -> None:
        if not self.enabled:
            raise MultiAccountDisabled("multi-account session storage is not configured")
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        temp=self.store_path.with_suffix(f"{self.store_path.suffix}.tmp")
        payload=json.dumps(
            {"accounts": self._records, "affinity": self._affinity, "next_cursor": self._round_robin_cursor},
            ensure_ascii=False,
        )
        fd=os.open(temp, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            output.write(payload)
        temp.replace(self.store_path)
        os.chmod(self.store_path, 0o600)

    def _lock_for(self, account_id: str) -> asyncio.Lock:
        return self._locks.setdefault(account_id, asyncio.Lock())

    @staticmethod
    def _cookie_dict(session_token: Any) -> dict[str, str]:
        if isinstance(session_token, dict):
            cookies={str(k): str(v) for k, v in session_token.items() if k and v}
            if cookies:
                return cookies
        value=str(session_token or "").strip()
        if not value:
            raise ValueError("session_token is required")
        if value.startswith("{"):
            try:
                parsed=json.loads(value)
            except json.JSONDecodeError as exc:
                raise ValueError("session_token contains invalid cookie JSON") from exc
            return MultiAccountSessionManager._cookie_dict(parsed)
        if ";" in value and "=" in value:
            cookies={}
            for part in value.split(";"):
                name, separator, cookie_value=part.strip().partition("=")
                if separator and name and cookie_value:
                    cookies[name]=cookie_value
            if cookies:
                return cookies
        return {"__Secure-next-auth.session-token": value}

    async def put_session(self, account_id: str, session_token: Any, proxy_url: str = "") -> dict[str, Any]:
        if not self.enabled:
            raise MultiAccountDisabled("multi-account session storage is not configured")
        aid=str(account_id or "").strip()
        if not aid:
            raise ValueError("account_id is required")
        cookies=self._cookie_dict(session_token)
        client=self.client_factory(cookies, str(proxy_url or "").strip())
        await client.init()
        client.sync_cookies_from_session()
        cookies=dict(client.cookies)
        encrypted=self._fernet.encrypt(
            json.dumps({"cookies": cookies, "proxy_url": str(proxy_url or "").strip()}, ensure_ascii=False).encode()
        ).decode()
        async with self._store_lock:
            self._records[aid]={"session": encrypted, "updated_at": time.time(), "state": "active"}
            self._save()
            old=self._clients.pop(aid, None)
            if old is not None and old is not client:
                await old.close()
            self._clients[aid]=client
        return {"account_id": aid, "state": "active", "updated_at": self._records[aid]["updated_at"]}

    def _decrypt_session(self, account_id: str) -> tuple[dict[str, str], str]:
        if not self.enabled:
            raise MultiAccountDisabled("multi-account session storage is not configured")
        record=self._records.get(account_id)
        encrypted=record.get("session") or record.get("cookie") if record else ""
        if not encrypted:
            raise KeyError(account_id)
        try:
            raw=self._fernet.decrypt(str(encrypted).encode())
            payload=json.loads(raw.decode())
        except (InvalidToken, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("stored Perplexity session is invalid") from exc
        if isinstance(payload, dict) and isinstance(payload.get("cookies"), dict):
            cookies=payload["cookies"]
            proxy_url=str(payload.get("proxy_url") or "")
        else:
            cookies=payload
            proxy_url=""
        if not isinstance(cookies, dict) or not cookies:
            raise ValueError("stored Perplexity session is empty")
        if not cookies.get("__Secure-next-auth.session-token") and not (
            cookies.get("pplx.session-id")
            and any(str(name).startswith("__Secure-pplx.session.") for name in cookies)
        ):
            raise ValueError("stored Perplexity session is missing supported session cookies")
        return {str(k): str(v) for k, v in cookies.items() if k and v}, proxy_url

    async def get_client(self, account_id: str):
        aid=str(account_id or "").strip()
        if not aid:
            raise ValueError("account_id is required")
        async with self._lock_for(aid):
            client=self._clients.get(aid)
            if client is None:
                cookies, proxy_url=self._decrypt_session(aid)
                client=self.client_factory(cookies, proxy_url)
                await client.init()
                self._clients[aid]=client
            return client

    def _active_account_ids(self) -> list[str]:
        now=time.time()
        return sorted(
            aid for aid, record in self._records.items()
            if record.get("state", "active") == "active"
            and float(record.get("cooldown_until", 0) or 0) <= now
        )

    @staticmethod
    def _normalise_affinity_key(value: Any) -> str:
        key=" ".join(str(value or "").split())
        if not key:
            return ""
        return key[:256]

    async def resolve_account(self, session_key: str | None = None, explicit_account_id: str | None = None) -> str:
        """Return a sticky account, or assign the next healthy account to a new session."""
        if not self.enabled:
            raise MultiAccountDisabled("multi-account session storage is not configured")
        explicit=self._normalise_affinity_key(explicit_account_id)
        raw_key=self._normalise_affinity_key(session_key)
        key=hashlib.sha256(("s03-pplx-affinity:" + raw_key).encode()).hexdigest() if raw_key else ""
        if explicit:
            if explicit not in self._records:
                raise KeyError(explicit)
            return explicit
        active=self._active_account_ids()
        if not active:
            raise MultiAccountDisabled("no active Perplexity accounts are available")
        now=time.time()
        async with self._store_lock:
            expired=[
                stored_key for stored_key, binding in self._affinity.items()
                if now-float(binding.get("last_seen_at", 0) or 0) > self._affinity_ttl_seconds
            ]
            for stored_key in expired:
                self._affinity.pop(stored_key, None)
            if key:
                binding=self._affinity.get(key)
                if binding and now-float(binding.get("last_seen_at", 0) or 0) <= self._affinity_ttl_seconds:
                    account_id=str(binding.get("account_id") or "")
                    if account_id in active:
                        binding["last_seen_at"]=now
                        self._records[account_id]["last_used_at"]=now
                        self._save()
                        return account_id
                binding=None
            account_id=active[self._round_robin_cursor % len(active)]
            self._round_robin_cursor=(self._round_robin_cursor + 1) % len(active)
            self._records[account_id]["last_used_at"]=now
            if key:
                self._affinity[key]={"account_id": account_id, "created_at": now, "last_seen_at": now}
                self._save()
            return account_id

    @asynccontextmanager
    async def request_slot(self, account_id: str):
        """Serialize work per account while allowing other accounts to proceed."""
        aid=self._normalise_affinity_key(account_id)
        slot=self._slots.setdefault(aid, asyncio.Semaphore(self._account_concurrency))
        await slot.acquire()
        try:
            yield
        finally:
            slot.release()

    def session_stats(self) -> dict[str, Any]:
        now=time.time()
        return {
            "affinity_ttl_seconds": self._affinity_ttl_seconds,
            "account_concurrency": self._account_concurrency,
            "active_accounts": self._active_account_ids(),
            "sticky_sessions": sum(
                1 for value in self._affinity.values()
                if now-float(value.get("last_seen_at", 0) or 0) <= self._affinity_ttl_seconds
            ),
        }

    async def health(self, account_id: str) -> dict[str, Any]:
        client=await self.get_client(account_id)
        return {
            "account_id": str(account_id),
            "state": "active",
            "cookie_age_seconds": max(0, int(time.time()-float(self._records[str(account_id)].get("updated_at", time.time())))),
            "models_available": True,
            "session_initialized": bool(client.session),
            "cookie_names": sorted(str(name) for name in client.cookies if name),
        }

    def list_accounts(self) -> list[dict[str, Any]]:
        return [
            {
                "account_id": aid,
                "state": rec.get("state", "unknown"),
                "updated_at": rec.get("updated_at"),
                "last_used_at": rec.get("last_used_at"),
                "cooldown_until": rec.get("cooldown_until"),
            }
            for aid, rec in sorted(self._records.items())
        ]

    async def close(self) -> None:
        clients=list(self._clients.values())
        self._clients.clear()
        for client in clients:
            await client.close()
