"""The ONLY HTTP client in the codebase (BUILD-PLAN invariant I1).

Every request and every redirect hop is validated through netgate before a
packet leaves. Redirects are followed manually so each hop is re-checked
(closes report finding S3: the reference followed redirects anywhere once
``--follow`` was set). Built on httpx.AsyncClient with redirects disabled at
the transport level.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import httpx

from . import netgate
from .netgate import Scope


@dataclass
class Exchange:
    """A recorded request/response pair — evidence, tagged untrusted."""
    method: str
    url: str
    status: int
    request_headers: Dict[str, str]
    response_headers: Dict[str, str]
    body_snippet: str
    elapsed_ms: float
    redirect_chain: List[str] = field(default_factory=list)
    provenance: str = "untrusted"


class ScopedClient:
    MAX_REDIRECTS = 5
    MAX_BODY = 200_000  # cap captured body to keep memory/report sane

    def __init__(self, scope: Scope, *, timeout: float = 15.0, resolve: bool = True):
        self._scope = scope
        self._resolve = resolve
        self._client = httpx.AsyncClient(
            follow_redirects=False,
            timeout=timeout,
            verify=True,
            headers={"User-Agent": "SthuthiSecurities/0.1 (authorized-assessment)"},
        )

    async def __aenter__(self) -> "ScopedClient":
        return self

    async def __aexit__(self, *exc) -> None:
        await self._client.aclose()

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        cookies: Optional[Dict[str, str]] = None,
        data=None,
        json=None,
    ) -> Exchange:
        chain: List[str] = []
        current = url
        for _ in range(self.MAX_REDIRECTS + 1):
            netgate.guard(current, self._scope, resolve=self._resolve)  # raises if out of scope
            import time
            # Identity isolation: never let httpx's shared cookie jar persist a
            # session across requests — each request carries ONLY the cookies the
            # caller passes, so identities (victim/attacker/anon) cannot bleed.
            self._client.cookies.clear()
            t0 = time.monotonic()
            resp = await self._client.request(
                method, current, headers=headers,
                cookies=cookies if cookies is not None else {}, data=data, json=json,
            )
            elapsed = (time.monotonic() - t0) * 1000.0
            loc = resp.headers.get("location")
            if resp.is_redirect and loc and self._scope.follow_redirects:
                nxt = str(resp.url.join(loc))
                chain.append(nxt)
                current = nxt
                continue  # re-validated at top of loop (I1/S3)
            body = resp.text[: self.MAX_BODY] if resp.content else ""
            return Exchange(
                method=method.upper(),
                url=current,
                status=resp.status_code,
                request_headers={k: v for k, v in (headers or {}).items()},
                response_headers=dict(resp.headers),
                body_snippet=body,
                elapsed_ms=round(elapsed, 1),
                redirect_chain=chain,
            )
        raise netgate.ScopeViolation(f"too many redirects from {url}")

    async def get(self, url: str, **kw) -> Exchange:
        return await self.request("GET", url, **kw)

    async def post(self, url: str, **kw) -> Exchange:
        return await self.request("POST", url, **kw)
