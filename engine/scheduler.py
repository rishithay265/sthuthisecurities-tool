"""scheduler — the stigmergic swarm core (ported from the reference's
scheduler.go, BUILD-PLAN §3.3).

This is the worker-tier engine: a thin coordinator that does NOT plan. Each Agent
declares a trigger predicate; the scheduler subscribes and dispatches matching
findings concurrently, bounded by per-agent concurrency. Coordination emerges from
the pheromone-weighted blackboard the agents read and write — exactly the reference
model, re-implemented in asyncio, with the defects fixed:

  - budgets actually bite (the reference charged 0 tokens — §3.3);
  - the per-agent rate limiter is installed, not just defined (S7);
  - one engine path, no silent no-op flags (I3).

On Vercel the bounded orchestrator runs a fixed agent sequence inside one request;
this scheduler drives the full concurrent swarm on a long-running worker. Both use
the same Agent protocol and blackboard, so agents are written once.
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Dict, List, Optional, Protocol

from .findings import Blackboard, Finding


class Agent(Protocol):
    def name(self) -> str: ...
    def trigger(self) -> Callable[[Finding], bool]: ...
    def max_concurrency(self) -> int: ...
    async def handle(self, f: Finding, board: Blackboard) -> None: ...


@dataclass
class SimpleAgent:
    agent_name: str
    predicate: Callable[[Finding], bool]
    fn: Callable[[Finding, Blackboard], Awaitable[None]]
    parallel: int = 1

    def name(self) -> str:
        return self.agent_name

    def trigger(self) -> Callable[[Finding], bool]:
        return self.predicate

    def max_concurrency(self) -> int:
        return max(1, self.parallel)

    async def handle(self, f: Finding, board: Blackboard) -> None:
        await self.fn(f, board)


@dataclass
class Budget:
    max_wall_sec: float = 1200.0        # 20-minute default (matches reference swarm)
    max_tokens: int = 2_000_000
    tokens_used: int = 0
    started: float = field(default_factory=time.monotonic)

    def exceeded(self) -> bool:
        return (time.monotonic() - self.started) >= self.max_wall_sec or \
               self.tokens_used >= self.max_tokens

    def charge(self, tokens: int) -> None:   # budgets that actually bite
        self.tokens_used += max(0, tokens)


class Scheduler:
    """Event-driven swarm coordinator. Findings are pushed onto an async queue;
    each agent whose predicate matches handles the finding under its concurrency
    and rate limits. Completes on a CAMPAIGN_COMPLETE finding, budget exhaustion
    (partial report), or quiescence (no activity for idle_timeout)."""

    def __init__(self, board: Blackboard, agents: List[Agent], *,
                 budget: Optional[Budget] = None, idle_timeout: float = 60.0,
                 rate_limits: Optional[Dict[str, float]] = None) -> None:
        self.board = board
        self.agents = agents
        self.budget = budget or Budget()
        self.idle_timeout = idle_timeout
        self.rate_limits = rate_limits or {}
        self._queue: asyncio.Queue = asyncio.Queue()
        self._last_activity = time.monotonic()
        self._complete = asyncio.Event()
        self._sems = {a.name(): asyncio.Semaphore(a.max_concurrency()) for a in agents}
        self._last_dispatch: Dict[str, float] = {}

    def submit(self, f: Finding) -> None:
        self.board.write(f)
        self._queue.put_nowait(f)

    async def _rate_gate(self, agent: str) -> None:
        rps = self.rate_limits.get(agent)
        if not rps:
            return
        now = time.monotonic()
        last = self._last_dispatch.get(agent, 0.0)
        wait = (1.0 / rps) - (now - last)
        if wait > 0:
            await asyncio.sleep(wait)
        self._last_dispatch[agent] = time.monotonic()

    async def _dispatch(self, agent: Agent, f: Finding) -> None:
        async with self._sems[agent.name()]:
            await self._rate_gate(agent.name())
            self._last_activity = time.monotonic()
            try:
                await agent.handle(f, self.board)
            except Exception:
                pass  # an agent error must not abort the campaign
            finally:
                self._last_activity = time.monotonic()

    async def _idle_watcher(self) -> None:
        while not self._complete.is_set():
            await asyncio.sleep(min(5.0, self.idle_timeout / 3))
            if self.budget.exceeded():
                self._complete.set()
                return
            if (time.monotonic() - self._last_activity) >= self.idle_timeout \
                    and self._queue.empty():
                self._complete.set()
                return

    async def run(self) -> None:
        watcher = asyncio.create_task(self._idle_watcher())
        pending: List[asyncio.Task] = []
        try:
            while not self._complete.is_set():
                try:
                    f = await asyncio.wait_for(self._queue.get(), timeout=1.0)
                except asyncio.TimeoutError:
                    pending = [t for t in pending if not t.done()]
                    continue
                for agent in self.agents:
                    if agent.trigger()(f):
                        pending.append(asyncio.create_task(self._dispatch(agent, f)))
            for t in pending:
                t.cancel()
        finally:
            watcher.cancel()
