"""scheduler — the stigmergic swarm core (ported from the reference's
scheduler.go, BUILD-PLAN §3.3), and the REAL execution path used by the engine.

A thin coordinator that does NOT plan. Agents declare a trigger predicate over
events; the scheduler dispatches matching events concurrently, bounded by per-agent
concurrency and an installed rate limiter. Coordination emerges from the events
agents emit onto the shared queue — exactly the reference model, re-implemented in
asyncio, with its defects fixed (budgets that bite, rate limiter actually wired,
one path with no silent no-op flags — I3/S7).

Events are generic coordination signals; vulnerability *findings* are written to
the blackboard by agents, so control traffic never pollutes the results.
Completion: an explicit "campaign_complete" event, budget exhaustion, or
quiescence (no in-flight work and queue empty for idle_timeout).
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional


@dataclass
class Event:
    type: str
    payload: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SimpleAgent:
    agent_name: str
    predicate: Callable[[Event], bool]
    fn: Callable[[Event], Awaitable[None]]
    parallel: int = 1

    def name(self) -> str:
        return self.agent_name

    def trigger(self) -> Callable[[Event], bool]:
        return self.predicate

    def max_concurrency(self) -> int:
        return max(1, self.parallel)

    async def handle(self, e: Event) -> None:
        await self.fn(e)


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
    def __init__(self, agents: List[SimpleAgent], *, budget: Optional[Budget] = None,
                 idle_timeout: float = 20.0,
                 rate_limits: Optional[Dict[str, float]] = None) -> None:
        self.agents = agents
        self.budget = budget or Budget()
        self.idle_timeout = idle_timeout
        self.rate_limits = rate_limits or {}
        self._queue: "asyncio.Queue[Event]" = asyncio.Queue()
        self._last_activity = time.monotonic()
        self._in_flight = 0
        self._complete = asyncio.Event()
        self._sems = {a.name(): asyncio.Semaphore(a.max_concurrency()) for a in agents}
        self._last_dispatch: Dict[str, float] = {}

    def submit(self, e: Event) -> None:
        if e.type == "campaign_complete":
            self._complete.set()
            return
        self._queue.put_nowait(e)

    async def _rate_gate(self, agent: str) -> None:
        rps = self.rate_limits.get(agent)
        if not rps:
            return
        now = time.monotonic()
        wait = (1.0 / rps) - (now - self._last_dispatch.get(agent, 0.0))
        if wait > 0:
            await asyncio.sleep(wait)
        self._last_dispatch[agent] = time.monotonic()

    async def _dispatch(self, agent: SimpleAgent, e: Event) -> None:
        async with self._sems[agent.name()]:
            await self._rate_gate(agent.name())
            self._in_flight += 1
            self._last_activity = time.monotonic()
            try:
                await agent.handle(e)
            except Exception:
                pass  # an agent error must never abort the campaign
            finally:
                self._in_flight -= 1
                self._last_activity = time.monotonic()

    async def _idle_watcher(self) -> None:
        step = max(0.2, min(2.0, self.idle_timeout / 4))
        while not self._complete.is_set():
            await asyncio.sleep(step)
            if self.budget.exceeded():
                self._complete.set()
                return
            idle = (time.monotonic() - self._last_activity) >= self.idle_timeout
            if idle and self._queue.empty() and self._in_flight == 0:
                self._complete.set()
                return

    async def run(self) -> None:
        watcher = asyncio.create_task(self._idle_watcher())
        pending: List[asyncio.Task] = []
        try:
            while not self._complete.is_set():
                try:
                    e = await asyncio.wait_for(self._queue.get(), timeout=0.5)
                except asyncio.TimeoutError:
                    pending = [t for t in pending if not t.done()]
                    continue
                for agent in self.agents:
                    if agent.trigger()(e):
                        pending.append(asyncio.create_task(self._dispatch(agent, e)))
        finally:
            watcher.cancel()
            for t in pending:
                if not t.done():
                    t.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
