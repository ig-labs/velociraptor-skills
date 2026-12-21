from __future__ import annotations

import asyncio
import threading
import unittest
from dataclasses import replace

from vraptor.agent.config import ResolvedAgentExecution, ResolvedAgentRoute, RouteSet
from vraptor.analyze.limits import AnalysisLimits
from vraptor.analyze.scheduler import AnalysisLane
from vraptor.analyze.scheduler import AsyncAnalysisScheduler
from vraptor.analyze.scheduler import DynamicAnalysisQueue
from vraptor.analyze.scheduler import QueueBudget


class AsyncAnalysisSchedulerTests(unittest.IsolatedAsyncioTestCase):
    async def test_runs_multiple_lanes_with_bounded_concurrency(self):
        active = 0
        maximum_active = 0
        lock = asyncio.Lock()
        statuses = []

        async def execute(item: int) -> dict[str, object]:
            nonlocal active, maximum_active
            async with lock:
                active += 1
                maximum_active = max(maximum_active, active)
            await asyncio.sleep(0.001)
            async with lock:
                active -= 1
            return {"status": "accepted", "value": item}

        scheduler = AsyncAnalysisScheduler[int, dict[str, object]](
            max_concurrency=2,
            on_status_change=statuses.append,
        )
        results = await scheduler.run(
            [
                AnalysisLane("execution", range(3)),
                AnalysisLane("network", range(3, 6)),
            ],
            execute=execute,
        )

        self.assertEqual(sorted(result.result["value"] for result in results), list(range(6)))
        self.assertLessEqual(maximum_active, 2)
        self.assertEqual(scheduler.status.produced, 6)
        self.assertEqual(scheduler.status.completed, 6)
        self.assertEqual(scheduler.status.failed, 0)
        self.assertEqual(scheduler.status.abandoned, 0)
        self.assertEqual(scheduler.status.production_credits_in_use, 0)
        self.assertTrue(scheduler.status.source_exhausted)
        self.assertTrue(statuses)

    async def test_production_credits_bound_constructed_work(self):
        constructed: list[int] = []
        release = asyncio.Event()

        def items():
            for value in range(20):
                constructed.append(value)
                yield value

        async def execute(item: int) -> dict[str, object]:
            await release.wait()
            return {"status": "accepted", "value": item}

        scheduler = AsyncAnalysisScheduler[int, dict[str, object]](
            max_concurrency=2,
            prefetch=1,
        )
        task = asyncio.create_task(
            scheduler.run([AnalysisLane("execution", items())], execute=execute)
        )
        for _ in range(100):
            if scheduler.status.active == 2:
                break
            await asyncio.sleep(0.001)
        self.assertEqual(scheduler.status.active, 2)
        self.assertLessEqual(len(constructed), 3)
        self.assertLessEqual(scheduler.status.production_credits_in_use, 3)
        release.set()
        await task

    async def test_terminal_failure_stops_production_without_losing_accounting(self):
        release_failure = asyncio.Event()

        async def execute(item: int) -> dict[str, object]:
            if item == 0:
                release_failure.set()
                return {"status": "failed", "value": item}
            await asyncio.sleep(0.001)
            return {"status": "accepted", "value": item}

        scheduler = AsyncAnalysisScheduler[int, dict[str, object]](
            max_concurrency=2,
            prefetch=1,
        )
        results = await scheduler.run(
            [AnalysisLane("execution", range(100))],
            execute=execute,
            stop_when=lambda result: result["status"] == "failed",
        )

        self.assertTrue(release_failure.is_set())
        self.assertTrue(scheduler.status.stop_requested)
        self.assertEqual(scheduler.status.failed, 1)
        self.assertEqual(
            scheduler.status.produced,
            scheduler.status.completed + scheduler.status.abandoned,
        )
        self.assertEqual(scheduler.status.production_credits_in_use, 0)
        self.assertTrue(any(result.result["status"] == "failed" for result in results))

    async def test_each_source_iterator_stays_on_one_thread(self):
        threads: dict[str, set[int]] = {"execution": set(), "network": set()}

        def items(lane_id: str):
            for value in range(3):
                threads[lane_id].add(threading.get_ident())
                yield value

        async def execute(item: int) -> dict[str, object]:
            return {"status": "accepted", "value": item}

        scheduler = AsyncAnalysisScheduler[int, dict[str, object]](max_concurrency=2)
        await scheduler.run(
            [
                AnalysisLane("execution", items("execution")),
                AnalysisLane("network", items("network")),
            ],
            execute=execute,
        )

        self.assertEqual(len(threads["execution"]), 1)
        self.assertEqual(len(threads["network"]), 1)

    async def test_dynamic_artifact_lanes_share_one_global_credit_limit(self):
        release = asyncio.Event()
        active = 0
        maximum_active = 0

        async def execute(item: int) -> dict[str, object]:
            nonlocal active, maximum_active
            active += 1
            maximum_active = max(maximum_active, active)
            await release.wait()
            active -= 1
            return {"status": "accepted", "value": item}

        queue = DynamicAnalysisQueue[int, dict[str, object]](
            max_concurrency=2,
            prefetch=1,
            lane_queue_size=1,
        )
        submissions = [
            asyncio.create_task(
                queue.submit(
                    "execution" if item % 2 == 0 else "network",
                    item,
                    execute=execute,
                )
            )
            for item in range(10)
        ]
        for _ in range(100):
            if queue.status.active == 2:
                break
            await asyncio.sleep(0.001)

        self.assertEqual(queue.status.active, 2)
        self.assertLessEqual(queue.status.production_credits_in_use, 3)
        self.assertEqual(queue.status.source_count, 2)
        release.set()
        results = await asyncio.gather(*submissions)
        await queue.close()

        self.assertEqual(sorted(result["value"] for result in results), list(range(10)))
        self.assertLessEqual(maximum_active, 2)
        self.assertEqual(queue.status.completed, 10)
        self.assertEqual(queue.status.production_credits_in_use, 0)
        self.assertTrue(queue.status.source_exhausted)

    async def test_dynamic_queue_propagates_worker_error_and_still_closes(self):
        async def execute(_item: int) -> dict[str, object]:
            raise ValueError("invalid analysis work")

        queue = DynamicAnalysisQueue[int, dict[str, object]](max_concurrency=1)
        with self.assertRaisesRegex(ValueError, "invalid analysis work"):
            await queue.submit("execution", 1, execute=execute)

        async def successful(item: int) -> dict[str, object]:
            return {"status": "accepted", "value": item}

        result = await asyncio.wait_for(
            queue.submit("execution", 2, execute=successful), timeout=2,
        )
        self.assertEqual(result["value"], 2)
        await queue.close()

        self.assertEqual(queue.status.completed, 2)
        self.assertEqual(queue.status.failed, 1)
        self.assertEqual(queue.status.production_credits_in_use, 0)

    async def test_dynamic_queue_cancelled_queued_future_is_abandoned(self):
        release = asyncio.Event()
        executed: list[int] = []

        async def execute(item: int) -> dict[str, object]:
            executed.append(item)
            if item == 1:
                await release.wait()
            return {"status": "accepted", "value": item}

        queue = DynamicAnalysisQueue[int, dict[str, object]](
            max_concurrency=1,
            prefetch=1,
            max_inflight_weight=10,
        )
        first = asyncio.create_task(
            queue.submit("one", 1, execute=execute, weight=4)
        )
        for _ in range(100):
            if queue.status.active == 1:
                break
            await asyncio.sleep(0.001)
        cancelled = await queue.enqueue("two", 2, execute=execute, weight=5)
        cancelled.cancel()
        release.set()
        await first
        await queue.close()

        self.assertEqual(executed, [1])
        self.assertEqual(queue.status.abandoned, 1)
        self.assertEqual(queue.status.production_credits_in_use, 0)
        self.assertEqual(queue.status.production_weight_in_use, 0)

    async def test_abort_during_graceful_close_preserves_only_delivered_work(self):
        entered = asyncio.Event()
        interrupted = asyncio.Event()
        executed = []

        async def execute(item):
            executed.append(item)
            if item == "active":
                entered.set()
                try:
                    await asyncio.Event().wait()
                except asyncio.CancelledError:
                    interrupted.set()
                    # Some providers normalize cancellation to a return value.
                    return "cancelled by provider"
            return item

        queue = DynamicAnalysisQueue(max_concurrency=1, prefetch=1, max_inflight_weight=2)
        saved = await queue.enqueue("first", "accepted", execute=execute)
        self.assertEqual(await saved, "accepted")
        active = await queue.enqueue("one", "active", execute=execute)
        await entered.wait()
        queued = await queue.enqueue("two", "queued", execute=execute)
        waiting = asyncio.create_task(queue.enqueue("three", "waiting", execute=execute))
        closing = asyncio.create_task(queue.close())
        await asyncio.sleep(0)
        self.assertFalse(waiting.done())
        await asyncio.wait_for(queue.abort(), timeout=1)
        await asyncio.wait_for(closing, timeout=1)
        await queue.close()
        self.assertTrue(interrupted.is_set())
        self.assertEqual(saved.result(), "accepted")
        self.assertTrue(active.cancelled())
        self.assertTrue(queued.cancelled())
        with self.assertRaisesRegex(RuntimeError, "closing"):
            await waiting
        self.assertEqual(executed, ["accepted", "active"])
        status = queue.status
        self.assertEqual((status.produced, status.completed, status.abandoned), (3, 1, 2))
        self.assertEqual((status.active, status.queued, status.failed), (0, 0, 0))
        self.assertEqual((status.production_weight_in_use, status.production_credits_in_use), (0, 0))
        self.assertTrue(status.stop_requested)

    async def test_abort_releases_admission_waiting_on_weight(self):
        entered = asyncio.Event()

        async def slow(_item):
            entered.set()
            await asyncio.Event().wait()

        queue = DynamicAnalysisQueue(max_concurrency=2, max_inflight_weight=2)
        active = await queue.enqueue("one", 1, execute=slow, weight=2)
        await entered.wait()
        waiting = asyncio.create_task(queue.enqueue("two", 2, execute=slow, weight=2))
        await asyncio.sleep(0)
        self.assertFalse(waiting.done())
        await asyncio.wait_for(queue.abort(), timeout=1)
        with self.assertRaisesRegex(RuntimeError, "closing"):
            await asyncio.wait_for(waiting, timeout=1)
        self.assertTrue(active.cancelled())
        self.assertEqual(queue.status.produced, 1)
        self.assertEqual(queue.status.production_weight_in_use, 0)
        self.assertEqual(queue.status.production_credits_in_use, 0)
        await queue.abort()

    async def test_dynamic_queue_bounds_inflight_weight(self):
        release = asyncio.Event()

        async def execute(item: int) -> dict[str, object]:
            await release.wait()
            return {"status": "accepted", "value": item}

        queue = DynamicAnalysisQueue[int, dict[str, object]](
            max_concurrency=2,
            prefetch=1,
            max_inflight_weight=10,
        )
        first = asyncio.create_task(
            queue.submit("one", 1, execute=execute, weight=7)
        )
        second = asyncio.create_task(
            queue.submit("two", 2, execute=execute, weight=7)
        )
        for _ in range(100):
            if queue.status.active == 1:
                break
            await asyncio.sleep(0.001)
        self.assertEqual(queue.status.active, 1)
        self.assertEqual(queue.status.production_weight_in_use, 7)
        release.set()
        await asyncio.gather(first, second)
        await queue.close()
        self.assertEqual(queue.status.production_weight_in_use, 0)

    def test_operation_budgets_count_each_bound_profile_and_the_default_once(self):
        def profile(name, concurrency):
            return ResolvedAgentExecution(ResolvedAgentRoute(
                provider="openai", model="synthetic", protocol="responses",
                execution_profile=name, max_concurrency=concurrency,
            ))

        fallback = profile("fallback", 5)
        triage = profile("triage", 2)
        assessment = profile("assessment", 1)
        routes = {"high-volume": triage, "reasoning": assessment, "synthesis": assessment, "planner": assessment}
        spec = replace(fallback, route_set=RouteSet(fallback, routes, configured=True))
        triage_limits = AnalysisLimits(maximum_evidence_tokens_per_item=10_000)
        assessment_limits = AnalysisLimits(maximum_evidence_tokens_per_item=30_000)
        limits = replace(
            triage_limits,
            by_route={name: triage_limits if member is triage else assessment_limits for name, member in routes.items()},
            default_limits=AnalysisLimits(maximum_evidence_tokens_per_item=7_000),
        )

        status = DynamicAnalysisQueue.for_execution(spec, limits).status
        self.assertEqual(status.production_credit_limit, (5 + 1) + (2 + 1) + (1 + 1))
        self.assertEqual(status.production_weight_limit, 5 * 7_000 + 2 * 10_000 + 1 * 30_000)

    async def test_weight_backpressure_isolated_by_profile(self):
        budget = QueueBudget("analysis", max_concurrency=2, max_inflight_weight=10)
        queue = DynamicAnalysisQueue(
            max_concurrency=1,
            route_limits={
                "reasoning": budget,
                "synthesis": budget,
                "high-volume": QueueBudget("triage", max_concurrency=1, max_inflight_weight=4),
            },
        )
        self.addAsyncCleanup(queue.abort)
        entered = asyncio.Event()
        release = asyncio.Event()

        async def execute(item):
            if item == "assessment":
                entered.set()
                await release.wait()
            return item

        assessment = await queue.enqueue("artifact", "assessment", route="reasoning", weight=8, execute=execute)
        await asyncio.wait_for(entered.wait(), timeout=2)
        waiting = asyncio.create_task(
            queue.enqueue("artifact", "summary", route="synthesis", weight=3, execute=execute)
        )
        # Same artifact lane, independent worker and weight budget.
        result = await asyncio.wait_for(
            queue.submit("artifact", "chunk", route="high-volume", weight=4, execute=execute), timeout=2
        )
        self.assertEqual(result, "chunk")
        self.assertFalse(waiting.done())
        release.set()
        self.assertEqual(await assessment, "assessment")
        summary = await asyncio.wait_for(waiting, timeout=2)
        self.assertEqual(await summary, "summary")
        await queue.close()
        self.assertEqual(queue.status.completed, 3)
        self.assertEqual(queue.status.production_weight_in_use, 0)

    async def test_routes_with_one_profile_share_workers_and_prefetch_credits(self):
        budget = QueueBudget("analysis", max_concurrency=1, max_inflight_weight=20)
        queue = DynamicAnalysisQueue(
            max_concurrency=3, prefetch=1, route_limits={"reasoning": budget, "synthesis": budget}
        )
        self.addAsyncCleanup(queue.abort)
        entered = asyncio.Event()
        release = asyncio.Event()
        started = []

        async def execute(item):
            started.append(item)
            if item == 1:
                entered.set()
                await release.wait()
            return item

        active = await queue.enqueue("a", 1, route="reasoning", execute=execute)
        await asyncio.wait_for(entered.wait(), timeout=2)
        queued = await queue.enqueue("b", 2, route="synthesis", execute=execute)
        third = asyncio.create_task(queue.enqueue("c", 3, route="synthesis", execute=execute))
        await asyncio.sleep(0)
        self.assertEqual(started, [1])
        self.assertFalse(third.done())
        self.assertEqual(queue.status.production_credits_in_use, 2)
        release.set()
        third_result = await asyncio.wait_for(third, timeout=2)
        self.assertEqual(await asyncio.gather(active, queued, third_result), [1, 2, 3])
        await queue.close()
        self.assertEqual(queue.status.production_credits_in_use, 0)

    async def test_abort_releases_each_profile_and_waiting_producers(self):
        routes = ("high-volume", "synthesis")
        queue = DynamicAnalysisQueue(
            max_concurrency=1,
            route_limits={
                route: QueueBudget(route, max_concurrency=1, max_inflight_weight=2) for route in routes
            },
        )
        self.addAsyncCleanup(queue.abort)
        entered = {route: asyncio.Event() for route in routes}
        never = asyncio.Event()

        async def execute(route):
            entered[route].set()
            await never.wait()

        active = [
            await queue.enqueue("artifact", route, route=route, weight=2, execute=execute)
            for route in routes
        ]
        await asyncio.wait_for(asyncio.gather(*(event.wait() for event in entered.values())), timeout=2)
        waiting = [
            asyncio.create_task(queue.enqueue("artifact", route, route=route, weight=2, execute=execute))
            for route in routes
        ]
        await asyncio.sleep(0)
        self.assertTrue(all(not task.done() for task in waiting))
        await asyncio.wait_for(queue.abort(), timeout=2)
        for task in waiting:
            with self.assertRaisesRegex(RuntimeError, "closing"):
                await asyncio.wait_for(task, timeout=2)
        self.assertTrue(all(future.cancelled() for future in active))
        self.assertEqual(queue.status.abandoned, 2)
        self.assertEqual(queue.status.production_credits_in_use, 0)
        self.assertEqual(queue.status.production_weight_in_use, 0)


if __name__ == "__main__":
    unittest.main()
