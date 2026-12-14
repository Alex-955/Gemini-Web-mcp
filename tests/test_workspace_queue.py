import asyncio
import threading

import pytest

from gemini_local_mcp import server


async def test_workspace_queue_is_fifo_and_discards_cancelled_waiters():
    queue = server.WorkspaceQueue()
    order = []

    async def call(number, queued):
        queued.set()
        async with queue.slot():
            order.append(number)

    async with queue.slot():
        tasks = []
        for number in range(3):
            queued = asyncio.Event()
            tasks.append(asyncio.create_task(call(number, queued)))
            await queued.wait()
        tasks[1].cancel()
        with pytest.raises(asyncio.CancelledError):
            await tasks[1]
        assert order == []
    await asyncio.gather(tasks[0], tasks[2])
    assert order == [0, 2]


async def test_queue_wait_timeout_does_not_start_the_operation(monkeypatch):
    monkeypatch.setattr(server, "WORKSPACE_QUEUE_TIMEOUT_SECONDS", 0.01)
    queue = server.WorkspaceQueue()
    async with queue.slot():
        with pytest.raises(TimeoutError, match="waiting in the queue"):
            async with queue.slot():
                pytest.fail("timed-out request started")
    async with queue.slot():
        pass


async def test_workspace_queue_bounds_pending_requests(monkeypatch):
    monkeypatch.setattr(server, "MAX_WAITING_WORKSPACE_REQUESTS", 1)
    queue = server.WorkspaceQueue()
    queued = asyncio.Event()

    async def call():
        queued.set()
        async with queue.slot():
            pass

    async with queue.slot():
        pending = asyncio.create_task(call())
        await queued.wait()
        with pytest.raises(TimeoutError, match="queue is full"):
            async with queue.slot():
                pytest.fail("unexpected request started")
    await pending


async def test_cancelled_running_thread_keeps_its_slot_until_cleanup():
    queue = server.WorkspaceQueue()
    loop = asyncio.get_running_loop()
    entered = asyncio.Event()
    waiting = asyncio.Event()
    release = threading.Event()
    cancellation = threading.Event()
    order = []

    def operation():
        loop.call_soon_threadsafe(entered.set)
        assert release.wait(5)
        order.append("cleaned up")

    async def first():
        async with queue.slot():
            await server._run_in_thread(operation, cancellation=cancellation)

    async def second():
        waiting.set()
        async with queue.slot():
            order.append("second started")

    running = asyncio.create_task(first())
    try:
        await asyncio.wait_for(entered.wait(), timeout=3)
        running.cancel()
        assert await asyncio.to_thread(cancellation.wait, 3)
        next_call = asyncio.create_task(second())
        await waiting.wait()
        assert order == []
    finally:
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await running
    await next_call
    assert order == ["cleaned up", "second started"]
