import asyncio
import hashlib
import threading

from fastmcp import Client
import pytest

from gemini_local_mcp.config import parse_settings
from gemini_local_mcp.server import create_stdio_mcp
from gemini_local_mcp import worker


async def test_mcp_timeout_cancels_prepared_write_before_publish(tmp_path, monkeypatch):
    settings = parse_settings({"host": "127.0.0.1", "port": 18792, "public_url": "https://mcp.example.invalid",
                               "workspaces": [{"id": "project", "path": str(tmp_path), "access": "read_write", "terminal": True}]})
    target = tmp_path / "item.txt"
    target.write_text("old")
    prepared = threading.Event()
    release = threading.Event()
    finished = threading.Event()
    seen = []
    original_operate = worker.operate_file_mode
    original_write = worker.write_data

    def observe(root, request, *, cancel_event=None):
        if request.get("text") == "attempted late write":
            seen.append(cancel_event)
            try:
                return original_operate(root, request, cancel_event=cancel_event)
            finally:
                finished.set()
        return original_operate(root, request, cancel_event=cancel_event)

    def pause_prepared_write(fd, data, deadline):
        original_write(fd, data, deadline)
        if data == b"attempted late write":
            prepared.set()
            if not release.wait(3):
                raise TimeoutError("synthetic pause was not released")

    monkeypatch.setattr(worker, "operate_file_mode", observe)
    monkeypatch.setattr(worker, "write_data", pause_prepared_write)
    async with Client(create_stdio_mcp(settings), timeout=5) as client:
        try:
            with pytest.raises(Exception, match="timed out"):
                await client.call_tool("write_file", {"workspace": "project", "path": "item.txt", "text": "attempted late write",
                                                       "expected_sha256": hashlib.sha256(b"old").hexdigest()}, timeout=0.1)
            assert prepared.is_set() and seen
            assert await asyncio.to_thread(seen[0].wait, 1)
            assert target.read_text() == "old"
            # Cancellation is acknowledged, but the in-flight operation keeps
            # its lock until cleanup; an immediate retry cannot race it.
            with pytest.raises(BlockingIOError, match="active command"):
                original_operate(tmp_path, {"action": "read", "path": "item.txt"})
        finally:
            release.set()
        assert await asyncio.to_thread(finished.wait, 2)
        assert target.read_text() == "old"
        assert not list(tmp_path.glob(".mcp-write-*"))
        # A later request has its own uncancelled state and can succeed.
        await client.call_tool("write_file", {"workspace": "project", "path": "item.txt", "text": "next request",
                                               "expected_sha256": hashlib.sha256(b"old").hexdigest()})
        assert target.read_text() == "next request"
