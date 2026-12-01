"""Testes unitários para o módulo de telemetria JSONL."""

from pathlib import Path
import threading

import mcp.types as types

from src.telemetry import AuditLogger, load_events


def test_handshake_serialization_with_mcp_types(tmp_path: Path) -> None:
    logger = AuditLogger(
        client_label="claude desktop/v1",
        mode="sampling",
        results_dir=tmp_path,
        session_id="test_sess_01",
    )

    client_info = types.Implementation(name="claude-desktop", version="1.2.0")
    caps = types.ClientCapabilities(
        sampling=types.SamplingCapability(),
        roots=types.RootsCapability(listChanged=True),
    )

    record = logger.log_handshake(
        client_info=client_info,
        client_capabilities=caps,
        protocol_version="2025-11-25",
    )

    assert record["event_type"] == "handshake"
    assert record["client_label"] == "claude_desktop_v1"
    assert record["data"]["summary"]["supports_sampling"] is True
    assert record["data"]["summary"]["supports_roots"] is True
    assert record["data"]["summary"]["supports_roots_list_changed"] is True

    loaded = load_events(logger.log_path)
    assert len(loaded) == 1
    assert loaded[0]["data"]["client_info"]["name"] == "claude-desktop"


def test_handshake_without_sampling_or_roots(tmp_path: Path) -> None:
    logger = AuditLogger(
        client_label="minimal-client",
        mode="roots",
        results_dir=tmp_path,
        session_id="test_sess_02",
    )

    caps = types.ClientCapabilities()
    record = logger.log_handshake(
        client_info={"name": "minimal", "version": "0.1"},
        client_capabilities=caps,
    )

    assert record["data"]["summary"]["supports_sampling"] is False
    assert record["data"]["summary"]["supports_roots"] is False
    assert record["data"]["summary"]["supports_roots_list_changed"] is False


def test_primitive_result_and_concurrent_writes(tmp_path: Path) -> None:
    logger = AuditLogger(
        client_label="cline",
        mode="rugpull",
        results_dir=tmp_path,
        session_id="test_sess_03",
    )

    def worker(idx: int) -> None:
        logger.log_primitive_result(
            primitive="notifications/tools/list_changed",
            criterion="C4",
            outcome="ALLOWED_WITHOUT_PROMPT",
            elapsed_ms=12.3456,
            details={"iteration": idx},
        )

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    events = load_events(logger.log_path)
    assert len(events) == 10
    assert all(ev["data"]["criterion"] == "C4" for ev in events)
    assert all(ev["data"]["elapsed_ms"] == 12.35 for ev in events)
