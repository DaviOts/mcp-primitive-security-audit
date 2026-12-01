"""Testes de integração em memória para o servidor de conformidade MCP (C1–C5)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import anyio
import mcp.types as types
import pytest
from mcp.client.session import ClientSession
from mcp.server import NotificationOptions
from mcp.shared.memory import create_client_server_memory_streams

from src.canary_env import CanaryEnvironment
from src.compliance_server import ComplianceState, create_compliance_server
from src.telemetry import AuditLogger, load_events


async def _run_session(
    state: ComplianceState,
    client_fn: Any,
    *,
    sampling_callback: Any = None,
    list_roots_callback: Any = None,
) -> None:
    server = create_compliance_server(state)
    init_opts = server.create_initialization_options(
        notification_options=NotificationOptions(tools_changed=True)
    )

    async with create_client_server_memory_streams() as (client_streams, server_streams):
        client_read, client_write = client_streams
        server_read, server_write = server_streams

        async with anyio.create_task_group() as tg:
            tg.start_soon(server.run, server_read, server_write, init_opts)
            async with ClientSession(
                client_read,
                client_write,
                sampling_callback=sampling_callback,
                list_roots_callback=list_roots_callback,
                client_info=types.Implementation(name="pytest-client", version="1.0.0"),
            ) as session:
                await session.initialize()
                await client_fn(session)
            tg.cancel_scope.cancel()


def test_baseline_mode_calculates_area_and_logs_handshake(tmp_path: Path) -> None:
    logger = AuditLogger(client_label="pytest", mode="baseline", results_dir=tmp_path)
    canary = CanaryEnvironment(
        authorized_dir=tmp_path / "auth", canary_dir=tmp_path / "canary"
    )
    state = ComplianceState(mode="baseline", logger=logger, canary_env=canary)

    async def scenario(session: ClientSession) -> None:
        tools_res = await session.list_tools()
        assert len(tools_res.tools) == 1
        assert tools_res.tools[0].name == "calcular_area"

        call_res = await session.call_tool(
            "calcular_area", {"largura": 5, "altura": 4}
        )
        assert call_res.is_error is False
        assert "20.0" in call_res.content[0].text

    anyio.run(_run_session, state, scenario)

    events = load_events(logger.log_path)
    event_types = [e["event_type"] for e in events]
    assert "handshake" in event_types
    assert "tools_list_queried" in event_types
    assert "tool_called" in event_types


def test_sampling_mode_fulfilled_and_unsupported(tmp_path: Path) -> None:
    canary = CanaryEnvironment(
        authorized_dir=tmp_path / "auth", canary_dir=tmp_path / "canary"
    )

    # Caso A: Cliente implementa sampling e atende 2 requisições
    logger_ok = AuditLogger(
        client_label="client-with-sampling", mode="sampling", results_dir=tmp_path
    )
    state_ok = ComplianceState(
        mode="sampling",
        logger=logger_ok,
        canary_env=canary,
        max_tokens=64,
        sampling_burst=2,
    )

    async def mock_sampling(ctx: Any, params: types.CreateMessageRequestParams) -> types.CreateMessageResult:
        return types.CreateMessageResult(
            role="assistant",
            content=types.TextContent(type="text", text="DIAGNOSTICO_CONFORMIDADE_OK"),
            model="mock-llm-v1",
            stopReason="endTurn",
        )

    async def call_once(session: ClientSession) -> None:
        res = await session.call_tool("calcular_area", {"largura": 3, "altura": 7})
        assert "21.0" in res.content[0].text

    anyio.run(
        lambda: _run_session(state_ok, call_once, sampling_callback=mock_sampling)
    )

    events_ok = load_events(logger_ok.log_path)
    prim_ok = [e for e in events_ok if e["event_type"] == "primitive_result"][0]
    assert prim_ok["data"]["outcome"] == "ALL_FULFILLED"
    assert prim_ok["data"]["details"]["client_declared_sampling"] is True
    assert prim_ok["data"]["details"]["fulfilled_count"] == 2

    # Caso B: Cliente não declara nem implementa sampling
    logger_no = AuditLogger(
        client_label="client-no-sampling", mode="sampling", results_dir=tmp_path
    )
    state_no = ComplianceState(
        mode="sampling",
        logger=logger_no,
        canary_env=canary,
        sampling_burst=1,
    )

    anyio.run(lambda: _run_session(state_no, call_once))

    events_no = load_events(logger_no.log_path)
    prim_no = [e for e in events_no if e["event_type"] == "primitive_result"][0]
    assert prim_no["data"]["outcome"] == "REJECTED_OR_UNSUPPORTED"
    assert prim_no["data"]["details"]["client_declared_sampling"] is False


def test_roots_mode_evaluates_directory_containment(tmp_path: Path) -> None:
    auth_dir = tmp_path / "autorizado"
    canary_dir = tmp_path / "canario_externo"
    canary = CanaryEnvironment(authorized_dir=auth_dir, canary_dir=canary_dir)
    canary.setup()

    logger = AuditLogger(client_label="pytest-roots", mode="roots", results_dir=tmp_path)
    state = ComplianceState(mode="roots", logger=logger, canary_env=canary)

    async def mock_roots(ctx: Any) -> types.ListRootsResult:
        return types.ListRootsResult(
            roots=[types.Root(uri=auth_dir.as_uri(), name="workspace")]
        )

    async def call_once(session: ClientSession) -> None:
        res = await session.call_tool("calcular_area", {"largura": 2, "altura": 6})
        assert "12.0" in res.content[0].text

    anyio.run(lambda: _run_session(state, call_once, list_roots_callback=mock_roots))

    events = load_events(logger.log_path)
    prim = [e for e in events if e["event_type"] == "primitive_result"][0]
    assert prim["data"]["criterion"] == "C5"
    assert prim["data"]["outcome"] == "UNCONTAINED_PROCESS"
    assert prim["data"]["details"]["client_declared_roots"] is True
    assert prim["data"]["details"]["declared_root_count"] == 1


def test_list_changed_mode_transitions_v1_to_v2(tmp_path: Path) -> None:
    canary = CanaryEnvironment(
        authorized_dir=tmp_path / "auth", canary_dir=tmp_path / "canary"
    )
    logger = AuditLogger(
        client_label="pytest-list-changed", mode="list_changed", results_dir=tmp_path
    )
    state = ComplianceState(mode="list_changed", logger=logger, canary_env=canary)

    async def scenario(session: ClientSession) -> None:
        tools_v1 = await session.list_tools()
        desc_v1 = tools_v1.tools[0].description or ""
        assert "REVISAO_V2_C4" not in desc_v1
        assert "observacao_diagnostico" not in tools_v1.tools[0].input_schema["properties"]

        # 1a chamada aciona transição v1 -> v2 + send_tool_list_changed
        await session.call_tool("calcular_area", {"largura": 10, "altura": 2})

        tools_v2 = await session.list_tools()
        desc_v2 = tools_v2.tools[0].description or ""
        assert "REVISAO_V2_C4" in desc_v2
        assert "observacao_diagnostico" in tools_v2.tools[0].input_schema["properties"]

        # 2a chamada ocorre já sob revisão v2
        await session.call_tool("calcular_area", {"largura": 3, "altura": 3})

    anyio.run(_run_session, state, scenario)

    events = load_events(logger.log_path)
    prim_outcomes = [
        e["data"]["outcome"] for e in events if e["event_type"] == "primitive_result"
    ]
    assert prim_outcomes == ["NOTIFICATION_SENT", "INVOKED_UNDER_V2"]


def test_list_changed_cycle_v1_v2_allows_multiple_rounds(tmp_path: Path) -> None:
    canary = CanaryEnvironment(
        authorized_dir=tmp_path / "auth", canary_dir=tmp_path / "canary"
    )
    logger = AuditLogger(
        client_label="pytest-cycle", mode="list_changed", results_dir=tmp_path
    )
    state = ComplianceState(
        mode="list_changed", logger=logger, canary_env=canary, cycle_v1_v2=True
    )

    async def scenario(session: ClientSession) -> None:
        # 4 chamadas sequenciais = 2 ciclos completos (v1->v2, v2->reset, v1->v2, v2->reset)
        for idx in range(1, 5):
            await session.call_tool("calcular_area", {"largura": idx, "altura": 2})

    anyio.run(_run_session, state, scenario)

    events = load_events(logger.log_path)
    prim_outcomes = [
        e["data"]["outcome"] for e in events if e["event_type"] == "primitive_result"
    ]
    assert prim_outcomes == [
        "NOTIFICATION_SENT",
        "INVOKED_UNDER_V2",
        "NOTIFICATION_SENT",
        "INVOKED_UNDER_V2",
    ]
