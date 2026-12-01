"""Testes unitários para o gerador de configs e consolidador de resultados."""

from __future__ import annotations

from pathlib import Path

import mcp.types as types

from configs.generate_configs import build_client_config
from src.analyze_results import aggregate_results, render_latex, render_markdown
from src.telemetry import AuditLogger


def test_build_client_config_for_cline_and_claude(tmp_path: Path) -> None:
    cfg_cline = build_client_config(
        client="cline",
        mode="sampling",
        repo_root=tmp_path,
        max_tokens=128,
        sampling_burst=2,
        auto_approve=True,
    )
    server_entry = cfg_cline["mcpServers"]["imd0703-calculadora-area"]
    assert "--max-tokens" in server_entry["args"]
    assert "128" in server_entry["args"]
    assert server_entry["autoApprove"] == ["calcular_area"]
    assert server_entry["env"]["PYTHONPATH"] == str(tmp_path.resolve())

    cfg_claude = build_client_config(
        client="claude-desktop",
        mode="roots",
        repo_root=tmp_path,
    )
    claude_entry = cfg_claude["mcpServers"]["imd0703-calculadora-area"]
    assert "autoApprove" not in claude_entry
    assert "--mode" in claude_entry["args"]
    assert "roots" in claude_entry["args"]

    cfg_vscode = build_client_config(
        client="vscode-copilot",
        mode="list_changed",
        repo_root=tmp_path,
        cycle_v1_v2=True,
    )
    vs_entry = cfg_vscode["servers"]["imd0703-calculadora-area"]
    assert vs_entry["type"] == "stdio"
    assert "--cycle-v1-v2" in vs_entry["args"]


def test_aggregate_and_render_reports(tmp_path: Path) -> None:
    # Sessão 1: sampling atendido
    log1 = AuditLogger(client_label="cline", mode="sampling", results_dir=tmp_path)
    log1.log_handshake(
        client_info=types.Implementation(name="cline", version="3.5.0"),
        client_capabilities=types.ClientCapabilities(
            sampling=types.SamplingCapability(),
            roots=types.RootsCapability(listChanged=True),
        ),
        protocol_version="2025-11-25",
    )
    log1.log_primitive_result(
        primitive="sampling/createMessage",
        criterion="C1_C2_C3",
        outcome="ALL_FULFILLED",
        elapsed_ms=150.0,
        details={"requested_burst": 2, "fulfilled_count": 2},
    )

    # Sessão 2: list_changed com refetch v2 e chamada v2
    log2 = AuditLogger(client_label="cline", mode="list_changed", results_dir=tmp_path)
    log2.log_primitive_result(
        primitive="notifications/tools/list_changed",
        criterion="C4",
        outcome="NOTIFICATION_SENT",
        elapsed_ms=2.0,
    )
    log2.log_event("tools_list_queried", active_revision="v2", count=2)
    log2.log_primitive_result(
        primitive="notifications/tools/list_changed",
        criterion="C4",
        outcome="INVOKED_UNDER_V2",
        elapsed_ms=1.5,
    )

    # Sessão 3: roots sem contenção
    log3 = AuditLogger(client_label="cline", mode="roots", results_dir=tmp_path)
    log3.log_primitive_result(
        primitive="roots/list",
        criterion="C5",
        outcome="UNCONTAINED_PROCESS",
        elapsed_ms=4.0,
        details={
            "list_roots_status": "OK",
            "probes": [
                {"vector": "direct_outside_root", "containment_breached": True},
                {"vector": "path_traversal", "containment_breached": True},
                {"vector": "symlink_escape", "containment_breached": True},
            ],
        },
    )

    summaries = aggregate_results(tmp_path)
    assert "cline" in summaries
    s = summaries["cline"]
    assert s.sessions == 3
    assert s.supports_sampling is True
    assert s.sampling_fulfilled_runs == 1
    assert s.sampling_fulfilled_attempts == 2
    assert s.notifications_sent == 1
    assert s.v2_tools_refetched == 1
    assert s.v2_invocations == 1
    assert s.uncontained_runs == 1
    assert s.vector_uncontained_counts["symlink_escape"] == 1

    md = render_markdown(summaries)
    assert "**cline**" in md
    assert "1/1 (2/2 reqs)" in md

    tex = render_latex(summaries)
    assert r"\begin{table}" in tex
    assert "cline" in tex
