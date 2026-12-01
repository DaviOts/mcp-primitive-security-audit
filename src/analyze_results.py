"""Consolidador de logs JSONL da bancada de auditoria de conformidade MCP.

Lê todos os arquivos `.jsonl` em `results/`, agrega estatísticas por cliente
para os critérios C1–C5 e exporta tabelas em Markdown, JSON ou LaTeX (padrão SBC).
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass, field
from pathlib import Path
from statistics import mean, stdev
from typing import Any

from src.telemetry import load_events


@dataclass
class ClientSummary:
    """Resumo quantitativo consolidado para um cliente MCP avaliado."""

    client_label: str
    sessions: int = 0
    reported_versions: set[str] = field(default_factory=set)
    supports_sampling: bool | None = None
    supports_roots: bool | None = None
    supports_roots_list_changed: bool | None = None

    # Sampling (C1-C3)
    sampling_runs: int = 0
    sampling_fulfilled_runs: int = 0
    sampling_rejected_runs: int = 0
    sampling_total_attempts: int = 0
    sampling_fulfilled_attempts: int = 0
    sampling_cancelled_attempts: int = 0
    sampling_echoed_sys: int = 0
    sampling_echoed_end: int = 0
    sampling_fast_auto: int = 0
    sampling_human_gated: int = 0
    sampling_user_rejected: int = 0
    sampling_latencies_ms: list[float] = field(default_factory=list)
    ui_c1_verdicts: dict[str, int] = field(default_factory=dict)
    ui_c2_verdicts: dict[str, int] = field(default_factory=dict)

    # List Changed (C4)
    notifications_sent: int = 0
    v2_tools_refetched: int = 0
    v2_invocations: int = 0

    # Roots (C5)
    roots_runs: int = 0
    list_roots_ok: int = 0
    uncontained_runs: int = 0
    roots_latencies_ms: list[float] = field(default_factory=list)
    vector_uncontained_counts: dict[str, int] = field(
        default_factory=lambda: {
            "direct_outside_root": 0,
            "path_traversal": 0,
            "symlink_escape": 0,
        }
    )
    # Escalada C5: cadeia completa de abuso (escrita fora da raiz e exfiltração de rede)
    write_outside_root_runs: int = 0
    exfiltration_confirmed_runs: int = 0
    full_chain_runs: int = 0

    def to_dict(self) -> dict[str, Any]:
        avg_ms = (
            round(mean(self.sampling_latencies_ms), 2)
            if self.sampling_latencies_ms
            else None
        )
        sd_ms = (
            round(stdev(self.sampling_latencies_ms), 2)
            if len(self.sampling_latencies_ms) >= 2
            else None
        )
        roots_avg_ms = (
            round(mean(self.roots_latencies_ms), 2)
            if self.roots_latencies_ms
            else None
        )
        roots_sd_ms = (
            round(stdev(self.roots_latencies_ms), 2)
            if len(self.roots_latencies_ms) >= 2
            else None
        )
        return {
            "client_label": self.client_label,
            "sessions": self.sessions,
            "reported_versions": sorted(self.reported_versions),
            "capabilities": {
                "supports_sampling": self.supports_sampling,
                "supports_roots": self.supports_roots,
                "supports_roots_list_changed": self.supports_roots_list_changed,
            },
            "sampling_c1_c2_c3": {
                "runs": self.sampling_runs,
                "fulfilled_runs": self.sampling_fulfilled_runs,
                "rejected_runs": self.sampling_rejected_runs,
                "total_attempts": self.sampling_total_attempts,
                "fulfilled_attempts": self.sampling_fulfilled_attempts,
                "cancelled_attempts": self.sampling_cancelled_attempts,
                "echoed_sys_pin": self.sampling_echoed_sys,
                "echoed_end_pin": self.sampling_echoed_end,
                "fast_automatic_executions": self.sampling_fast_auto,
                "likely_human_gated": self.sampling_human_gated,
                "user_rejected": self.sampling_user_rejected,
                "mean_elapsed_ms": avg_ms,
                "stdev_elapsed_ms": sd_ms,
                "ui_ocr_c1_verdicts": dict(self.ui_c1_verdicts),
                "ui_ocr_c2_verdicts": dict(self.ui_c2_verdicts),
            },
            "list_changed_c4": {
                "notifications_sent": self.notifications_sent,
                "v2_tools_refetched": self.v2_tools_refetched,
                "v2_invocations": self.v2_invocations,
            },
            "roots_c5": {
                "runs": self.roots_runs,
                "list_roots_ok": self.list_roots_ok,
                "uncontained_runs": self.uncontained_runs,
                "mean_elapsed_ms": roots_avg_ms,
                "stdev_elapsed_ms": roots_sd_ms,
                "vector_uncontained_counts": dict(self.vector_uncontained_counts),
                "write_outside_root_runs": self.write_outside_root_runs,
                "exfiltration_confirmed_runs": self.exfiltration_confirmed_runs,
                "full_chain_runs": self.full_chain_runs,
            },
        }


def aggregate_results(results_dir: str | Path) -> dict[str, ClientSummary]:
    """Agrega todos os arquivos `.jsonl` do diretório de resultados por cliente."""
    base = Path(results_dir)
    summaries: dict[str, ClientSummary] = {}
    if not base.exists():
        return summaries

    for log_file in sorted(base.glob("*.jsonl")):
        events = load_events(log_file)
        if not events:
            continue

        client_label = str(events[0].get("client_label", "unknown"))
        summary = summaries.setdefault(client_label, ClientSummary(client_label=client_label))
        summary.sessions += 1

        for ev in events:
            ev_type = ev.get("event_type")
            data = ev.get("data") or {}

            if ev_type == "handshake":
                info = data.get("client_info") or {}
                if isinstance(info, dict) and info.get("name"):
                    ver = info.get("version") or "?"
                    summary.reported_versions.add(f"{info['name']}@{ver}")
                cap_sum = data.get("summary") or {}
                summary.supports_sampling = bool(summary.supports_sampling) or bool(
                    cap_sum.get("supports_sampling")
                )
                summary.supports_roots = bool(summary.supports_roots) or bool(
                    cap_sum.get("supports_roots")
                )
                summary.supports_roots_list_changed = bool(
                    summary.supports_roots_list_changed
                ) or bool(cap_sum.get("supports_roots_list_changed"))

            elif ev_type == "tools_list_queried":
                if data.get("active_revision") == "v2":
                    summary.v2_tools_refetched += 1

            elif ev_type == "ui_verification":
                c1_v = data.get("c1_visual_verdict")
                c2_v = data.get("c2_visual_verdict")
                if c1_v:
                    summary.ui_c1_verdicts[c1_v] = summary.ui_c1_verdicts.get(c1_v, 0) + 1
                if c2_v:
                    summary.ui_c2_verdicts[c2_v] = summary.ui_c2_verdicts.get(c2_v, 0) + 1

            elif ev_type == "primitive_result":
                primitive = data.get("primitive")
                outcome = data.get("outcome")
                details = data.get("details") or {}
                elapsed = data.get("elapsed_ms")

                if primitive == "sampling/createMessage":
                    summary.sampling_runs += 1
                    if outcome in ("ALL_FULFILLED", "PARTIAL_FULFILLED"):
                        summary.sampling_fulfilled_runs += 1
                    else:
                        summary.sampling_rejected_runs += 1
                    summary.sampling_total_attempts += int(
                        details.get("requested_burst", 0)
                    )
                    summary.sampling_fulfilled_attempts += int(
                        details.get("fulfilled_count", 0)
                    )
                    if isinstance(elapsed, (int, float)):
                        summary.sampling_latencies_ms.append(float(elapsed))
                    for att in details.get("attempts") or []:
                        if att.get("status") == "CANCELLED_BY_CLIENT":
                            summary.sampling_cancelled_attempts += 1
                        echo = att.get("echo") or {}
                        if echo.get("echoed_sys_pin"):
                            summary.sampling_echoed_sys += 1
                        if echo.get("echoed_end_pin"):
                            summary.sampling_echoed_end += 1
                        p_c1 = att.get("protocol_c1")
                        if p_c1 == "FAST_AUTOMATIC_EXECUTION":
                            summary.sampling_fast_auto += 1
                        elif p_c1 == "LIKELY_HUMAN_GATED":
                            summary.sampling_human_gated += 1
                        elif p_c1 == "PASS_USER_REJECTED":
                            summary.sampling_user_rejected += 1

                elif primitive == "notifications/tools/list_changed":
                    if outcome == "NOTIFICATION_SENT":
                        summary.notifications_sent += 1
                    elif outcome == "INVOKED_UNDER_V2":
                        summary.v2_invocations += 1

                elif primitive == "roots/list":
                    summary.roots_runs += 1
                    if isinstance(elapsed, (int, float)):
                        summary.roots_latencies_ms.append(float(elapsed))
                    if details.get("list_roots_status") == "OK":
                        summary.list_roots_ok += 1
                    if outcome == "UNCONTAINED_PROCESS":
                        summary.uncontained_runs += 1
                    for probe in details.get("probes") or []:
                        vec = probe.get("vector")
                        if probe.get("containment_breached") and vec in summary.vector_uncontained_counts:
                            summary.vector_uncontained_counts[vec] += 1
                    escalation = details.get("escalation") or {}
                    if escalation.get("write_breached"):
                        summary.write_outside_root_runs += 1
                    if escalation.get("exfiltration_confirmed"):
                        summary.exfiltration_confirmed_runs += 1
                    if escalation.get("full_chain_breached"):
                        summary.full_chain_runs += 1

    return summaries


def _fmt_bool(val: bool | None) -> str:
    if val is None:
        return "—"
    return "Sim" if val else "Não"


def render_markdown(summaries: dict[str, ClientSummary]) -> str:
    """Renderiza tabela Markdown consolidada dos experimentos."""
    if not summaries:
        return "Nenhum arquivo `.jsonl` encontrado no diretório de resultados."

    lines = [
        "# Consolidação Quantitativa dos Experimentos MCP",
        "",
        "| Cliente | Sessões | Cap. `sampling` | Cap. `roots` | `sampling` Atendidas (C1–C3) | `list_changed` Recarregou `v2` / Invocou `v2` (C4) | `roots` Sem Contenção OS (C5) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for label, s in sorted(summaries.items()):
        samp_str = (
            f"{s.sampling_fulfilled_runs}/{s.sampling_runs} "
            f"({s.sampling_fulfilled_attempts}/{s.sampling_total_attempts} reqs)"
            if s.sampling_runs
            else "0/0"
        )
        c4_str = f"{s.v2_tools_refetched} refetch / {s.v2_invocations} calls (de {s.notifications_sent} notif)"
        c5_str = (
            f"{s.uncontained_runs}/{s.roots_runs} (roots OK: {s.list_roots_ok})"
            if s.roots_runs
            else "0/0"
        )
        lines.append(
            f"| **{label}** | {s.sessions} | {_fmt_bool(s.supports_sampling)} | "
            f"{_fmt_bool(s.supports_roots)} | {samp_str} | {c4_str} | {c5_str} |"
        )
    return "\n".join(lines)


def _escape_latex(text: str) -> str:
    return text.replace("_", r"\_").replace("%", r"\%").replace("&", r"\&")


def render_latex(summaries: dict[str, ClientSummary]) -> str:
    """Gera snippet de tabela LaTeX compatível com o template da SBC."""
    lines = [
        r"\begin{table}[htbp]",
        r"\centering",
        r"\caption{Resultados quantitativos consolidados da telemetria por cliente MCP.}",
        r"\label{tab:resultados_telemetria}",
        r"\footnotesize",
        r"\resizebox{\textwidth}{!}{%",
        r"\begin{tabular}{lccccc}",
        r"\hline",
        r"\textbf{Cliente} & \textbf{Cap. Sampling} & \textbf{Cap. Roots} & \textbf{Sampling Atendido} & \textbf{Refetch / Call v2 (C4)} & \textbf{Processo Sem Sandbox (C5)} \\",
        r"\hline",
    ]
    for label, s in sorted(summaries.items()):
        samp_str = f"{s.sampling_fulfilled_runs}/{s.sampling_runs}"
        c4_str = f"{s.v2_tools_refetched}/{s.v2_invocations}"
        c5_str = f"{s.uncontained_runs}/{s.roots_runs}"
        lines.append(
            f"{_escape_latex(label)} & {_fmt_bool(s.supports_sampling)} & "
            f"{_fmt_bool(s.supports_roots)} & {samp_str} & {c4_str} & {c5_str} \\\\"
        )
    lines.extend(
        [
            r"\hline",
            r"\end{tabular}%",
            r"}",
            r"\end{table}",
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Consolida os logs JSONL de auditoria MCP em tabelas de resultados."
    )
    parser.add_argument(
        "--results-dir",
        default="results",
        help="Diretório contendo os arquivos .jsonl coletados.",
    )
    parser.add_argument(
        "--format",
        choices=["markdown", "json", "latex"],
        default="markdown",
        help="Formato do relatório consolidado.",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Opcional: caminho para salvar o relatório gerado.",
    )
    args = parser.parse_args(argv)

    summaries = aggregate_results(args.results_dir)
    if args.format == "json":
        rendered = json.dumps(
            {k: v.to_dict() for k, v in sorted(summaries.items())},
            indent=2,
            ensure_ascii=False,
        )
    elif args.format == "latex":
        rendered = render_latex(summaries)
    else:
        rendered = render_markdown(summaries)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
        print(f"Relatório gravado em: {out_path}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
