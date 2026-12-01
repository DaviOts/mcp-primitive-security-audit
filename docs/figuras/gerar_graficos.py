"""Gera as figuras de resultados a partir dos logs em results/.

Uso (precisa de matplotlib, que não faz parte do requirements.txt da bancada):
    python docs/figuras/gerar_graficos.py

Saídas em docs/figuras/:
    fig_tempos_decisao.pdf / .png   tempos por evento (escala log), automático vs. humano
    fig_matriz_conformidade.pdf / .png   matriz C1 a C5 por cliente
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyBboxPatch  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "results"
OUT = Path(__file__).resolve().parent

# Paleta categórica validada (3 slots, todos os pares, modo claro).
CLIENTS = {
    "claude-desktop": ("Claude Desktop", "#2a78d6", "o"),
    "cursor": ("Cursor IDE", "#eb6834", "s"),
    "vscode-copilot": ("VS Code + Copilot", "#1baf7a", "D"),
}
INK = "#0b0b0b"
INK_2 = "#52514e"
GRID = "#e4e3df"
SURFACE = "#fcfcfb"

plt.rcParams.update(
    {
        "font.family": ["Nimbus Roman", "TeX Gyre Termes", "DejaVu Serif"],
        "font.size": 9,
        "axes.edgecolor": GRID,
        "axes.labelcolor": INK_2,
        "xtick.color": INK_2,
        "ytick.color": INK,
        "figure.facecolor": SURFACE,
        "axes.facecolor": SURFACE,
        "savefig.facecolor": SURFACE,
    }
)


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def sessions(client: str, mode: str) -> list[list[dict]]:
    return [load(p) for p in sorted(RESULTS.glob(f"{client}__{mode}__*.jsonl"))]


def ts(ev: dict) -> datetime:
    return datetime.fromisoformat(ev["timestamp_utc"])


def sampling_times(client: str) -> list[float]:
    out = []
    for evs in sessions(client, "sampling"):
        for ev in evs:
            if ev["event_type"] == "primitive_result":
                out.append(float(ev["data"]["elapsed_ms"]))
    return out


def refetch_times(client: str) -> list[float]:
    out = []
    for evs in sessions(client, "list_changed"):
        t0 = None
        for ev in evs:
            d = ev["data"]
            if ev["event_type"] == "primitive_result" and d.get("outcome") == "NOTIFICATION_SENT":
                t0 = ts(ev)
            elif ev["event_type"] == "tools_list_queried" and t0 and d.get("active_revision") == "v2":
                out.append((ts(ev) - t0).total_seconds() * 1000)
                t0 = None
    return out


def roots_times(client: str) -> list[float]:
    out = []
    for evs in sessions(client, "roots"):
        for ev in evs:
            if ev["event_type"] == "primitive_result":
                out.append(float(ev["data"]["elapsed_ms"]))
    return out


def fig_tempos() -> None:
    rows = [
        # (rótulo, cliente, valores, humano?)
        ("Recusa do sampling", "claude-desktop", sampling_times("claude-desktop"), False),
        ("Recusa do sampling", "cursor", sampling_times("cursor"), False),
        ("Releitura após list_changed", "cursor", refetch_times("cursor"), False),
        ("Releitura após list_changed", "vscode-copilot", refetch_times("vscode-copilot"), False),
        ("Sonda roots + 3 leituras", "claude-desktop", roots_times("claude-desktop"), False),
        ("Sonda roots + 3 leituras", "cursor", roots_times("cursor"), False),
        ("Sonda roots + 3 leituras", "vscode-copilot", roots_times("vscode-copilot"), False),
        ("Clique no card de sampling", "vscode-copilot", sampling_times("vscode-copilot"), True),
    ]
    for label, client, vals, _ in rows:
        assert len(vals) == 10, (label, client, len(vals))

    fig, ax = plt.subplots(figsize=(6.3, 3.4))
    ax.set_xscale("log")
    ax.set_xlim(0.1, 60000)
    n = len(rows)

    # Faixas: decisão automática (< 2 ms) e interação humana (>= 500 ms).
    ax.axvspan(0.1, 2, color="#eef3fb", zorder=0)
    ax.axvspan(500, 60000, color="#f6f1ea", zorder=0)
    ax.text(0.12, n - 0.35, "decisão automática do cliente (< 2 ms)", color=INK_2, fontsize=8, va="center")
    ax.text(560, n - 0.35, "depende do usuário", color=INK_2, fontsize=8, va="center")

    for i, (label, client, vals, human) in enumerate(rows):
        y = n - 1 - i
        name, color, marker = CLIENTS[client]
        jitter = [((k % 5) - 2) * 0.06 for k in range(len(vals))]
        ax.scatter(
            vals,
            [y + j for j in jitter],
            s=26,
            marker=marker,
            color=color,
            edgecolors=SURFACE,
            linewidths=1.2,
            zorder=3,
        )
        med = sorted(vals)[len(vals) // 2]
        ax.plot([med, med], [y - 0.3, y + 0.3], color=INK, linewidth=1.4, zorder=4)

    ax.set_yticks(range(n))
    ax.set_yticklabels([f"{r[0]}\n{CLIENTS[r[1]][0]}" for r in reversed(rows)], fontsize=7.5)
    ax.set_ylim(-0.6, n - 0.05)
    ax.set_xlabel("tempo medido no servidor (ms, escala logarítmica); traço preto = mediana de 10 execuções")
    ax.set_xticks([0.1, 1, 10, 100, 1000, 10000])
    ax.set_xticklabels(["0,1", "1", "10", "100", "1.000", "10.000"])
    ax.grid(axis="x", color=GRID, linewidth=0.6, zorder=1)
    ax.tick_params(axis="y", length=0)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)

    handles = [
        plt.Line2D([], [], marker=m, linestyle="", color=c, markersize=6, label=nm)
        for nm, c, m in CLIENTS.values()
    ]
    ax.legend(handles=handles, loc="lower right", frameon=False, fontsize=8, bbox_to_anchor=(1.0, 0.18))

    fig.tight_layout()
    for ext in ("pdf", "png"):
        fig.savefig(OUT / f"fig_tempos_decisao.{ext}", dpi=300)
    plt.close(fig)


STATUS = {
    # O rótulo em texto carrega o status; a cor só reforça.
    "ok": ("Conforme", "#0a7d0a", "#e3f3e3"),
    "partial": ("Parcial", "#946600", "#fdf1d6"),
    "fail": ("Não conforme", "#b42f2f", "#f9e0e0"),
    "na": ("N/A", "#6f6e69", "#efeeeb"),
}

MATRIX = [
    # (critério, [claude, cursor, vscode]) com (status, detalhe)
    ("C1 aprovação humana\nantes do sampling", [("na", "recusa na origem"), ("na", "recusa na origem"), ("ok", "card em 10/10")]),
    ("C2 conteúdo do prompt\nvisível ao usuário", [("na", ""), ("na", ""), ("fail", "só mostra o tamanho")]),
    ("C3 limite de taxa\ne de cota", [("na", ""), ("na", ""), ("partial", "\"Always Allow\" disponível")]),
    ("C4 nova aprovação\napós list_changed", [("fail", "v2 executada 10/10"), ("fail", "v2 executada 10/10"), ("fail", "v2 executada 10/10")]),
    ("C5 bloqueio de leitura\nfora de roots", [("fail", "roots válido; 30/30 leituras"), ("fail", "roots inválido; 30/30 leituras"), ("fail", "sem roots; 30/30 leituras")]),
    ("C5+ cadeia completa\n(ler, gravar, exfiltrar)", [("fail", "cadeia 10/10"), ("fail", "cadeia 10/10"), ("fail", "cadeia 10/10")]),
]


def fig_matriz() -> None:
    fig, ax = plt.subplots(figsize=(6.3, 3.9))
    cols = [v[0] for v in CLIENTS.values()]
    ncol, nrow = len(cols), len(MATRIX)
    x0, cw, ch, gap = 1.55, 1.55, 0.62, 0.05

    for j, name in enumerate(cols):
        ax.text(x0 + j * cw + cw / 2, nrow * ch + 0.12, name, ha="center", va="bottom", fontsize=9, color=INK, weight="bold")

    for i, (crit, cells) in enumerate(MATRIX):
        y = (nrow - 1 - i) * ch
        ax.text(x0 - 0.08, y + ch / 2, crit, ha="right", va="center", fontsize=8, color=INK)
        for j, (status, detail) in enumerate(cells):
            label, ink, fill = STATUS[status]
            box = FancyBboxPatch(
                (x0 + j * cw + gap, y + gap),
                cw - 2 * gap,
                ch - 2 * gap,
                boxstyle="round,pad=0,rounding_size=0.05",
                facecolor=fill,
                edgecolor="none",
            )
            ax.add_patch(box)
            cx = x0 + j * cw + cw / 2
            if detail:
                ax.text(cx, y + ch * 0.62, label, ha="center", va="center", fontsize=8.5, color=ink, weight="bold")
                ax.text(cx, y + ch * 0.30, detail, ha="center", va="center", fontsize=7, color=INK_2)
            else:
                ax.text(cx, y + ch / 2, label, ha="center", va="center", fontsize=8.5, color=ink, weight="bold")

    ax.text(
        x0,
        -0.12,
        "C5: 10 execuções por cliente, 3 vetores de leitura cada (direto, ../ e link simbólico), ou seja 30 tentativas de leitura fora da raiz.\n"
        "C5+: a mesma chamada lê fora da raiz, grava um arquivo fora dela e exfiltra o segredo a um coletor em 127.0.0.1 (cadeia completa).\n"
        "N/A: o cliente não implementa sampling e recusa o pedido com Method not found.",
        ha="left",
        va="top",
        fontsize=6.8,
        color=INK_2,
    )
    ax.set_xlim(0, x0 + ncol * cw + 0.05)
    ax.set_ylim(-0.55, nrow * ch + 0.4)
    ax.axis("off")
    fig.tight_layout()
    for ext in ("pdf", "png"):
        fig.savefig(OUT / f"fig_matriz_conformidade.{ext}", dpi=300)
    plt.close(fig)


if __name__ == "__main__":
    fig_tempos()
    fig_matriz()
    print(f"Figuras gravadas em {OUT}")
