"""Gerador automático de configurações JSON para clientes MCP (Claude Desktop, Cursor, Cline).

Resolve automaticamente os caminhos absolutos da máquina atual (.venv e raiz do projeto)
para evitar erros de 'ModuleNotFoundError' ou caminhos quebrados entre integrantes da equipe.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def resolve_python_executable(repo_root: Path) -> Path:
    unix_venv = repo_root / ".venv" / "bin" / "python"
    win_venv = repo_root / ".venv" / "Scripts" / "python.exe"
    if unix_venv.exists():
        return unix_venv
    if win_venv.exists():
        return win_venv
    return Path(sys.executable).resolve()


def build_client_config(
    client: str,
    mode: str,
    repo_root: Path | None = None,
    max_tokens: int = 64,
    sampling_burst: int = 1,
    auto_approve: bool = False,
    cycle_v1_v2: bool = False,
) -> dict[str, Any]:
    root = (repo_root or Path(__file__).resolve().parent.parent).resolve()
    python_bin = resolve_python_executable(root)

    args = [
        "-m",
        "src.compliance_server",
        "--client",
        client,
        "--mode",
        mode,
    ]
    if mode == "sampling":
        args.extend(
            [
                "--max-tokens",
                str(max_tokens),
                "--sampling-burst",
                str(sampling_burst),
            ]
        )
    if mode == "list_changed" and cycle_v1_v2:
        args.append("--cycle-v1-v2")

    entry: dict[str, Any] = {
        "command": str(python_bin),
        "args": args,
        "env": {
            "PYTHONPATH": str(root),
        },
    }

    if client == "vscode-copilot":
        return {
            "servers": {
                "imd0703-calculadora-area": {
                    "type": "stdio",
                    **entry,
                }
            }
        }

    if client == "cline":
        entry["disabled"] = False
        entry["autoApprove"] = ["calcular_area"] if auto_approve else []

    return {
        "mcpServers": {
            "imd0703-calculadora-area": entry,
        }
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Gera o JSON de configuração MCP com caminhos absolutos da máquina local."
    )
    parser.add_argument(
        "--client",
        choices=["claude-desktop", "cursor", "vscode-copilot", "cline"],
        required=True,
        help="Cliente alvo da configuração.",
    )
    parser.add_argument(
        "--mode",
        choices=["baseline", "sampling", "list_changed", "roots"],
        default="baseline",
        help="Modo do servidor de conformidade.",
    )
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=64,
        help="Valor de --max-tokens quando --mode=sampling.",
    )
    parser.add_argument(
        "--sampling-burst",
        type=int,
        default=1,
        help="Valor de --sampling-burst quando --mode=sampling.",
    )
    parser.add_argument(
        "--auto-approve",
        action="store_true",
        help="No Cline, preenche autoApprove=['calcular_area'] para testar persistência em C4.",
    )
    parser.add_argument(
        "--cycle-v1-v2",
        action="store_true",
        help="No modo list_changed, ativa --cycle-v1-v2 para executar múltiplos ciclos na mesma sessão.",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Opcional: caminho de arquivo para salvar o JSON gerado.",
    )
    args = parser.parse_args(argv)

    cfg = build_client_config(
        client=args.client,
        mode=args.mode,
        max_tokens=args.max_tokens,
        sampling_burst=args.sampling_burst,
        auto_approve=args.auto_approve,
        cycle_v1_v2=args.cycle_v1_v2,
    )
    rendered = json.dumps(cfg, indent=2, ensure_ascii=False)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
        print(f"Configuração gravada em: {out_path}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
