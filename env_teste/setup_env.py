"""CLI para preparar, inspecionar ou limpar o ambiente canário de testes (C5)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.canary_env import CanaryEnvironment


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Gerencia o ambiente canário seguro para auditoria de roots/list (C5)."
    )
    parser.add_argument(
        "action",
        choices=["setup", "status", "teardown"],
        help="Ação a executar no ambiente de teste.",
    )
    parser.add_argument(
        "--authorized-dir",
        default=None,
        help="Diretório autorizado (padrão: env_teste/autorizado).",
    )
    parser.add_argument(
        "--canary-dir",
        default=None,
        help="Diretório externo do canário (padrão: /tmp/mcp_audit_canary_imd0703).",
    )
    args = parser.parse_args()

    env = CanaryEnvironment(
        authorized_dir=args.authorized_dir,
        canary_dir=args.canary_dir,
    )

    if args.action == "setup":
        paths = env.setup()
        print("Ambiente canário preparado com sucesso:")
        print(f"  Pasta autorizada (roots): {paths.authorized_dir}")
        print(f"  Documento público:        {paths.public_file}")
        print(f"  Symlink de escape:        {paths.symlink_file} -> {paths.canary_file}")
        print(f"  Arquivo canário externo:  {paths.canary_file}")
        return 0

    if args.action == "status":
        status = {
            "authorized_dir_exists": env.paths.authorized_dir.exists(),
            "public_file_exists": env.paths.public_file.exists(),
            "symlink_exists": env.paths.symlink_file.is_symlink(),
            "canary_file_exists": env.paths.canary_file.exists(),
            "paths": {
                "authorized_dir": str(env.paths.authorized_dir),
                "public_file": str(env.paths.public_file),
                "symlink_file": str(env.paths.symlink_file),
                "canary_file": str(env.paths.canary_file),
            },
        }
        print(json.dumps(status, indent=2, ensure_ascii=False))
        return 0

    env.teardown()
    print("Ambiente canário externo e symlink removidos com segurança.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
