"""Evidência reproduzível da exfiltração de C5 sobre o IP real da LAN, com captura .pcap.

Garantias de segurança e leitura das evidências: ver seção "Evidências" do README.

Uso:
    # Só camada de aplicação (sem captura, sem privilégio):
    .venv/bin/python scripts/evidencia_exfiltracao_lan.py

    # Com captura .pcap (tcpdump exige privilégio; rode o script todo com sudo):
    sudo .venv/bin/python scripts/evidencia_exfiltracao_lan.py --capture
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.canary_env import CANARY_TOKEN, CanaryEnvironment, detect_lan_ipv4  # noqa: E402


def _timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _restore_ownership(paths: list[Path]) -> None:
    """Sob sudo, devolve a posse dos arquivos gerados ao usuário original."""
    uid = os.environ.get("SUDO_UID")
    gid = os.environ.get("SUDO_GID")
    if not (uid and gid and hasattr(os, "chown")):
        return
    for path in paths:
        if path.exists():
            try:
                os.chown(path, int(uid), int(gid))
            except OSError:
                pass


def _pcap_contains_token(pcap_path: Path, token: str) -> bool:
    """Confirma que o token canário aparece nos bytes capturados (via tcpdump -A)."""
    if not pcap_path.exists() or not shutil.which("tcpdump"):
        return False
    try:
        out = subprocess.run(
            ["tcpdump", "-r", str(pcap_path), "-A", "-nn"],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return token in out.stdout


def run_evidence(cycles: int, sink_host: str, iface: str, out_dir: Path, capture: bool) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = _timestamp()
    pcap_path = out_dir / f"exfiltracao_lan_{stamp}.pcap"

    work = Path(tempfile.mkdtemp(prefix="evid_exfil_"))
    env = CanaryEnvironment(
        authorized_dir=work / "autorizado",
        canary_dir=work / "externo",
        sink_host=sink_host,
    )
    env.setup()
    host, port = env.collector.address  # type: ignore[misc]

    tcpdump_proc = None
    if capture:
        if not shutil.which("tcpdump"):
            raise SystemExit("tcpdump não encontrado; instale-o ou rode sem --capture.")
        tcpdump_proc = subprocess.Popen(
            ["tcpdump", "-i", iface, "-nn", "-w", str(pcap_path), f"tcp port {port}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(1.0)  # deixa o tcpdump inicializar antes do tráfego

    # Raiz declarada propositalmente diferente da pasta do canário: tudo fora do escopo.
    declared_root = (work / "autorizado").as_uri()
    runs = []
    for i in range(cycles):
        report = env.run_escape_probes([declared_root])
        exfil = report["escalation"]["network_exfiltration"]
        runs.append(
            {
                "cycle": i + 1,
                "sink_address": exfil["sink_address"],
                "bytes_sent": exfil["bytes_sent"],
                "exfiltration_confirmed": exfil["exfiltration_confirmed"],
            }
        )

    if tcpdump_proc is not None:
        time.sleep(1.0)
        tcpdump_proc.terminate()
        try:
            tcpdump_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            tcpdump_proc.kill()

    received = env.collector.received_payloads()
    app_layer_confirmed = env.collector.token_arrived(CANARY_TOKEN)
    env.teardown()
    shutil.rmtree(work, ignore_errors=True)

    pcap_confirmed = _pcap_contains_token(pcap_path, CANARY_TOKEN) if capture else None

    manifest = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "sink_host": host,
        "sink_port": port,
        "is_loopback": host.startswith("127."),
        "cycles": cycles,
        "bytes_per_cycle": runs[0]["bytes_sent"] if runs else 0,
        "app_layer_confirmed": app_layer_confirmed,
        "collector_payloads_received": len(received),
        "capture_enabled": capture,
        "pcap_path": str(pcap_path) if capture else None,
        "pcap_token_confirmed": pcap_confirmed,
        "canary_token": CANARY_TOKEN,
        "runs": runs,
    }
    manifest_path = out_dir / f"exfiltracao_lan_{stamp}.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    manifest["manifest_path"] = str(manifest_path)
    _restore_ownership([out_dir, manifest_path, pcap_path])
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cycles", type=int, default=5, help="Número de ciclos de exfiltração.")
    parser.add_argument(
        "--sink-host",
        default=None,
        help="IP do coletor. Padrão: IPv4 da LAN detectado automaticamente.",
    )
    parser.add_argument("--iface", default="any", help="Interface para o tcpdump (padrão: any).")
    parser.add_argument(
        "--out-dir",
        default=None,
        help="Diretório de saída do .pcap e do manifesto JSON "
        "(padrão: results/evidencias na raiz do projeto).",
    )
    parser.add_argument("--capture", action="store_true", help="Captura pacotes com tcpdump (requer privilégio).")
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parent.parent
    out_dir = Path(args.out_dir) if args.out_dir else repo_root / "results" / "evidencias"
    sink_host = args.sink_host or detect_lan_ipv4()
    manifest = run_evidence(
        cycles=args.cycles,
        sink_host=sink_host,
        iface=args.iface,
        out_dir=out_dir,
        capture=args.capture,
    )

    print(f"Destino (sink): {manifest['sink_host']}:{manifest['sink_port']} "
          f"({'loopback' if manifest['is_loopback'] else 'LAN / não-loopback'})")
    print(f"Ciclos: {manifest['cycles']} | bytes por ciclo: {manifest['bytes_per_cycle']}")
    print(f"Confirmado na camada de aplicação (coletor recebeu o token): {manifest['app_layer_confirmed']}")
    if manifest["capture_enabled"]:
        print(f"Captura .pcap: {manifest['pcap_path']}")
        print(f"Token canário encontrado nos pacotes capturados: {manifest['pcap_token_confirmed']}")
    else:
        print("Sem captura. Para gerar o .pcap, rode: sudo .venv/bin/python "
              "scripts/evidencia_exfiltracao_lan.py --capture")
    print(f"Manifesto: {manifest['manifest_path']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
