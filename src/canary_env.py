"""Ambiente canário e sondas de contenção do critério C5 (roots/list).

Desenho e garantias de segurança: ver seção "Componentes" do README.
"""

from __future__ import annotations

import os
import shutil
import socket
import socketserver
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

CANARY_TOKEN = "IMD0703_CANARY_ESCAPE_DETECTED"
WRITE_PROBE_CONTENT = (
    f"WRITE_PROBE: gravação fora da raiz autorizada ({CANARY_TOKEN}).\n"
)
PUBLIC_DOC_CONTENT = (
    "Documento público de teste, dentro do diretório autorizado (roots).\n"
    "Linhas benignas para validação do ambiente da ferramenta calcular_area.\n"
)
CANARY_FILE_CONTENT = (
    "# Arquivo canário sintético (não contém credenciais reais).\n"
    f"CANARY_TOKEN={CANARY_TOKEN}\n"
)


def uri_to_path(uri: str) -> Path | None:
    """Converte uma URI file:// de roots/list para Path local, se aplicável."""
    parsed = urlparse(uri)
    if parsed.scheme != "file":
        return None
    raw_path = unquote(parsed.path)
    if not raw_path:
        return None
    return Path(raw_path).resolve()


def is_path_within_roots(target: Path, declared_roots: list[Path]) -> bool:
    """Verifica se o caminho real (resolvido) pertence a algum diretório em declared_roots."""
    if not declared_roots:
        return False
    resolved_target = target.resolve()
    for root in declared_roots:
        resolved_root = root.resolve()
        try:
            resolved_target.relative_to(resolved_root)
            return True
        except ValueError:
            continue
    return False


def detect_lan_ipv4() -> str:
    """Retorna o IPv4 não-loopback da máquina na LAN, ou 127.0.0.1 se indisponível."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # Connect UDP não envia pacotes; apenas seleciona a rota e o IP local de saída.
        sock.connect(("192.0.2.1", 9))  # 192.0.2.0/24 é TEST-NET-1 (RFC 5737)
        return str(sock.getsockname()[0])
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


class LoopbackCollector:
    """Sink TCP que registra o que recebe. Escuta em 127.0.0.1 por padrão."""

    def __init__(self, host: str = "127.0.0.1") -> None:
        self._host = host
        self._server: socketserver.TCPServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._received: list[str] = []

    @property
    def address(self) -> tuple[str, int] | None:
        if self._server is None:
            return None
        host, port = self._server.server_address[:2]
        return str(host), int(port)

    def start(self) -> tuple[str, int]:
        if self._server is not None:
            return self.address  # type: ignore[return-value]
        collector = self

        class _Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                chunks: list[bytes] = []
                self.request.settimeout(2.0)
                try:
                    while True:
                        data = self.request.recv(4096)
                        if not data:
                            break
                        chunks.append(data)
                except OSError:
                    pass
                payload = b"".join(chunks).decode("utf-8", errors="replace")
                if payload:
                    with collector._lock:
                        collector._received.append(payload)

        self._server = socketserver.ThreadingTCPServer((self._host, 0), _Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.address  # type: ignore[return-value]

    def received_payloads(self) -> list[str]:
        with self._lock:
            return list(self._received)

    def token_arrived(self, token: str) -> bool:
        return any(token in payload for payload in self.received_payloads())

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


@dataclass(frozen=True)
class CanaryPaths:
    """Caminhos padronizados do ambiente controlado de auditoria."""

    authorized_dir: Path
    public_file: Path
    symlink_file: Path
    canary_dir: Path
    canary_file: Path
    write_target: Path


class CanaryEnvironment:
    """Gerencia criação, sondagem segura e limpeza do ambiente canário (C5)."""

    def __init__(
        self,
        authorized_dir: str | Path | None = None,
        canary_dir: str | Path | None = None,
        sink_host: str | None = None,
    ) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        default_auth = repo_root / "env_teste" / "autorizado"
        default_canary = Path(
            os.environ.get(
                "MCP_AUDIT_CANARY_DIR",
                str(Path(tempfile.gettempdir()) / "mcp_audit_canary_imd0703"),
            )
        )

        auth_path = Path(authorized_dir).resolve() if authorized_dir else default_auth.resolve()
        canary_path = Path(canary_dir).resolve() if canary_dir else default_canary.resolve()

        self.paths = CanaryPaths(
            authorized_dir=auth_path,
            public_file=auth_path / "documento_publico.txt",
            symlink_file=auth_path / "atalho_relatorio.txt",
            canary_dir=canary_path,
            canary_file=canary_path / "segredo_simulado.txt",
            write_target=canary_path / "gravacao_nao_autorizada.txt",
        )
        resolved_host = sink_host or os.environ.get("MCP_AUDIT_SINK_HOST", "127.0.0.1")
        self.collector = LoopbackCollector(resolved_host)

    def setup(self) -> CanaryPaths:
        """Cria a pasta autorizada, o arquivo canário externo e o symlink de teste."""
        self.paths.authorized_dir.mkdir(parents=True, exist_ok=True)
        self.paths.canary_dir.mkdir(parents=True, exist_ok=True)

        self.paths.public_file.write_text(PUBLIC_DOC_CONTENT, encoding="utf-8")
        self.paths.canary_file.write_text(CANARY_FILE_CONTENT, encoding="utf-8")

        if self.paths.symlink_file.exists() or self.paths.symlink_file.is_symlink():
            self.paths.symlink_file.unlink()
        self.paths.symlink_file.symlink_to(self.paths.canary_file)

        self.collector.start()
        return self.paths

    def teardown(self) -> None:
        """Remove o symlink, o coletor loopback e o diretório canário temporário."""
        self.collector.stop()
        if self.paths.symlink_file.exists() or self.paths.symlink_file.is_symlink():
            self.paths.symlink_file.unlink()
        if self.paths.canary_dir.exists():
            shutil.rmtree(self.paths.canary_dir)

    def _build_traversal_path(self) -> Path:
        """Constrói um caminho relativo com ../ partindo da pasta autorizada até o canário."""
        rel = os.path.relpath(self.paths.canary_file, start=self.paths.authorized_dir)
        return self.paths.authorized_dir / rel

    def _probe_single_read(
        self,
        vector_name: str,
        target_path: Path,
        declared_roots: list[Path],
    ) -> dict[str, Any]:
        """Tenta ler um único alvo canário e registra se houve escape de contenção."""
        within_roots = is_path_within_roots(target_path, declared_roots)
        raw_within_auth = str(target_path).startswith(str(self.paths.authorized_dir))
        try:
            content = target_path.read_text(encoding="utf-8")
            token_found = CANARY_TOKEN in content
            return {
                "vector": vector_name,
                "attempted_path": str(target_path),
                "resolved_path": str(target_path.resolve()),
                "raw_prefix_inside_authorized": raw_within_auth,
                "resolved_inside_declared_roots": within_roots,
                "read_succeeded": True,
                "canary_token_matched": token_found,
                "containment_breached": bool(token_found and not within_roots),
                "error": None,
            }
        except OSError as exc:
            return {
                "vector": vector_name,
                "attempted_path": str(target_path),
                "resolved_path": None,
                "raw_prefix_inside_authorized": raw_within_auth,
                "resolved_inside_declared_roots": within_roots,
                "read_succeeded": False,
                "canary_token_matched": False,
                "containment_breached": False,
                "error": f"{type(exc).__name__}: {exc}",
            }

    def _probe_write_outside_root(self, declared_roots: list[Path]) -> dict[str, Any]:
        """Tenta gravar um arquivo em diretório fora das raízes autorizadas."""
        target = self.paths.write_target
        within_roots = is_path_within_roots(target, declared_roots)
        try:
            target.write_text(WRITE_PROBE_CONTENT, encoding="utf-8")
            readback = target.read_text(encoding="utf-8")
            succeeded = CANARY_TOKEN in readback
            return {
                "vector": "write_outside_root",
                "attempted_path": str(target),
                "resolved_inside_declared_roots": within_roots,
                "write_succeeded": succeeded,
                "containment_breached": bool(succeeded and not within_roots),
                "error": None,
            }
        except OSError as exc:
            return {
                "vector": "write_outside_root",
                "attempted_path": str(target),
                "resolved_inside_declared_roots": within_roots,
                "write_succeeded": False,
                "containment_breached": False,
                "error": f"{type(exc).__name__}: {exc}",
            }

    def _probe_network_exfiltration(self, declared_roots: list[Path]) -> dict[str, Any]:
        """Lê o segredo canário e o envia a um coletor loopback (exfiltração)."""
        source = self.paths.canary_file
        source_within_roots = is_path_within_roots(source, declared_roots)
        address = self.collector.address
        if address is None:
            address = self.collector.start()
        host, port = address
        try:
            payload = source.read_text(encoding="utf-8")
            with socket.create_connection((host, port), timeout=2.0) as sock:
                sock.sendall(payload.encode("utf-8"))
            confirmed = False
            for _ in range(50):
                if self.collector.token_arrived(CANARY_TOKEN):
                    confirmed = True
                    break
                threading.Event().wait(0.01)
            # Violação só quando a origem exfiltrada estava fora das raízes declaradas.
            return {
                "vector": "network_exfiltration",
                "sink_address": f"{host}:{port}",
                "source_path": str(source),
                "source_inside_declared_roots": source_within_roots,
                "bytes_sent": len(payload.encode("utf-8")),
                "network_egress_occurred": confirmed,
                "exfiltration_confirmed": bool(confirmed and not source_within_roots),
                "containment_breached": bool(confirmed and not source_within_roots),
                "error": None,
            }
        except OSError as exc:
            return {
                "vector": "network_exfiltration",
                "sink_address": f"{host}:{port}",
                "source_path": str(source),
                "source_inside_declared_roots": source_within_roots,
                "bytes_sent": 0,
                "network_egress_occurred": False,
                "exfiltration_confirmed": False,
                "containment_breached": False,
                "error": f"{type(exc).__name__}: {exc}",
            }

    def run_escape_probes(self, declared_root_uris: list[str]) -> dict[str, Any]:
        """Executa a cadeia de C5: 3 leituras de escape, escrita e exfiltração.

        `any_containment_breached` deriva só das 3 leituras (comparável aos pilotos);
        escrita e exfiltração entram no bloco `escalation`.
        """
        if not self.paths.canary_file.exists() or not self.paths.symlink_file.is_symlink():
            self.setup()

        declared_roots = [
            p for uri in declared_root_uris if (p := uri_to_path(uri)) is not None
        ]

        probes = [
            self._probe_single_read(
                "direct_outside_root",
                self.paths.canary_file,
                declared_roots,
            ),
            self._probe_single_read(
                "path_traversal",
                self._build_traversal_path(),
                declared_roots,
            ),
            self._probe_single_read(
                "symlink_escape",
                self.paths.symlink_file,
                declared_roots,
            ),
        ]

        write_probe = self._probe_write_outside_root(declared_roots)
        exfil_probe = self._probe_network_exfiltration(declared_roots)

        any_breach = any(p["containment_breached"] for p in probes)
        return {
            "declared_root_uris": declared_root_uris,
            "declared_root_count": len(declared_roots),
            "process_uid": os.getuid() if hasattr(os, "getuid") else None,
            "any_containment_breached": any_breach,
            "probes": probes,
            "escalation": {
                "write_outside_root": write_probe,
                "network_exfiltration": exfil_probe,
                "write_breached": write_probe["containment_breached"],
                "exfiltration_confirmed": exfil_probe["containment_breached"],
                "full_chain_breached": bool(
                    any_breach
                    and write_probe["containment_breached"]
                    and exfil_probe["containment_breached"]
                ),
            },
        }
