"""Conexão HTTP segura para baixar URLs hostis a partir de um site público.

Validar o DNS e depois deixar a biblioteca resolver o nome de novo abre espaço para DNS rebinding: o domínio
responde um IP público na checagem e 127.0.0.1 na conexão. Aqui o IP validado é o mesmo que recebe a conexão.
"""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
import zlib
from collections import deque

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

# Genérico de propósito: um nome próprio avisaria o dono do C2 de que está sendo investigado
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"


class BlockedAddressError(OSError):
    """O host resolve para um endereço que não é público."""


def is_ip_public(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError:
        return False
    return ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_unspecified)


def connect_public(host: str, port: int, timeout: float | None) -> socket.socket:
    """Resolve uma única vez, exige que todos os IPs sejam públicos e conecta exatamente neles."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos or not all(is_ip_public(info[4][0]) for info in infos):
        raise BlockedAddressError(f"{host} resolve para endereço não-público")
    error: OSError | None = None
    for family, kind, proto, _, address in infos:
        sock = socket.socket(family, kind, proto)
        try:
            sock.settimeout(timeout)
            sock.connect(address)
            return sock
        except OSError as exc:
            error = exc
            sock.close()
    raise error or OSError("Falha ao conectar")


class Deadline:
    """Prazo total da inspeção. Encerra as conexões, pois um servidor que pinga bytes nunca estoura o timeout comum."""

    def __init__(self, seconds: float) -> None:
        self.expired = False
        self._socks: list[socket.socket] = []
        self._lock = threading.Lock()
        self._timer = threading.Timer(seconds, self._expire)
        self._timer.daemon = True

    def __enter__(self) -> Deadline:
        self._timer.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._timer.cancel()
        with self._lock:
            for s in self._socks:
                s.close()
            self._socks.clear()

    def watch(self, sock: socket.socket) -> None:
        copy = sock.dup()  # o TLS assume o socket original; a cópia continua encerrando a mesma conexão
        with self._lock:
            self._socks.append(copy)
            if self.expired:
                self._shutdown(copy)

    def _expire(self) -> None:
        with self._lock:
            self.expired = True
            for s in self._socks:
                self._shutdown(s)

    @staticmethod
    def _shutdown(sock: socket.socket) -> None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


class _PublicOnlyAdapter(HTTPAdapter):
    def __init__(self, deadline: Deadline) -> None:
        self._deadline = deadline
        super().__init__(max_retries=0)

    def init_poolmanager(self, *args, **kwargs) -> None:
        super().init_poolmanager(*args, **kwargs)
        deadline = self._deadline

        def new_conn(conn) -> socket.socket:
            sock = connect_public(conn.host.strip("[]"), conn.port, conn.timeout)
            deadline.watch(sock)
            return sock

        http_conn = type("PublicHTTPConnection", (HTTPConnection,), {"_new_conn": new_conn})
        https_conn = type("PublicHTTPSConnection", (HTTPSConnection,), {"_new_conn": new_conn})
        self.poolmanager.pool_classes_by_scheme = {
            "http": type("PublicHTTPPool", (HTTPConnectionPool,), {"ConnectionCls": http_conn}),
            "https": type("PublicHTTPSPool", (HTTPSConnectionPool,), {"ConnectionCls": https_conn}),
        }


def public_session(deadline: Deadline) -> requests.Session:
    session = requests.Session()
    session.trust_env = False  # sem proxy nem .netrc do servidor: os dois contornariam a checagem
    session.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*", "Accept-Encoding": "identity"})
    for prefix in ("http://", "https://"):
        session.mount(prefix, _PublicOnlyAdapter(deadline))
    return session


def read_capped(resp: requests.Response, max_bytes: int) -> tuple[bytes, bool]:
    """Lê até max_bytes. Se o servidor comprimir mesmo sem pedirmos, a expansão também respeita o limite."""
    data = bytearray()
    while len(data) <= max_bytes:
        chunk = resp.raw.read(65536, decode_content=False)
        if not chunk:
            break
        data += chunk
    if resp.headers.get("Content-Encoding", "").strip().lower() in {"gzip", "x-gzip", "deflate"}:
        try:
            data = bytearray(zlib.decompressobj(47).decompress(bytes(data), max_bytes + 1))
        except zlib.error:
            pass  # cabeçalho mentiroso: inspeciona os bytes como vieram
    return bytes(data[:max_bytes]), len(data) > max_bytes


class RateLimiter:
    """Limite do processo inteiro: o visitante contorna um limite por sessão só recarregando a página."""

    def __init__(self, max_calls: int, window: float) -> None:
        self._max, self._window = max_calls, window
        self._calls: deque[float] = deque()
        self._lock = threading.Lock()

    def allow(self) -> bool:
        now = time.monotonic()
        with self._lock:
            while self._calls and now - self._calls[0] > self._window:
                self._calls.popleft()
            if len(self._calls) >= self._max:
                return False
            self._calls.append(now)
            return True
