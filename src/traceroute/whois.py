import ipaddress
import socket
import threading
from collections import deque
from concurrent.futures import ThreadPoolExecutor, Future
from types import TracebackType
from typing import Self, Iterable, Generator

from traceroute.constants import (
    IANA_WHOIS_SERVER,
    WHOIS_PORT,
    WHOIS_TIMEOUT,
    WHOIS_MAX_WORKERS
)
from traceroute.tracer import HopResult

AS_PREFIXES = ("origin:", "originas:", "aut-num:")


class WhoisClient:
    def __init__(
            self,
            enabled: bool = True,
            timeout: float = WHOIS_TIMEOUT,
            max_workers: int = WHOIS_MAX_WORKERS,
    ) -> None:
        self.enabled = enabled
        self.timeout = timeout

        self._as_cache: dict[str, Future[str | None]] = {}
        self._refer_cache: dict[str, str] = {}

        self._lock = threading.Lock()
        self._executor = ThreadPoolExecutor(max_workers=max_workers) if enabled else None

    def __enter__(self) -> Self:
        return self

    def __exit__(
            self,
            exc_type: type[BaseException] | None,
            exc_val: BaseException | None,
            exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        if self._executor is not None:
            self._executor.shutdown(wait=False, cancel_futures=True)
            self._executor = None

    def enrich(
            self,
            hops: Iterable[HopResult],
    ) -> Generator[tuple[HopResult, str | None]]:
        if not self.enabled or self._executor is None:
            for hop in hops:
                yield hop, None
            return

        pending: deque[tuple[HopResult, Future[str | None]]] = deque()

        for hop in hops:
            pending.append((hop, self._submit_lookup(hop.ip)))

            while pending and pending[0][1].done():
                ready_hop, future = pending.popleft()
                yield ready_hop, future.result()

        while pending:
            ready_hop, future = pending.popleft()
            yield ready_hop, future.result()

    def _submit_lookup(self, ip: str | None) -> Future[str | None]:
        if not ip or not self._is_global_ip(ip) or self._executor is None:
            empty_future: Future[str | None] = Future()
            empty_future.set_result(None)
            return empty_future

        with self._lock:
            if ip not in self._as_cache:
                self._as_cache[ip] = self._executor.submit(self._lookup_as, ip)
            return self._as_cache[ip]

    def _lookup_as(self, ip: str) -> str | None:
        prefix = ip.split(".", maxsplit=1)[0]
        with self._lock:
            target_server = self._refer_cache.get(prefix)

        if target_server is None:
            iana_response = self._query_server(IANA_WHOIS_SERVER, ip)
            if not iana_response:
                return None
            target_server = self._extract_refer_server(iana_response) or IANA_WHOIS_SERVER
            with self._lock:
                self._refer_cache[prefix] = target_server

        server_lower = target_server.lower()
        if "arin" in server_lower:
            query = f"p + {ip}"
        elif "apnic" in server_lower:
            query = f"-r -T route,inetnum {ip}"
        elif "ripe" in server_lower:
            query = f"-r {ip}"
        else:
            query = ip

        rir_response = self._query_server(target_server, query)
        if not rir_response:
            return None

        return self._extract_as_number(rir_response)

    @staticmethod
    def _extract_refer_server(response: str) -> str | None:
        for line in response.splitlines():
            clean_line = line.strip()

            if clean_line.lower().startswith("refer:"):
                _, value = clean_line.split(":", maxsplit=1)
                server = value.strip()

                if server:
                    return server

        return None

    @staticmethod
    def _extract_as_number(response: str) -> str | None:
        found_as: list[str] = []

        for line in response.splitlines():
            clean_line = line.strip()

            if clean_line.lower().startswith(AS_PREFIXES):
                _, value = clean_line.split(":", maxsplit=1)

                parts = value.strip().split()
                if not parts:
                    continue

                as_token = parts[0].strip(",").upper()
                if as_token.startswith("AS") and as_token[2:].isdigit():
                    found_as.append(as_token)

        return found_as[-1] if found_as else None

    def _query_server(self, server: str, query: str) -> str:
        try:
            with socket.create_connection((server, WHOIS_PORT), timeout=self.timeout) as sock:
                sock.sendall(f"{query}\r\n".encode("ascii"))
                chunks: list[bytes] = []

                while True:
                    data = sock.recv(4096)
                    if not data:
                        break
                    chunks.append(data)

            return b"".join(chunks).decode("utf-8", errors="replace")

        except OSError:
            return ""

    @staticmethod
    def _is_global_ip(ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip).is_global
        except ValueError:
            return False
