import os
import random
import socket
import time
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from types import TracebackType
from typing import Any, Self

from scapy.config import conf
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.packet import Packet

from traceroute.constants import Protocol

conf.verb = 0


def resolve_ipv4(host: str) -> str:
    return socket.gethostbyname(host)


@dataclass(frozen=True)
class HopResult:
    hop: int
    ip: str | None
    rtt_ms: float | None


class Traceroute:
    def __init__(
        self,
        *,
        target_ip: str,
        protocol: Protocol,
        port: int,
        max_hops: int,
        timeout: float,
    ) -> None:
        self.target_ip = target_ip
        self.protocol = protocol
        self.port = port
        self.max_hops = max_hops
        self.timeout = timeout
        self._socket: Any = None
        self._icmp_id: int = os.getpid() & 0xFFFF

    def __enter__(self) -> Self:
        self._socket = conf.L3socket()
        return self

    def __exit__(
            self,
            exc_type: type[BaseException] | None,
            exc_val: BaseException | None,
            exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        if self._socket is not None:
            self._socket.close()
            self._socket = None

    def run(self) -> Generator[HopResult]:
        if self._socket is None:
            raise RuntimeError("Traceroute должен использоваться внутри контекстного менеджера")

        for ttl in range(1, self.max_hops + 1):
            with self._reserve_local_port() as source_port:
                packet = self._build_packet(ttl=ttl, source_port=source_port)

                start_time = time.perf_counter()
                reply = self._socket.sr1(packet, timeout=self.timeout, verbose=0)
                elapsed_ms = (time.perf_counter() - start_time) * 1000

                if reply is None:
                    yield HopResult(hop=ttl, ip=None, rtt_ms=None)
                    continue

                if (
                        self.protocol == Protocol.TCP
                        and reply.haslayer(TCP)
                        and (int(reply[TCP].flags) & 0x16) == 0x12
                ):
                    rst_packet = IP(dst=self.target_ip) / TCP(
                        dport=self.port,
                        sport=reply[TCP].dport,
                        seq=reply[TCP].ack,
                        flags="R",
                    )
                    self._socket.send(rst_packet)

                yield HopResult(hop=ttl, ip=reply.src, rtt_ms=elapsed_ms)

                if self._is_target_reached(reply):
                    break

    def _build_packet(self, *, ttl: int, source_port: int) -> Packet:
        ip_layer = IP(dst=self.target_ip, ttl=ttl)

        if self.protocol == Protocol.ICMP:
            return ip_layer / ICMP(id=self._icmp_id, seq=ttl)
        if self.protocol == Protocol.TCP:
            seq_num = random.randint(1, 2 ** 32 - 1)
            return ip_layer / TCP(sport=source_port, dport=self.port, seq=seq_num, flags="S")
        if self.protocol == Protocol.UDP:
            return ip_layer / UDP(sport=source_port, dport=self.port)

        raise ValueError(f"Неподдерживаемый протокол {self.protocol}")

    @contextmanager
    def _reserve_local_port(self) -> Generator[int]:
        if self.protocol == Protocol.ICMP:
            yield 0
            return

        sock_type = socket.SOCK_STREAM if self.protocol == Protocol.TCP else socket.SOCK_DGRAM
        sock = socket.socket(socket.AF_INET, sock_type)

        try:
            sock.bind(("0.0.0.0", 0))
            port: int = sock.getsockname()[1]
            yield port
        finally:
            sock.close()

    def _is_target_reached(self, reply: Packet) -> bool:
        if reply.src == self.target_ip:
            return True
        if self.protocol == Protocol.ICMP and reply.haslayer(ICMP) and reply[ICMP].type == 0:
            return True
        if self.protocol == Protocol.TCP and reply.haslayer(TCP):
            return True
        if reply.haslayer(ICMP) and reply[ICMP].type == 3:
            return True

        return False
