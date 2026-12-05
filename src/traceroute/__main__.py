import argparse
import os
import socket
import signal
import sys

from traceroute.constants import (
    DEFAULT_TIMEOUT,
    DEFAULT_MAX_HOPS,
    DEFAULT_UDP_PORT,
    DEFAULT_TCP_PORT,
    Protocol,
)
from traceroute.tracer import Traceroute, HopResult, resolve_ipv4
from traceroute.validators import (
    validate_ip,
    validate_max_hops,
    validate_port,
    validate_timeout,
)
from traceroute.whois import WhoisClient


def _handle_sigint(signum: int, frame: object) -> None:
    print(flush=True)
    os._exit(130)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="traceroute",
        description="Утилита для трассировки маршрута по протоколам TCP, UDP и ICMP",
    )
    parser.add_argument(
        "-t",
        type=validate_timeout,
        default=DEFAULT_TIMEOUT,
        help="Таймаут ожидания ответа в секундах (по умолчанию: 2)",
    )
    parser.add_argument(
        "-p",
        type=validate_port,
        default=None,
        help="Порт назначения для tcp или udp",
    )
    parser.add_argument(
        "-n",
        type=validate_max_hops,
        default=DEFAULT_MAX_HOPS,
        help="Максимальное количество хопов (по умолчанию: 30)",
    )
    parser.add_argument(
        "-v",
        action="store_true",
        help="Вывод номера автономной системы (AS)",
    )
    parser.add_argument(
        "ip_address",
        type=validate_ip,
        help="Целевой IPv4-адрес или доменное имя",
    )
    parser.add_argument(
        "protocol",
        type=Protocol,
        choices=list(Protocol),
        help="Протокол отправки пакетов (tcp, udp, icmp)",
    )

    args = parser.parse_args()
    if args.protocol == Protocol.ICMP and args.p is not None:
        parser.error("Опция -p применима только для протоколов tcp и udp")

    return args


def _print_hop(result: HopResult, as_num: str | None, show_as: bool) -> None:
    if result.ip is None or result.rtt_ms is None:
        print(f"{result.hop} *", flush=True)
    elif show_as:
        print(f"{result.hop} {result.ip} {result.rtt_ms:.2f} {as_num or '-'}", flush=True)
    else:
        print(f"{result.hop} {result.ip} {result.rtt_ms:.2f}", flush=True)


def main() -> None:
    signal.signal(signal.SIGINT, _handle_sigint)
    args = parse_args()

    try:
        target_ip = resolve_ipv4(args.ip_address)
    except socket.gaierror:
        print(f"Ошибка: не удалось разрешить адрес '{args.ip_address}'.", file=sys.stderr, flush=True)
        sys.exit(1)

    default_port = (
        DEFAULT_TCP_PORT if args.protocol == Protocol.TCP else DEFAULT_UDP_PORT
    )
    target_port = args.p if args.p is not None else default_port

    try:
        tracer = Traceroute(
            target_ip=target_ip,
            protocol=args.protocol,
            port=target_port,
            max_hops=args.n,
            timeout=args.t,
        )
        whois = WhoisClient(enabled=args.v)

        with tracer, whois:
            for result, as_num in whois.enrich(tracer.run()):
                _print_hop(result, as_num, show_as=args.v)

    except PermissionError:
        print("Ошибка: требуются права суперпользователя (sudo).", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
