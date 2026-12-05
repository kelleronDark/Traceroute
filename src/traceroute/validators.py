import argparse
import ipaddress
import math
import re


HOSTNAME_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-zA-Z0-9-]{1,63}(?<!-)(\.(?!-)[a-zA-Z0-9-]{1,63}(?<!-))*\.?$"
)

def validate_ip(value: str) -> str:
    host = value.strip()
    if not host:
        raise argparse.ArgumentTypeError("IP-адрес или домен не может быть пустым")

    try:
        ipaddress.IPv4Address(host)
        return host
    except ValueError:
        pass

    if not HOSTNAME_PATTERN.match(host):
        raise argparse.ArgumentTypeError(f"Некорректный IPv4-адрес или доменное имя: {host}")

    return host


def validate_port(value: str) -> int:
    try:
        port = int(value)
    except (ValueError, TypeError) as err:
        raise argparse.ArgumentTypeError(f"Порт должен быть целым числом: {value}") from err

    if not (1 <= port <= 65535):
        raise argparse.ArgumentTypeError(f"Порт должен быть в диапазоне 1..65535: {port}")
    return port


def validate_timeout(value: str) -> float:
    try:
        timeout = float(value)
    except (ValueError, TypeError) as err:
        raise argparse.ArgumentTypeError(f"Таймаут должен быть числом: {value}") from err

    if not math.isfinite(timeout) or timeout <= 0:
        raise argparse.ArgumentTypeError(f"Таймаут должен быть строго положительным: {timeout}")
    return timeout


def validate_max_hops(value: str) -> int:
    try:
        hops = int(value)
    except (ValueError, TypeError) as err:
        raise argparse.ArgumentTypeError(f"Максимальное количество хопов должно быть целым числом: {value}") from err

    if hops <= 0:
        raise argparse.ArgumentTypeError(f"Максимальное количество хопов должно быть положительным: {hops}")
    return hops
