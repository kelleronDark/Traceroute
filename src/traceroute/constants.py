from enum import StrEnum


class Protocol(StrEnum):
    TCP = "tcp"
    UDP = "udp"
    ICMP = "icmp"

DEFAULT_TIMEOUT = 2.0
DEFAULT_MAX_HOPS = 30
DEFAULT_TCP_PORT = 80
DEFAULT_UDP_PORT = 33434

IANA_WHOIS_SERVER: str = "whois.iana.org"
WHOIS_PORT: int = 43
WHOIS_TIMEOUT: float = 1.5
WHOIS_MAX_WORKERS: int = 4