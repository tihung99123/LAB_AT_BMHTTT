"""Hostname matching kiểu RFC 6125 tối thiểu: SAN trước CN, wildcard chỉ left-most."""
from __future__ import annotations

import ipaddress


def _dns_match(pattern: str, hostname: str) -> bool:
    pattern, hostname = pattern.rstrip(".").lower(), hostname.rstrip(".").lower()
    if "*" not in pattern:
        return pattern == hostname
    labels = pattern.split(".")
    host_labels = hostname.split(".")
    return (
        len(labels) == len(host_labels)
        and labels[0] == "*"
        and all(label and "*" not in label for label in labels[1:])
        and labels[1:] == host_labels[1:]
    )


def match_hostname(record, hostname: str) -> tuple[bool, str]:
    """Return (match, evidence). IP literal chỉ so với IP SAN."""
    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        ip = None
    if ip is not None:
        ok = str(ip) in record.sans_ip
        return ok, f"IP SAN={record.sans_ip!r}"
    names = record.sans_dns if record.has_san_extension else ([record.common_name] if record.common_name else [])
    if not names:
        return False, "không có DNS SAN (CN fallback chỉ dùng khi không có SAN extension)"
    for name in names:
        if name and _dns_match(name, hostname):
            return True, f"matched={name}"
    return False, f"names={names!r}"
