"""
DNS intelligence for Sentinel URL analysis.

Checks whether a hostname resolves and collects basic address records.

Important:
DNS failure is NOT automatically treated as a malicious verdict.

A domain may fail to resolve because of temporary DNS problems, network
problems, blocked requests, invalid domains, or unavailable DNS servers.
It is only one weak signal among several.

Implementation note:
This uses the operating-system resolver (socket.getaddrinfo) for A/AAAA
lookups. That keeps scans fast and works on machines where direct DNS
queries to raw port 53 are blocked (VPNs, corporate networks, Windows
configurations). MX/NS records are optional presentation detail, so they
are intentionally not queried here.
"""

import socket


def analyze_dns(hostname: str) -> dict:
    """Return resolution status and address records for a hostname.

    Shape is kept compatible with app/services/url_analysis.py:

        available, resolves, errors, a_records, aaaa_records,
        mx_records, ns_records
    """
    if not hostname or not hostname.strip():
        return {
            "available": False,
            "reason": "hostname missing",
        }

    hostname = hostname.strip()

    results = {
        "available": True,
        "a_records": [],
        "aaaa_records": [],
        "mx_records": [],
        "ns_records": [],
        "resolves": False,
        "errors": [],
    }

    try:
        # AF_UNSPEC returns both IPv4 and IPv6 addresses.
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)

        for family, _, _, _, sockaddr in infos:
            address = sockaddr[0]

            if family == socket.AF_INET:
                if address not in results["a_records"]:
                    results["a_records"].append(address)
            elif family == socket.AF_INET6:
                if address not in results["aaaa_records"]:
                    results["aaaa_records"].append(address)

        results["resolves"] = bool(
            results["a_records"] or results["aaaa_records"]
        )

        if not results["resolves"]:
            results["errors"].append("no address records returned")

    except socket.gaierror as exc:
        # EAI_NONAME / WSAHOST_NOT_FOUND means the name does not exist.
        if exc.errno in (socket.EAI_NONAME, 11001):
            results["errors"].append("domain does not exist")
        else:
            results["errors"].append("dns lookup failed")

    except Exception:
        results["errors"].append("dns lookup error")

    return results


if __name__ == "__main__":
    for test_domain in (
        "google.com",
        "github.com",
        "example.com",
        "this-domain-definitely-does-not-exist-12345.com",
    ):
        print(f"{test_domain}: {analyze_dns(test_domain)}")
