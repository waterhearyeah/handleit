"""Tailscale addresses: the lab's devices reach each other over Tailscale, so these are the IPs to show."""

import ipaddress

TAILSCALE_NET = ipaddress.ip_network("100.64.0.0/10")  # Tailscale gives every device one address in this range


def is_tailscale(address: str | None) -> bool:
    """True for an IPv4 address in Tailscale's range; False for anything else, including None."""
    try:
        return ipaddress.ip_address(address or "") in TAILSCALE_NET
    except ValueError:
        return False
