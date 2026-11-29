"""The host's own address as pasta gives it to a container: read from the
routing table at arming and at diagnosis, never from the config.

Installed to /usr/libexec/workloadctl/host_address.py.
"""
import socket


def host_address() -> str | None:
    """The source address of the host's IPv4 default route, which pasta
    copies into the container. A UDP connect() picks it and sends nothing."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))
            return s.getsockname()[0]
    except OSError:
        return None
