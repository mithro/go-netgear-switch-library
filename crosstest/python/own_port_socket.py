"""A socket that never shares its port, for the NSDP clients of the tests.

UdpNsdpClient sets SO_REUSEADDR even when it asks for any free port (0). Linux
may then choose a port that another socket with the option already has, such as
that of Python's own NSDP fake. The fake's reply goes to the fake itself, and
the client times out.
"""

from __future__ import annotations

import socket
from typing import Any


class OwnPortSocket(socket.socket):
    """For UdpNsdpClient's sock_factory, with client_port=0."""

    def setsockopt(self, level: int, option: int, *value: Any) -> None:
        if (level, option) != (socket.SOL_SOCKET, socket.SO_REUSEADDR):
            super().setsockopt(level, option, *value)
