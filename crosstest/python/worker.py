"""Long-lived Python half of the write, read, CLI and MCP comparisons.

test/crosslang/worker.go starts a few of these with the reference library's own
interpreter and keeps them for the whole run, so the cost of starting Python is
paid once. Each line on stdin is a JSON request ``{"cmd": ..., ...}`` and each
line on stdout is its JSON reply, ``{"ok": ...}`` or ``{"crash": traceback}``.

The worker holds no expectations: it runs the library, the fakes and the CLI and
reports what they did. All comparing is done in Go.
"""

from __future__ import annotations

import contextlib
import copy
import dataclasses
import enum
import io
import json
import logging
import socketserver
import sys
import traceback
import warnings
from typing import Any

warnings.filterwarnings("ignore")  # paramiko on a newer cryptography

from netgear_switch.cli.main import main as cli_main  # noqa: E402
from netgear_switch.models import PortSpeed, VlanMode  # noqa: E402
from netgear_switch.protocols.cli.commands import cli_spec  # noqa: E402
from netgear_switch.protocols.http.endpoints import http_spec  # noqa: E402
from netgear_switch.registry import Backend, get_model  # noqa: E402
from netgear_switch.snmp_write import PoeCycleTimeouts  # noqa: E402
from netgear_switch.sync_api import SyncSwitch  # noqa: E402
from netgear_switch.virtual.faces.http import VirtualHttpFace  # noqa: E402
from netgear_switch.virtual.faces.mibview import StateMibView  # noqa: E402
from netgear_switch.virtual.faces.nsdp import VirtualNsdpFace  # noqa: E402
from netgear_switch.virtual.faces.snmp import VirtualSnmpFace  # noqa: E402
from netgear_switch.virtual.faces.ssh import VirtualSshFace  # noqa: E402
from netgear_switch.virtual.faces.telnet import VirtualTelnetFace  # noqa: E402
from netgear_switch.virtual.server import VirtualSwitch  # noqa: E402
from netgear_switch.virtual.state import (  # noqa: E402
    PortSim,
    SyslogCollectorSim,
    VirtualSwitchState,
    VlanSim,
)


@dataclasses.dataclass
class Fake:
    host: str
    state: Any
    face: Any
    seed: Any
    view: Any


FAKES: dict[int, Fake] = {}
# Connections of Python's library to CLI fakes, by address: paramiko takes most of
# a second to set one up, so they are kept until something fails or the fake goes.
CONNECTIONS: dict[str, Any] = {}

# Not state: the salt of the last NSDP login, and the bookkeeping of the last SET.
VOLATILE_STATE = {"nsdp_last_salt", "pdu_egress_writes"}


def plain(value: Any) -> Any:
    """``value`` as JSON types, keeping every field of every dataclass."""
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {f.name: plain(getattr(value, f.name)) for f in dataclasses.fields(value)}
    if isinstance(value, enum.Enum):
        return value.value
    if isinstance(value, dict):
        return {str(k): plain(v) for k, v in value.items()}
    if isinstance(value, (set, frozenset)):
        return sorted((plain(v) for v in value), key=repr)
    if isinstance(value, (list, tuple)):
        return [plain(v) for v in value]
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, float) and value != value:
        return "nan"
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    return repr(value)


# shutdown() waits for serve_forever() to look up, every half second by default:
# most of the time that a case over HTTP would take.
socketserver.BaseServer.serve_forever.__defaults__ = (0.01,)


_oid_map = VirtualSwitchState.oid_map


def _oid_map_with_lldp_kinds(self: VirtualSwitchState) -> dict[str, tuple[str, str]]:
    """Python's fake leaves out what kind each LLDP ID is, columns 4 and 6, without
    which Go gives an ID as octets. Python's library does not read them."""
    out = _oid_map(self)
    for nb in self.lldp:
        for column, value, mac, other in ((4, nb.chassis, 4, 7), (6, nb.port_id, 3, 5)):
            oid = f"1.0.8802.1.1.2.1.4.1.1.{column}.{nb.time_mark}.{nb.local_port}.{nb.rem_idx}"
            assert oid not in out, "Python's fake has the kinds now: remove this"
            is_mac = len(value) == 6 and not (value.isascii() and value.isprintable())
            out[oid] = ("INTEGER", str(mac if is_mac else other))
    return out


VirtualSwitchState.oid_map = _oid_map_with_lldp_kinds

# Ports set to "10G Full" on the captured switches, as on Go's fakes. Python's have
# them on auto; see _KNOWN_FORCED_SPEED_DIVERGENCE in cc3_read_diff.py.
FORCED_10G = {"gsm7252ps": range(49, 53), "gsm7228ps": range(51, 53), "m4300-24x": range(21, 25)}


def furnish(state: VirtualSwitchState, backend: Backend) -> None:
    """Add what the Go tests' seedState() adds to Go's, and put some seeds right."""
    for port in FORCED_10G.get(state.model_key, ()):
        assert state.ports[port].physical_mode == "Auto", "Python's fake has a set speed now"
        state.ports[port].physical_mode = "10G Full"
    if state.model_key == "gsm7252ps":
        # As on the switch and on Go's fake; cc3_read_diff.py compares the seeds
        # themselves and has the evidence (_KNOWN_LAG_MEMBER_DIVERGENCE).
        for vlan in state.vlans.values():
            lag_ports = vlan.member & {50, 51}
            vlan.member -= lag_ports
            # Python's web page makes such a port a member at any write (see
            # configuredOnly in known.go). VLAN 1, which has them from the seed,
            # shows that; in the other VLANs it would only hide other faults.
            if backend is not Backend.HTTP:
                vlan.configured_only |= lag_ports
    if not state.syslog.collectors:
        state.syslog.collectors.append(SyslogCollectorSim("192.0.2.200", 514, 6))
    if not state.ports:
        for port in range(1, 5):
            state.ports[port] = PortSim(f"0/{port}", True, True, 1000)
            state.pvids[port] = 1
        everyone = {1, 2, 3, 4}
        state.vlans[1] = VlanSim("default", everyone, set(everyone))
        state.vlans[2] = VlanSim("two", {3})


def start(req: dict[str, Any]) -> dict[str, Any]:
    """Serve one backend of a freshly seeded model, and no other.

    ``VirtualSwitch`` would serve them all, and then nobody would notice a
    library that dialled another one than it was asked for.
    """
    model, backend, host = get_model(req["model"]), Backend(req["backend"]), req["host"]
    state = VirtualSwitch(req["model"]).state
    furnish(state, backend)
    face: Any = None
    view: Any = None
    if backend is Backend.SNMP:
        view = StateMibView(state)
        face = VirtualSnmpFace(
            view, community=req["community"], host=host, port=req["port"]
        )
    elif backend is Backend.NSDP:
        face = VirtualNsdpFace(state, host=host, port=req["port"])
    elif backend is Backend.HTTP:
        face = VirtualHttpFace(
            state, http_spec(model), host=host, password=req["password"], port=req["port"]
        )
    else:
        listener = VirtualSshFace if backend is Backend.SSH else VirtualTelnetFace
        if "unsaved" in req:  # for the reload dialogue
            state.mark_saved()
            if req["unsaved"]:
                state.hostname = "unsaved"
            assert state.unsaved_changes == req["unsaved"]
        face = listener(
            state,
            cli_spec(model),
            username="admin",
            password=req["password"],
            host=host,
            port=req["port"],
        )
    seed = copy.deepcopy(state)
    port = face.start()
    FAKES[req["fake"]] = Fake(host, state, face, seed, view)
    return {"port": port}


def stop(req: dict[str, Any]) -> None:
    fake = FAKES.pop(req["fake"])
    hangup({"host": fake.host})
    fake.face.stop()


def reset(req: dict[str, Any]) -> None:
    """Seed a fake again while it runs."""
    fake = FAKES[req["fake"]]
    fake.state.restore(copy.deepcopy(fake.seed))
    if fake.view:
        fake.view.rebuild()


def state(req: dict[str, Any]) -> Any:
    fields = plain(FAKES[req["fake"]].state)
    return {k: v for k, v in fields.items() if k not in VOLATILE_STATE}


def hangup(req: dict[str, Any]) -> None:
    conn = CONNECTIONS.pop(req["host"], None)
    if conn:
        conn.close()


class Kept:
    """A connection whose close() leaves it open for the next operation."""

    def __init__(self, transport: Any) -> None:
        self._transport = transport

    def __getattr__(self, name: str) -> Any:
        return getattr(self._transport, name)

    def close(self) -> None:
        pass


def connection(req: dict[str, Any], model: Any) -> Any:
    """Built here because the facade picks SSH whichever of the two is asked for."""
    from netgear_switch.transport.cli.ssh import SshCliTransport
    from netgear_switch.transport.cli.telnet import TelnetCliTransport

    host, spec = req["host"], cli_spec(model)
    limit = {"timeout": req["cli_timeout"]} if "cli_timeout" in req else {}
    if host not in CONNECTIONS:
        CONNECTIONS[host] = (
            SshCliTransport(host, "admin", req["password"], spec, **limit)
            if req["backend"] == "ssh"
            else TelnetCliTransport(
                host, "admin", req["password"], spec, port=spec.telnet_port, **limit
            )
        )
    return Kept(CONNECTIONS[host])


def build_switch(req: dict[str, Any], cleanup: list[Any]) -> SyncSwitch:
    model = get_model(req["model"])
    host, backend = req["host"], Backend(req["backend"])
    kwargs: dict[str, Any] = {}
    if backend is Backend.NSDP:
        # Port 0: the default client port can serve only one switch at a time.
        from netgear_switch.transport.sync.nsdp_udp import UdpNsdpClient

        client = UdpNsdpClient(host, client_port=0)
        kwargs = {"nsdp_client": client, "nsdp_write_client": client}
    elif backend in (Backend.SSH, Backend.TELNET):
        kwargs["cli_client"] = connection(req, model)
    sw = SyncSwitch(
        model,
        host,
        snmp_community=req["community"],
        snmp_write_community=req["community"],
        nsdp_password=req["password"],
        http_password=req["password"],
        protected_ports=frozenset(req.get("protected") or ()),
        backend=backend,
        **kwargs,
    )
    cleanup.append(sw.close)
    return sw


def run_op(sw: SyncSwitch, req: dict[str, Any], op: str, args: dict[str, Any]) -> Any:
    if op == "reboot":  # the facade has none, only its writers do
        try:
            return sw._writer_for(Backend(req["backend"])).reboot(force=True)
        finally:
            hangup(req)
    if req.get("writer"):  # what the facade holds back
        return getattr(sw._writer_for(Backend(req["backend"])), op)(**args)
    return getattr(sw, op)(**args)


def lib(req: dict[str, Any]) -> dict[str, Any]:
    """Run one facade operation and report its value or the class it raised."""
    op, args = req["op"], dict(req.get("args") or {})
    if "mode" in args:
        args["mode"] = VlanMode(args["mode"])
    if op == "set_port_speed":
        mbps, full = args.pop("mbps"), args.pop("full_duplex")
        args["speed"] = PortSpeed.forced(mbps, full_duplex=full) if mbps else PortSpeed.auto()
    if op in ("cycle_poe", "clear_poe_fault"):
        args["timeouts"] = PoeCycleTimeouts(**req["timeouts"])
    cleanup: list[Any] = []
    try:
        value = run_op(build_switch(req, cleanup), req, op, args)
    except Exception as exc:  # noqa: BLE001 -- the error is the result
        hangup(req)
        return {"class": type(exc).__name__, "text": str(exc)}
    finally:
        for fn in reversed(cleanup):
            with contextlib.suppress(Exception):
                fn()
    if op == "get_pvids":  # pairs here, a struct in Go
        value = [{"Port": port, "Vlan": vlan} for port, vlan in value]
    return {"class": "", "value": plain(value)}


def cli(req: dict[str, Any]) -> dict[str, Any]:
    out, err = io.StringIO(), io.StringIO()
    stdin = io.StringIO(req.get("stdin") or "")

    def prompt(label: str) -> str:
        """getpass where there is no terminal. The real one would read the
        requests meant for this worker."""
        err.write(label)
        line = stdin.readline()
        if not line:
            raise EOFError
        return line.rstrip("\n")

    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli_main(
                req["argv"], stdin=stdin, env=req["env"], prompt=prompt
            )
        except SystemExit as exc:  # argparse
            code = exc.code if isinstance(exc.code, int) else int(exc.code is not None)
        except Exception:  # noqa: BLE001 -- what the interpreter would do with it
            traceback.print_exc()
            code = 1
    return {"exit": code, "stdout": out.getvalue(), "stderr": err.getvalue()}


COMMANDS = {
    "start": start,
    "stop": stop,
    "reset": reset,
    "state": state,
    "lib": lib,
    "cli": cli,
}


def main() -> None:
    logging.disable(logging.CRITICAL)
    replies = sys.stdout
    sys.stdout = sys.stderr
    for line in sys.stdin:
        req = json.loads(line)
        try:
            reply = {"ok": COMMANDS[req["cmd"]](req)}
        except Exception:  # noqa: BLE001 -- reported to the test, which fails
            reply = {"crash": traceback.format_exc()}
        replies.write(json.dumps(reply) + "\n")
        replies.flush()


if __name__ == "__main__":
    main()
