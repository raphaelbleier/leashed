"""SOCKS5 gate for raw TCP to exact host:port pairs listed as tcp_targets in active engagements.

Runs as uid 1500 in egress's network namespace (so it leaves only via the tunnel), listens on
127.0.0.1:1081, no auth, CONNECT only, by hostname only (IP literals refused unless listed).
Every open/deny/close goes to /log/tcp-YYYY-MM-DD.jsonl. Scope is re-read on every connection.
Use from the toolbox with proxychains4 (socks5 127.0.0.1 1081).
"""
from __future__ import annotations

import asyncio
import json
import os
import struct
import time
from pathlib import Path

from enforcer import LOG_DIR, ROOT
from gates import guard_resolver
from scope import listed_networks, load_active

PORT = int(os.environ.get("TCPGATE_PORT", "1081"))


def log(**ev):
    ev["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
    try:
        with open(LOG_DIR / f"tcp-{time.strftime('%Y-%m-%d', time.gmtime())}.jsonl", "a") as f:
            f.write(json.dumps(ev) + "\n")
    except OSError:
        pass


def allowed(host: str, port: int) -> str:
    key = f"{host.lower().rstrip('.')}:{port}"
    return next((e.slug for e in load_active(ROOT) if key in e.tcp), "")


async def pipe(r, w, counter, k):
    try:
        while data := await r.read(65536):
            counter[k] += len(data)
            w.write(data)
            await w.drain()
    except (ConnectionError, asyncio.IncompleteReadError):
        pass
    finally:
        try:
            w.close()
        except Exception:
            pass


async def handle(cr, cw):
    try:
        ver, n = await cr.readexactly(2)
        await cr.readexactly(n)
        cw.write(b"\x05\x00")
        ver, cmd, _, atyp = await cr.readexactly(4)
        if atyp == 3:
            host = (await cr.readexactly((await cr.readexactly(1))[0])).decode()
        elif atyp == 1:
            host = ".".join(map(str, await cr.readexactly(4)))
        else:
            await cr.readexactly(16)
            host = "ipv6"
        port = struct.unpack(">H", await cr.readexactly(2))[0]
    except (asyncio.IncompleteReadError, ConnectionError):
        cw.close()
        return
    slug = allowed(host, port) if cmd == 1 else ""
    if not slug:
        log(ev="block", host=host, port=port, cmd=cmd)
        cw.write(b"\x05\x02\x00\x01" + bytes(6))
        cw.close()
        return
    try:
        ur, uw = await asyncio.wait_for(asyncio.open_connection(host, port), 20)
    except Exception as e:
        log(ev="error", engagement=slug, host=host, port=port, error=str(e))
        cw.write(b"\x05\x04\x00\x01" + bytes(6))
        cw.close()
        return
    cw.write(b"\x05\x00\x00\x01" + bytes(6))
    log(ev="open", engagement=slug, host=host, port=port)
    c = {"up": 0, "down": 0}
    await asyncio.gather(pipe(cr, uw, c, "up"), pipe(ur, cw, c, "down"))
    log(ev="close", engagement=slug, host=host, port=port, **c)


async def main():
    srv = await asyncio.start_server(handle, "127.0.0.1", PORT)
    guard_resolver(lambda: listed_networks(load_active(ROOT)))  # a tcp_target must not resolve to Caido or this gate
    async with srv:
        await srv.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
