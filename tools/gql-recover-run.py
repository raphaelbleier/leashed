"""Runs inside bb-toolbox: clairvoyance 2.5.5 with a forced proxy and a hard throttle.

Upstream has no rate limit option and its aiohttp session ignores the proxy environment, so this
launcher (a) refuses to run without the container's proxy env (Caido -> enforcer -> VPN) and forces
it on every request, (b) serialises requests (one in flight) with a minimum gap, including retries.
Usage: python3 gql-recover-run.py <site-dir> <delay-seconds> <clairvoyance args...>
"""
import asyncio, contextvars, os, sys, time

site, delay, argv = sys.argv[1], float(sys.argv[2]), sys.argv[3:]
sys.path.insert(0, site)
proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
if not proxy:
    sys.exit("gql-recover-run: no HTTPS_PROXY in the container, refusing to send direct")

import importlib  # noqa: E402

# import_module: the package __init__ re-exports a function named cli, which `from clairvoyance import cli` would return
_client = importlib.import_module("clairvoyance.client")
_cli = importlib.import_module("clairvoyance.cli")

_orig_init, _orig_post = _client.Client.__init__, _client.Client.post
_held = contextvars.ContextVar("held", default=False)
_lock, _last = None, [0.0]


def _init(self, *a, **kw):
    kw["proxy"] = proxy
    _orig_init(self, *a, **kw)
    self.proxy = proxy


async def _post(self, document, retries=0):
    global _lock
    if _lock is None:
        _lock = asyncio.Lock()
    nested = _held.get()  # upstream retries recurse into post() while still inside its slot
    if not nested:
        await _lock.acquire()
        _held.set(True)
    try:
        wait = delay - (time.monotonic() - _last[0])
        if wait > 0:
            await asyncio.sleep(wait)
        _last[0] = time.monotonic()
        return await _orig_post(self, document, retries)
    finally:
        if not nested:
            _held.set(False)
            _lock.release()


_client.Client.__init__, _client.Client.post = _init, _post
_cli.cli(argv)
