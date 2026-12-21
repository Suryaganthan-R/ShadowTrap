"""Start every sensor and the console: python -m shadowtrap"""
import asyncio
import contextlib
import logging
import signal
import sys

import uvicorn

from .config import Settings
from .core import Core
from .sensors import http, ssh, tcp
from .web.app import build_app

log = logging.getLogger("shadowtrap")


class Server(uvicorn.Server):
    """Two uvicorn servers share one loop, so signals are handled here instead."""

    @contextlib.contextmanager
    def capture_signals(self):
        yield


async def start(settings):
    """Bring everything up. Returns (core, servers, tasks)."""
    core = Core(settings)
    gate = ssh.LoginGate(core)
    servers, tasks = [], [asyncio.create_task(core.run()), asyncio.create_task(core.maintenance())]

    sensors = [
        ("SSH", settings.ssh_port, lambda p: ssh.start(core, gate, settings.bind, p)),
        ("Telnet", settings.telnet_port, lambda p: tcp.serve(core, "telnet", settings.bind, p, tcp.telnet_handler(gate))),
        ("FTP", settings.ftp_port, lambda p: tcp.serve(core, "ftp", settings.bind, p, tcp.ftp_handler)),
        ("Redis", settings.redis_port, lambda p: tcp.serve(core, "redis", settings.bind, p, tcp.redis_handler)),
    ]
    for name, port, factory in sensors:
        if not port:
            core.sensors[name] = {"port": 0, "status": "disabled"}
            continue
        try:
            servers.append(await factory(port))
            core.sensors[name] = {"port": port, "status": "listening"}
        except OSError as exc:
            core.sensors[name] = {"port": port, "status": f"failed: {exc.strerror or exc}"}
            log.error("%s sensor could not listen on port %s: %s", name, port, exc)

    web = []
    common = dict(log_level="warning", server_header=False, proxy_headers=False, timeout_graceful_shutdown=5)
    if settings.http_port:
        web.append(("HTTP", uvicorn.Config(http.build_app(core), host=settings.bind, port=settings.http_port,
                                           lifespan="off", limit_concurrency=settings.max_connections, **common)))
    web.append(("Console", uvicorn.Config(build_app(core), host=settings.dashboard_bind, port=settings.dashboard_port,
                                          ws_max_size=4096, **common)))
    for name, config in web:
        server = Server(config)
        task = asyncio.create_task(server.serve())
        while not server.started and not task.done():
            await asyncio.sleep(0.05)
        if task.done():
            raise RuntimeError(f"{name} could not listen on port {config.port}")
        servers.append(server)
        tasks.append(task)
        if name == "HTTP":
            core.sensors[name] = {"port": config.port, "status": "listening"}
    return core, servers, tasks


async def stop(core, servers, tasks):
    for server in servers:
        if isinstance(server, uvicorn.Server):
            server.should_exit = True
        else:
            server.close()
    await asyncio.wait(tasks[2:], timeout=8)
    with contextlib.suppress(asyncio.TimeoutError):
        await asyncio.wait_for(core.queue.join(), 5)
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    core.db.close()


async def main():
    settings = Settings.from_env()
    core, servers, tasks = await start(settings)
    for name, info in core.sensors.items():
        log.info("%-7s port %-5s %s", name, info["port"], info["status"])
    log.info("Console on http://%s:%s", settings.dashboard_bind, settings.dashboard_port)

    finished = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, finished.set)
        except NotImplementedError:  # Windows
            signal.signal(sig, lambda *_: loop.call_soon_threadsafe(finished.set))
    while not finished.is_set():
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(finished.wait(), 1)
    log.info("Shutting down")
    await stop(core, servers, tasks)


if __name__ == "__main__":
    logging.basicConfig(stream=sys.stdout, level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("asyncssh").setLevel(logging.WARNING)
    asyncio.run(main())
