"""Killable process execution for plugins. This is process isolation, not an OS sandbox."""
from __future__ import annotations
import multiprocessing as mp
import os, signal
import time
from typing import Any
from sdk.plugin_context import PluginContext
from sdk.result_schema import Asset, PluginResult


def _child_run(conn, plugin_cls, config, project, scope, targets, max_rps, limits):
    try:
        try:
            os.setsid()
        except (AttributeError, OSError):
            pass
        try:
            import resource
            cpu, memory, nofile = limits
            resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
            resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024 * 1024, 16 * 1024 * 1024))
            resource.setrlimit(resource.RLIMIT_NOFILE, (nofile, nofile))
            if memory and hasattr(resource, 'RLIMIT_AS'):
                resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
        except (ImportError, OSError, ValueError):
            pass
        interval = 1.0 / max(float(max_rps), 0.1)
        last = [0.0]
        def throttle():
            now = time.monotonic()
            wait = interval - (now - last[0])
            if wait > 0: time.sleep(wait)
            last[0] = time.monotonic()
        ctx = PluginContext(project=project, scope=scope, throttle=throttle,
                            logger=__import__('logging').getLogger('ares.plugin.child'))
        result = plugin_cls(config).run(ctx, targets)
        if not isinstance(result, PluginResult):
            raise TypeError('plugin must return PluginResult')
        conn.send((True, result))
    except BaseException as exc:
        try: conn.send((False, f'{type(exc).__name__}: {exc}'))
        except Exception: pass
    finally:
        conn.close()


class ProcessPluginRunner:
    """Runs plugin code in a killable child process with basic resource limits."""
    def __init__(self, max_rps: float = 2.0, cpu_seconds: int = 120,
                 memory_bytes: int = 2 * 1024 * 1024 * 1024, open_files: int = 64):
        self.max_rps = max_rps
        self.limits = (max(1, int(cpu_seconds)), max(0, int(memory_bytes)), max(16, int(open_files)))

    def run(self, plugin_cls, config: dict[str, Any], project: str, scope, targets: list[Asset], timeout: float) -> PluginResult:
        if 'fork' not in mp.get_all_start_methods():
            raise RuntimeError('process runner requires POSIX fork; use Kali/Linux')
        ctx = mp.get_context('fork')
        parent, child = ctx.Pipe(duplex=False)
        process = ctx.Process(target=_child_run,
            args=(child, plugin_cls, config, project, scope, targets, self.max_rps, self.limits),
            daemon=False)
        process.start(); child.close()
        try:
            if not parent.poll(timeout):
                try: os.killpg(process.pid, signal.SIGTERM)
                except (ProcessLookupError, PermissionError, OSError): process.terminate()
                process.join(3)
                if process.is_alive():
                    try: os.killpg(process.pid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError, OSError): process.kill()
                    process.join()
                raise TimeoutError(f'plugin exceeded {timeout}s and was terminated')
            ok, payload = parent.recv()
            process.join(3)
            # Also terminate any subprocesses the plugin may have left behind in
            # its dedicated session, even if the Python worker itself has exited.
            try: os.killpg(process.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError, OSError): pass
            if process.is_alive():
                process.join(2)
                if process.is_alive(): process.kill(); process.join()
            if not ok: raise RuntimeError(payload)
            return payload
        finally:
            parent.close()
            if process.is_alive():
                try: os.killpg(process.pid, signal.SIGTERM)
                except (ProcessLookupError, PermissionError, OSError): process.terminate()
                process.join(2)
                if process.is_alive(): process.kill(); process.join()
