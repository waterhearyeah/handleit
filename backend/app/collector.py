"""Background collection: each active source with a poll interval stores its new events.

The FastAPI app starts one daemon thread per such source (see app/main.py),
and restarts them when a different tool is chosen on the Customize page.
Today that is Headwind (posture snapshots); Wazuh alerts are collected by
`python -m app.ingester` instead, so the Wazuh adapter has no poll interval.
"""

import logging
import threading
from datetime import datetime, timezone

from app.config import settings
from app.db import connect
from app.sources.base import Source, SourceUnavailable
from app.sources.registry import active_sources

log = logging.getLogger("handleit.collector")
logging.getLogger("httpx").setLevel(logging.WARNING)  # no per-request lines

_stop = threading.Event()
_threads: list[threading.Thread] = []


def run(source: Source, stop: threading.Event, once: bool = False) -> None:
    """Call source.collect() every poll_seconds until `stop` is set; errors are logged, not raised."""
    conn = connect(settings.database_path)
    try:
        while not stop.is_set():
            try:
                count = source.collect(conn, datetime.now(timezone.utc))
                log.info("%s: %d new event(s)", source.title, count)
            except SourceUnavailable as exc:
                log.warning("%s collection failed: %s", source.title, exc)
            if once:
                return
            stop.wait(source.poll_seconds)
    finally:
        conn.close()


def start() -> None:
    """Start one collector thread per active source that polls."""
    global _stop
    _stop = threading.Event()
    for source in active_sources():
        if source.poll_seconds:
            thread = threading.Thread(target=run, args=(source, _stop), name=f"collect-{source.name}", daemon=True)
            thread.start()
            _threads.append(thread)


def stop() -> None:
    """Stop the collector threads, waiting for any collection in progress to finish."""
    _stop.set()
    for thread in _threads:
        thread.join(timeout=30)
    _threads.clear()


def restart() -> None:
    """Switch the collectors to the sources chosen now (after a change on the Customize page)."""
    stop()
    start()
