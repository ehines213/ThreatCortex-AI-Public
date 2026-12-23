import json
import logging
import multiprocessing
import os
import signal
import time
from datetime import UTC, datetime
from threading import Event, Thread

from sqlalchemy import Engine, func, select, text

from threatcortex.analysis import AnalysisError
from threatcortex.db.connection import database_engine
from threatcortex.ingestion import IngestionError
from threatcortex.ingestion.sources import SOURCES

from .config import Config
from .jobs import execute

LEADER = 0x54435701
ACTIVE = 0x54435702
SECONDS = {"rss": 60, "kev": 120, "nvd": 60, "assess": 90, "ai": 240}
GRACE = 10
GUARD_LOST = 75
STATUSES = {"success", "partial", "failure", "busy", "transient", "timeout", "cancelled",
            "started", "stopped", "missed", "overlap", "active_lock_lost", "leadership_unverified",
            "ai_unavailable", "invalid_ai_config"}
COUNT_FIELDS = {"processed", "inserted", "duplicates", "written", "enriched", "missing",
                "failed", "attempts"}
# Both keys are positive single-bigint advisory keys below 2**32.
OWNED = text("""
    SELECT EXISTS (
        SELECT FROM pg_catalog.pg_locks WHERE locktype='advisory' AND granted
          AND pid=coalesce(:owner, pg_backend_pid()) AND mode='ExclusiveLock'
          AND database=(SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database())
          AND classid=0 AND objid=:key AND objsubid=1
    )
""")


def log(job, status, duration=0, **counts):
    if job not in SECONDS and job != "worker":
        job = "worker"
    if status not in STATUSES:
        status = "failure"
    source = counts.pop("source", None)
    counts = {k: v for k, v in counts.items()
              if k in COUNT_FIELDS and type(v) is int and 0 <= v <= 1_000_000}
    if source in SOURCES:
        counts["source"] = source
    print(json.dumps(dict(time=datetime.now(UTC).isoformat(), job=job, status=status,
                          duration_ms=round(duration * 1000), **counts)), flush=True)


def acquire(conn, key):
    # A session lock survives commit. NullPool closes the physical session on exit.
    conn.exec_driver_sql("SET statement_timeout = '2s'")
    locked = conn.scalar(select(func.pg_try_advisory_lock(key)))
    conn.commit()
    return locked


def verify_lock(conn, key, owner=None):
    # pg_try_advisory_lock is reentrant and could silently reacquire a lost lock.
    held = conn.execute(OWNED, {"key": key, "owner": owner}).scalar_one()
    conn.commit()
    if held is not True:
        raise RuntimeError("lock_lost")


def verify_stage(guard, leader_pid):
    # A replacement leader must not authorize work queued by an earlier process.
    try:
        verify_lock(guard, LEADER, leader_pid)
        verify_lock(guard, ACTIVE)
    except Exception:
        # Only the disposable child exits. Never continue a job with uncertain ownership.
        os._exit(GUARD_LOST)


def watch_active(guard, done, leader_pid):
    # This thread owns the guard connection for the entire service call.
    while not done.wait(1):
        if not multiprocessing.parent_process().is_alive():
            os._exit(GUARD_LOST)
        verify_stage(guard, leader_pid)


def child(sender, config, job, source, cursor, target, leader_pid):
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    logging.disable(logging.CRITICAL)
    try:
        engine = database_engine()
        if (engine.url.database, engine.url.port) != target:
            raise ValueError
        with engine.connect() as guard:
            if not acquire(guard, ACTIVE):
                sender.send(("busy", {}))
                return
            verify_stage(guard, leader_pid)
            done = Event()
            watcher = Thread(target=watch_active, args=(guard, done, leader_pid), daemon=True)
            watcher.start()
            try:
                counts = execute(engine, config, job, source, cursor)
            finally:
                done.set()
                watcher.join(timeout=3)
                if watcher.is_alive():
                    os._exit(GUARD_LOST)
                verify_stage(guard, leader_pid)
            sender.send(("partial" if counts.get("failed") else "success", counts))
    except AnalysisError:
        sender.send(("ai_unavailable", {}))
    except IngestionError as exc:
        transient = exc.code in ("network_error", "request_timeout")
        sender.send(("transient" if transient else "failure", {}))
    except Exception:
        sender.send(("failure", {}))
    finally:
        sender.close()


def supervise(process, stop: Event, seconds: int, grace: int = GRACE, lost=None):
    deadline = time.monotonic() + seconds
    while process.is_alive():
        now = time.monotonic()
        if lost is not None and lost.is_set():
            deadline = now
        elif stop.is_set():
            deadline = min(deadline, now + grace)
        if now >= deadline:
            process.terminate()
            process.join(2)
            if process.is_alive():
                process.kill()
                process.join()
            return "cancelled" if stop.is_set() else "timeout"
        process.join(min(0.25, deadline - now))
    return None


class Runner:
    def __init__(self, engine: Engine, config: Config, stop: Event, leader_pid: int):
        self.leader_pid = leader_pid
        self.target = (engine.url.database, engine.url.port)
        self.config = config
        self.stop = stop
        self.cursor = None
        self.lost = Event()

    def attempt(self, job, source):
        context = multiprocessing.get_context("spawn")
        receiver, sender = context.Pipe(duplex=False)
        with receiver, sender:
            process = context.Process(target=child, daemon=True, args=(
                sender, self.config, job, source, self.cursor, self.target, self.leader_pid,
            ))
            process.start()
            sender.close()
            try:
                # Allow the NVD client to finish its rate-file update on shutdown.
                status = supervise(process, self.stop, SECONDS[job],
                                   35 if job == "nvd" else GRACE, self.lost)
                if status:
                    return status, {}
                if process.exitcode == GUARD_LOST:
                    return "active_lock_lost", {}
                return receiver.recv() if process.exitcode == 0 else ("failure", {})
            finally:
                if process.is_alive():
                    process.kill()
                    process.join()
                process.close()

    def stage(self, job, source=None):
        start = time.monotonic()
        for attempt in (1, 2):
            if self.stop.is_set():
                return False
            try:
                status, counts = self.attempt(job, source)
            except Exception:
                status, counts = "failure", {}
            if status != "transient" or attempt == 2 or job not in ("rss", "kev"):
                break
            if self.stop.wait(2):
                status = "cancelled"
                break
        if status in ("active_lock_lost", "busy"):
            self.lost.set()
            self.stop.set()
        if "cursor" in counts:
            self.cursor = counts.pop("cursor")
        counts.setdefault("processed", 0)
        log(job, status, time.monotonic() - start, source=source, attempts=attempt, **counts)
        return status == "success"

    def run(self, job):
        ok = True
        for source in SOURCES if job == "rss" else (None,):
            if self.stop.is_set():
                return False
            ok = self.stage(job, source) and ok
        # Reconcile even after partial failure or an interrupted earlier run.
        if job != "ai" and not self.stop.is_set():
            ok = self.stage("assess") and ok
        return ok

    def once(self):
        ok = True
        for job in self.config.intervals():
            if self.stop.is_set():
                return False
            ok = self.run(job) and ok
        return ok
