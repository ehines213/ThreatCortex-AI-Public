import argparse
import logging
import signal
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC
from threading import Event

from threatcortex import deployment

from apscheduler.events import EVENT_JOB_ERROR, EVENT_JOB_MAX_INSTANCES, EVENT_JOB_MISSED
from apscheduler.schedulers.background import BackgroundScheduler

from threatcortex.analysis import AnalysisError
from threatcortex.analysis.config import Settings
from threatcortex.db.connection import database_engine

from .config import Config
from .runner import LEADER, Runner, acquire, log, verify_lock


def schedule(runner):
    scheduler = BackgroundScheduler(timezone=UTC, executors={
        "default": {"type": "threadpool", "max_workers": 1},
    })

    def skipped(event):
        status = {EVENT_JOB_MISSED: "missed", EVENT_JOB_MAX_INSTANCES: "overlap",
                  EVENT_JOB_ERROR: "failure"}[event.code]
        log(event.job_id, status)

    scheduler.add_listener(skipped, EVENT_JOB_ERROR | EVENT_JOB_MAX_INSTANCES | EVENT_JOB_MISSED)
    for job, minutes in runner.config.intervals().items():
        scheduler.add_job(runner.run, "interval", args=(job,), id=job, minutes=minutes,
                          coalesce=True, max_instances=1, misfire_grace_time=300)
    return scheduler


def monitor(conn, stop, future=None, *, lost=None):
    try:
        while not stop.is_set():
            if deployment.service() == "worker":
                deployment.update_heartbeat()
            if future is not None and future.done():
                return 0 if future.result() else 1
            if stop.wait(1):
                break
            try:
                verify_lock(conn, LEADER)
            except Exception:
                if lost is not None:
                    lost.set()
                stop.set()
                log("worker", "leadership_unverified")
                raise
        return int(future is not None or (lost is not None and lost.is_set()))
    finally:
        stop.set()


def serve(engine, config, stop, once=False):
    with engine.connect() as conn:
        if not acquire(conn, LEADER):
            log("worker", "busy")
            return 1
        leader_pid = conn.exec_driver_sql("SELECT pg_backend_pid()").scalar_one()
        conn.commit()
        runner = Runner(engine, config, stop, leader_pid)
        log("worker", "started")
        if once:
            with ThreadPoolExecutor(max_workers=1) as pool:
                return monitor(conn, stop, pool.submit(runner.once), lost=runner.lost)
        scheduler = schedule(runner)
        scheduler.start()
        try:
            return monitor(conn, stop, lost=runner.lost)
        finally:
            scheduler.shutdown(wait=True)


def main():
    parser = argparse.ArgumentParser(description="Run the standalone UTC intelligence worker")
    parser.add_argument("--once", action="store_true", help="Run enabled stages once and persist results")
    args = parser.parse_args()
    logging.disable(logging.CRITICAL)
    stop = Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    try:
        config = Config.load()
        if config.ai_enabled:
            Settings(unattended=True)
        result = serve(database_engine(), config, stop, args.once)
    except AnalysisError:
        log("worker", "invalid_ai_config")
        return 1
    except Exception:
        log("worker", "failure")
        return 1
    log("worker", "stopped")
    return result


if __name__ == "__main__":
    raise SystemExit(main())
