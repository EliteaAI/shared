""" Nightly bucket size calculation RPC """

import time

import gevent  # pylint: disable=E0401
from sqlalchemy import text  # pylint: disable=E0401

from pylon.core.tools import log, web  # pylint: disable=E0401,E0611

from tools import db  # pylint: disable=E0401

from ..tools.minio_client import MinioClient

ENTRIES_PER_YIELD = 100
MEASURE_ATTEMPTS = 3
LOCK_KEY = 788_302_001  # any constant unique among this platform's advisory locks
LOCK = text("SELECT pg_try_advisory_lock(:key)")
UNLOCK = text("SELECT pg_advisory_unlock(:key)")


def _pause():
    gevent.sleep(0)


def measure_project(engine, buckets, pause=_pause):
    """Measure and save every bucket of one project; returns (buckets_done, errors)."""
    done = errors = 0
    for bucket in buckets:
        try:
            for _ in range(MEASURE_ATTEMPTS):
                rev = engine.get_size_rev(bucket)
                measured = engine.measure_bucket(bucket, chunk=ENTRIES_PER_YIELD, pause=pause)
                # Saved only if no upload or delete changed the size during the scan; otherwise scan again.
                if bucket in engine.save_bucket_sizes({bucket: measured}, expected_revs={bucket: rev}):
                    done += 1
                    break
                pause()
            else:
                log.info("Storage sizes: %s kept changing, left to its live updates", bucket)
        except Exception as e:  # pylint: disable=W0703
            errors += 1
            log.warning("Storage sizes: failed to measure %s: %s", bucket, e)
        pause()
    return done, errors


def run_storage_sizes(rpc_manager):
    """Measure every project's buckets; module-level because pylon binds only decorated RPC methods."""
    started = time.time()
    projects = rpc_manager.timeout(30).project_list(filter_={"create_success": True})
    if not projects:
        return {"projects": 0, "buckets": 0, "errors": 0, "seconds": 0}
    buckets_by_project = MinioClient(projects[0]).list_all_buckets_by_project(pause=_pause)
    total_buckets = total_errors = 0
    for project in projects:
        buckets = buckets_by_project.get(str(project["id"]), [])
        if not buckets:
            continue
        try:
            done, errors = measure_project(MinioClient(project), buckets)
        except Exception as e:  # pylint: disable=W0703
            log.warning("Storage sizes: project %s failed: %s", project["id"], e)
            continue
        total_buckets += done
        total_errors += errors
    result = {
        "projects": len(projects), "buckets": total_buckets,
        "errors": total_errors, "seconds": round(time.time() - started, 1),
    }
    (log.error if total_errors else log.info)("Storage sizes: %s", result)
    return result


def _locked_run(rpc_manager):
    """Run the job under a cluster-wide advisory lock; a second replica or a second trigger skips."""
    # A session lock is freed only by the connection that took it; autocommit keeps no transaction open
    with db.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
        if not connection.execute(LOCK, {"key": LOCK_KEY}).scalar():
            log.info("Storage sizes: another run holds the lock, skipping")
            return {"skipped": True, "reason": "Another run is in progress"}
        try:
            return run_storage_sizes(rpc_manager)
        except Exception:  # pylint: disable=W0703
            log.exception("Storage sizes: run failed")  # sizes keep their last size_updated_at
            return {"error": True}
        finally:
            try:
                connection.execute(UNLOCK, {"key": LOCK_KEY})
            except Exception:  # pylint: disable=W0703
                connection.invalidate()  # closing the server session frees the lock


class RPC:  # pylint: disable=R0903
    @web.rpc("shared_storage_sizes")
    def storage_sizes(self):
        """Start the size recalculation in the background; the scheduler only waits a few seconds."""
        if not hasattr(MinioClient, "measure_bucket"):
            return {"skipped": True, "reason": "Storage engine has no stored bucket sizes"}
        gevent.spawn(_locked_run, self.context.rpc_manager)
        return {"started": True}
