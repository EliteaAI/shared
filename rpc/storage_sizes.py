""" Nightly bucket size calculation RPC """

import time

import gevent  # pylint: disable=E0401
from sqlalchemy import text  # pylint: disable=E0401

from pylon.core.tools import log, web  # pylint: disable=E0401,E0611

from tools import db  # pylint: disable=E0401

from ..tools.minio_client import MinioClient

MEASURE_ATTEMPTS = 3
SCAN_TIMEOUT_S = 600  # per bucket; a scan this slow means the storage is not answering
LOCK_KEY = 788_302_001  # any constant unique among this platform's advisory locks
LOCK = text("SELECT pg_try_advisory_lock(:key)")
UNLOCK = text("SELECT pg_advisory_unlock(:key)")


def _pause():
    gevent.sleep(0)


class ScanTimeout(RuntimeError):
    """A file-system scan did not finish in time (e.g. a hung network mount); the run stops."""


_pool = None


def _scan_pool():
    # Own one-thread pool: a scan stuck in the kernel can't take threads from DNS or anyone else.
    global _pool  # pylint: disable=W0603
    if _pool is None:
        from gevent.threadpool import ThreadPool  # pylint: disable=C0415,E0401
        _pool = ThreadPool(1)
    return _pool


def in_thread(fn, *args, timeout=SCAN_TIMEOUT_S, **kwargs):
    """Run blocking file-system work on a native thread so the hub keeps serving; inline without gevent."""
    try:
        from gevent.monkey import is_module_patched  # pylint: disable=C0415,E0401
        patched = is_module_patched("threading")
    except ImportError:
        patched = False
    if not patched:
        return fn(*args, **kwargs)
    try:
        return _scan_pool().spawn(fn, *args, **kwargs).get(timeout=timeout)
    except gevent.Timeout as e:
        raise ScanTimeout(f"{getattr(fn, '__name__', fn)}{args} took over {timeout}s") from e


def measure_project(engine, buckets, pause=_pause, run=in_thread):
    """Measure and save every bucket of one project; returns (buckets_done, errors).
    The scan runs through `run` (a native thread); the database calls stay on the hub."""
    done = errors = 0
    for bucket in buckets:
        try:
            for _ in range(MEASURE_ATTEMPTS):
                rev = engine.get_size_rev(bucket)
                measured = run(engine.measure_bucket, bucket)
                # Saved only if no upload or delete changed the size during the scan; otherwise scan again.
                if bucket in engine.save_bucket_sizes({bucket: measured}, expected_revs={bucket: rev}):
                    done += 1
                    break
                pause()
            else:
                log.info("Storage sizes: %s kept changing, left to its live updates", bucket)
        except ScanTimeout:
            raise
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
    buckets_by_project = in_thread(MinioClient(projects[0]).list_all_buckets_by_project)
    total_buckets = total_errors = 0
    for project in projects:
        buckets = buckets_by_project.get(str(project["id"]), [])
        if not buckets:
            continue
        try:
            done, errors = measure_project(MinioClient(project), buckets)
        except ScanTimeout:
            raise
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
        except ScanTimeout as e:
            log.error("Storage sizes: run stopped, storage not answering: %s", e)
            return {"error": True, "timeout": True}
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
