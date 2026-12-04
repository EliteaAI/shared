"""Stored bucket sizes (#7883): measurement, chunked yielding, and the SQL that only touches size keys.

Reuses the real-libcloud engine loader from test_bucket_exists (pylon_main image only).
The SQL tests need a reachable Postgres (TEST_PG_URL); they use a throwaway schema and drop it.
"""
import json
import os
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_bucket_exists as tbe  # noqa: E402  pylint: disable=C0413

lc_mod = tbe.lc_mod
_engine = tbe._libcloud_engine  # pylint: disable=W0212


def _put(engine, bucket, name, data):
    container = engine.driver.get_container(
        lc_mod.fs_encode_name(name=engine.format_bucket_name(bucket), kind="bucket",
                              encoder=engine.storage_libcloud_encoder))
    key = lc_mod.fs_encode_name(name=name, kind="file", encoder=engine.storage_libcloud_encoder)
    engine.driver.upload_object_via_stream(iter([data]), container, key)


@pytest.mark.unit
@pytest.mark.parametrize("encoder", ["base64", None])
def test_measure_matches_get_bucket_size(tmp_path, encoder):
    engine = _engine(tmp_path, 7, encoder)
    tbe._create(engine, "b")  # pylint: disable=W0212
    for i in range(37):
        _put(engine, "b", f"dir{i % 3}/f{i}.md", b"x" * (100 + i))
    # The LOCAL driver keeps lock files in .lock/.hash; they are not objects.
    bucket_dir = tmp_path / lc_mod.fs_encode_name(name="p--7.b", kind="bucket", encoder=encoder)
    (bucket_dir / ".lock").mkdir(exist_ok=True)
    (bucket_dir / ".lock" / "junk").write_bytes(b"y" * 999)
    files = engine.list_files("b")
    assert engine.measure_bucket("b") == (engine.get_bucket_size("b"), len(files)) == (sum(100 + i for i in range(37)), 37)


@pytest.mark.unit
def test_measure_empty_bucket(tmp_path):
    engine = _engine(tmp_path, 7, "base64")
    tbe._create(engine, "empty")  # pylint: disable=W0212
    assert engine.measure_bucket("empty") == (0, 0)


@pytest.mark.unit
def test_measure_yields_every_chunk(tmp_path):
    engine = _engine(tmp_path, 7, "base64")
    tbe._create(engine, "b")  # pylint: disable=W0212
    for i in range(1050):
        _put(engine, "b", f"f{i}", b"x")
    calls = []
    assert engine.measure_bucket("b", chunk=100, pause=lambda: calls.append(1)) == (1050, 1050)
    assert len(calls) == 10


@pytest.mark.unit
def test_stored_sizes_skip_unmeasured_and_clamp():
    engine = object.__new__(tbe.lc_mod.EngineBase)
    metas = {"a": {"size": 12, "file_count": 3, "size_updated_at": "t"}, "b": {"tags": {}},
             "c": {"size": -5, "size_updated_at": "t"}, "e": {"size": 9}}
    sizes = engine.get_stored_sizes(["a", "b", "c", "d", "e"], metas=metas)
    assert sizes["a"] == {"size": 12, "file_count": 3, "size_updated_at": "t"}
    assert sizes["c"]["size"] == 0
    assert set(sizes) == {"a", "c"}  # no baseline: not reported as a size


def _load_rpc():
    """storage_sizes.measure_project with its pylon/tools/gevent imports stubbed."""
    stubs = {
        "gevent": types.SimpleNamespace(sleep=lambda *_: None, get_hub=None),
        "sqlalchemy": types.SimpleNamespace(text=lambda s: s),
        "pylon.core.tools": types.SimpleNamespace(log=types.SimpleNamespace(warning=lambda *a: None, info=lambda *a: None),
                                                  web=types.SimpleNamespace(rpc=lambda *a, **k: (lambda f: f))),
        "tools": types.SimpleNamespace(db=None),
        "shared_sz.tools.minio_client": types.SimpleNamespace(MinioClient=object),
    }
    saved = {k: sys.modules.get(k) for k in list(stubs) + ["pylon", "pylon.core", "shared_sz", "shared_sz.tools", "shared_sz.rpc"]}
    try:
        for name in ("pylon", "pylon.core"):
            sys.modules[name] = types.ModuleType(name)
        for name, mod in stubs.items():
            sys.modules[name] = mod
        for name in ("shared_sz", "shared_sz.tools", "shared_sz.rpc"):
            sys.modules[name] = types.ModuleType(name)
            sys.modules[name].__path__ = []
        from fixtures._module_loader import load_file_as_module  # pylint: disable=C0415
        return load_file_as_module("shared_sz.rpc.storage_sizes",
                                   tbe.SHARED_ROOT / "rpc" / "storage_sizes.py", "shared_sz.rpc")
    finally:
        for key, mod in saved.items():
            if mod is None:
                sys.modules.pop(key, None)
            else:
                sys.modules[key] = mod


@pytest.mark.unit
def test_measure_project_saves_each_bucket_and_survives_failures():
    rpc = _load_rpc()
    saved, pauses = [], []

    class _Engine:
        def get_size_rev(self, bucket):
            return 0

        def measure_bucket(self, bucket):
            if bucket == "bad":
                raise OSError("gone")
            return (len(bucket), 1)

        def save_bucket_sizes(self, sizes, expected_revs=None):
            if "dbfail" in sizes:
                raise RuntimeError("db down")
            saved.append(dict(sizes))
            return set(sizes)

    buckets = ["b0", "bad", "b1", "dbfail", "b2"]
    done, errors = rpc.measure_project(_Engine(), buckets, pause=lambda: pauses.append(1), run=lambda f, *a: f(*a))
    assert (done, errors) == (3, 2)
    assert saved == [{"b0": (2, 1)}, {"b1": (2, 1)}, {"b2": (2, 1)}]  # a failed save doesn't drop the rest
    assert len(pauses) == 5


@pytest.mark.unit
def test_measure_project_rescans_when_a_write_overlaps_and_gives_up_after_three():
    rpc = _load_rpc()
    scans = {"busy": 0, "once": 0}

    class _Engine:
        def get_size_rev(self, bucket):
            return scans[bucket]

        def measure_bucket(self, bucket):
            scans[bucket] += 1  # stands in for an upload landing during every scan
            return (1, 1)

        def save_bucket_sizes(self, sizes, expected_revs=None):
            bucket = next(iter(sizes))
            ok = bucket == "once" and scans["once"] >= 2
            return {bucket} if ok else set()

    done, errors = rpc.measure_project(_Engine(), ["once", "busy"], pause=lambda: None, run=lambda f, *a: f(*a))
    assert (done, errors) == (1, 0)
    assert scans == {"once": 2, "busy": 3}


# ---- SQL: runs only where Postgres is reachable -------------------------------------------------

PG_URL = os.environ.get("TEST_PG_URL")


@pytest.fixture
def pg_engine(monkeypatch):
    if not PG_URL:
        pytest.skip("TEST_PG_URL not set")
    sa = pytest.importorskip("sqlalchemy")
    from sqlalchemy.orm import sessionmaker  # pylint: disable=C0415
    engine = sa.create_engine(PG_URL)
    schema = f"t7883_{os.getpid()}"
    with engine.begin() as conn:
        conn.execute(sa.text(f"CREATE SCHEMA {schema}"))
    meta = sa.MetaData()
    table = sa.Table("storage_meta", meta, sa.Column("id", sa.Text, primary_key=True),
                     sa.Column("data", sa.JSON), schema=schema)
    meta.create_all(engine)
    monkeypatch.setattr(lc_mod, "StorageMeta", types.SimpleNamespace(__table__=table))
    monkeypatch.setattr(lc_mod, "context", types.SimpleNamespace(db=types.SimpleNamespace(make_session=sessionmaker(engine))))
    try:
        yield engine, table
    finally:
        with engine.begin() as conn:
            conn.execute(sa.text(f"DROP SCHEMA {schema} CASCADE"))
        engine.dispose()


def _row(engine, table, key):
    with engine.connect() as conn:
        return conn.execute(table.select().where(table.c.id == key)).one().data


@pytest.mark.unit
def test_delta_keeps_tags_and_lifecycle(pg_engine, tmp_path):
    engine_db, table = pg_engine
    eng = _engine(tmp_path, 7, "base64")
    key = eng._meta_key("b")  # pylint: disable=W0212
    with engine_db.begin() as conn:
        conn.execute(table.insert().values(id=key, data={"tags": {"type": "local", "is_pinned": "true"}, "lifecycle": 30,
                                                         "size": 0, "size_updated_at": "t"}))
    eng.add_bucket_size_delta("b", 100)
    eng.add_bucket_size_delta("b", 50)
    eng.add_bucket_size_delta("b", -30)
    row = _row(engine_db, table, key)
    assert row == {"tags": {"type": "local", "is_pinned": "true"}, "lifecycle": 30,
                   "size": 120, "size_updated_at": "t", "size_rev": 3}


@pytest.mark.unit
def test_delta_needs_a_measured_baseline_and_never_goes_negative(pg_engine, tmp_path):
    engine_db, table = pg_engine
    eng = _engine(tmp_path, 7, "base64")
    eng.add_bucket_size_delta("new", 40)  # no row: nothing to adjust
    with engine_db.connect() as conn:
        assert conn.execute(table.select()).fetchall() == []
    key = eng._meta_key("tagged")  # pylint: disable=W0212
    with engine_db.begin() as conn:
        conn.execute(table.insert().values(id=key, data={"tags": {"type": "local"}}))
    eng.add_bucket_size_delta("tagged", 40)  # row without a measurement: left alone
    assert _row(engine_db, table, key) == {"tags": {"type": "local"}}
    eng.save_bucket_sizes({"tagged": (10, 1)})
    eng.add_bucket_size_delta("tagged", -100)
    assert _row(engine_db, table, key)["size"] == 0


@pytest.mark.unit
def test_delta_beyond_32_bit(pg_engine, tmp_path):
    engine_db, table = pg_engine
    eng = _engine(tmp_path, 7, "base64")
    eng.save_bucket_sizes({"big": (3_000_000_000, 10)})
    eng.add_bucket_size_delta("big", 1024)
    assert _row(engine_db, table, eng._meta_key("big"))["size"] == 3_000_001_024  # pylint: disable=W0212


@pytest.mark.unit
def test_copy_adds_to_destination_and_move_nets_out(pg_engine, tmp_path):
    engine_db, table = pg_engine
    eng = _engine(tmp_path, 7, "base64")
    eng.project = {"id": 7}
    eng.event_manager = types.SimpleNamespace(fire_event=lambda *a, **k: None)
    eng.integration_id, eng.is_local = None, True
    for name in ("src", "dst"):
        tbe._create(eng, name)  # pylint: disable=W0212
    _put(eng, "src", "f.bin", b"x" * 700)
    eng.save_bucket_sizes({"src": (700, 1), "dst": (0, 0)})
    eng.copy_object("src", "f.bin", "dst", "f.bin")
    assert _row(engine_db, table, eng._meta_key("dst"))["size"] == 700  # pylint: disable=W0212
    # The loader stubs space_monitor, so remove_file's -700 isn't recorded here; move's copy half still adds +700.
    eng.move_object("src", "f.bin", "dst", "g.bin")
    assert _row(engine_db, table, eng._meta_key("dst"))["size"] == 1400  # pylint: disable=W0212


@pytest.mark.unit
def test_bulk_remove_writes_one_delta_per_batch(pg_engine, tmp_path, monkeypatch):
    _, _ = pg_engine
    eng = _engine(tmp_path, 7, "base64")
    eng.project = {"id": 7}
    eng.event_manager = types.SimpleNamespace(fire_event=lambda *a, **k: None)
    eng.integration_id, eng.is_local = None, True
    tbe._create(eng, "b")  # pylint: disable=W0212
    for i in range(5):
        _put(eng, "b", f"f{i}", b"x" * 10)
    calls = []
    monkeypatch.setattr(eng, "add_bucket_size_delta", lambda bucket, delta: calls.append((bucket, delta)), raising=False)
    assert eng._remove_files_bulk("b", [f"f{i}" for i in range(5)]) == 5  # pylint: disable=W0212
    assert calls == [("b", -50)]


@pytest.mark.unit
def test_save_sizes_merges_only_size_keys(pg_engine, tmp_path):
    engine_db, table = pg_engine
    eng = _engine(tmp_path, 7, "base64")
    key = eng._meta_key("b")  # pylint: disable=W0212
    with engine_db.begin() as conn:
        conn.execute(table.insert().values(id=key, data={"tags": {"type": "local"}, "size": 999}))
    eng.save_bucket_sizes({"b": (1234, 7), "fresh": (5, 1)})
    row = _row(engine_db, table, key)
    assert row["tags"] == {"type": "local"} and row["size"] == 1234 and row["file_count"] == 7
    assert row["size_updated_at"].endswith("Z")
    fresh = _row(engine_db, table, eng._meta_key("fresh"))  # pylint: disable=W0212
    assert (fresh["size"], fresh["file_count"]) == (5, 1)
    json.dumps(row)  # stays plain JSON for the json column


@pytest.mark.unit
@pytest.mark.parametrize("encoder", ["base64", None])
def test_list_all_buckets_by_project_scan_matches_driver_walk(tmp_path, encoder):
    for pid in (1, 7, 70, 100):
        eng = _engine(tmp_path, pid, encoder)
        for name in ("a", "tasks", "my.bucket"):
            tbe._create(eng, name)  # pylint: disable=W0212
    (tmp_path / "loose-file").write_text("x")
    eng = _engine(tmp_path, 7, encoder)
    pauses = []
    fast = eng.list_all_buckets_by_project(pause=lambda: pauses.append(1), chunk=2)
    real = eng.driver
    eng.driver = types.SimpleNamespace(iterate_containers=real.iterate_containers)  # no base_path: driver walk
    slow = eng.list_all_buckets_by_project()
    assert {k: sorted(v) for k, v in fast.items()} == {k: sorted(v) for k, v in slow.items()}
    assert sorted(fast) == ["1", "100", "7", "70"] and pauses


@pytest.mark.unit
def test_measure_yields_inside_one_flat_directory(tmp_path):
    engine = _engine(tmp_path, 7, "base64")
    tbe._create(engine, "flat")  # pylint: disable=W0212
    bucket_dir = tmp_path / lc_mod.fs_encode_name(name="p--7.flat", kind="bucket", encoder="base64")
    for i in range(1000):
        (bucket_dir / f"f{i}").write_bytes(b"x")
    calls = []
    assert engine.measure_bucket("flat", chunk=100, pause=lambda: calls.append(1)) == (1000, 1000)
    assert len(calls) == 10  # every 100 entries while reading the one directory


@pytest.mark.unit
def test_save_is_refused_when_a_write_overlapped_the_scan(pg_engine, tmp_path):
    engine_db, table = pg_engine
    eng = _engine(tmp_path, 7, "base64")
    eng._load_meta = lambda bucket: _row(engine_db, table, eng._meta_key(bucket))  # pylint: disable=W0212
    eng.save_bucket_sizes({"b": (100, 1)})
    rev = eng.get_size_rev("b")
    eng.add_bucket_size_delta("b", 50)  # an upload while the job scans
    assert eng.save_bucket_sizes({"b": (100, 1)}, expected_revs={"b": rev}) == set()
    assert _row(engine_db, table, eng._meta_key("b"))["size"] == 150  # pylint: disable=W0212
    rev = eng.get_size_rev("b")
    assert eng.save_bucket_sizes({"b": (150, 2)}, expected_revs={"b": rev}) == {"b"}


@pytest.mark.unit
def test_tag_and_retention_edits_keep_the_live_size(pg_engine, tmp_path, monkeypatch):
    engine_db, table = pg_engine
    eng = _engine(tmp_path, 7, "base64")
    key = eng._meta_key("b")  # pylint: disable=W0212
    eng.save_bucket_sizes({"b": (100, 1)})
    snapshot = _row(engine_db, table, key)  # what a tag edit read before the upload
    eng.add_bucket_size_delta("b", 25)
    monkeypatch.setattr(lc_mod, "StorageMeta", _orm_model(table), raising=True)
    monkeypatch.setattr(eng, "_load_meta", lambda bucket: dict(snapshot), raising=False)
    eng.set_bucket_tags("b", {"is_pinned": "true"})  # writes back the stale snapshot plus the tag
    row = _row(engine_db, table, key)
    assert row["size"] == 125 and row["tags"] == {"is_pinned": "true"}
    monkeypatch.setattr(eng, "_load_meta", lambda bucket: _row(engine_db, table, key), raising=False)
    eng.configure_bucket_lifecycle("b", 7)
    row = _row(engine_db, table, key)
    assert row["size"] == 125 and row["tags"] == {"is_pinned": "true"} and row["lifecycle"] == 7


@pytest.mark.unit
def test_new_bucket_starts_measured_and_counts_uploads(pg_engine, tmp_path, monkeypatch):
    engine_db, table = pg_engine
    eng = _engine(tmp_path, 7, "base64")
    monkeypatch.setattr(lc_mod, "StorageMeta", _orm_model(table), raising=True)
    eng.create_bucket("fresh")
    row = _row(engine_db, table, eng._meta_key("fresh"))  # pylint: disable=W0212
    assert (row["size"], row["file_count"]) == (0, 0) and row["size_updated_at"]
    eng.add_bucket_size_delta("fresh", 300)
    assert eng.get_stored_sizes(["fresh"], metas={"fresh": _row(engine_db, table, eng._meta_key("fresh"))})["fresh"]["size"] == 300  # pylint: disable=W0212
    eng.create_bucket("fresh")  # already exists: the stored size is not reset
    assert _row(engine_db, table, eng._meta_key("fresh"))["size"] == 300  # pylint: disable=W0212


def _orm_model(table):
    """Declarative model over the throwaway table, for code paths that use the ORM."""
    from sqlalchemy.orm import registry  # pylint: disable=C0415
    reg = registry()

    class _Meta:  # pylint: disable=R0903
        def __init__(self, id, data):  # pylint: disable=W0622
            self.id, self.data = id, data

    reg.map_imperatively(_Meta, table)
    _Meta.__table__ = table
    return _Meta


@pytest.mark.unit
def test_measure_project_sends_only_the_scan_through_run():
    rpc = _load_rpc()
    through_run, direct = [], []

    class _Engine:
        def get_size_rev(self, bucket):
            direct.append("rev")
            return 0

        def measure_bucket(self, bucket):
            return (1, 1)

        def save_bucket_sizes(self, sizes, expected_revs=None):
            direct.append("save")
            return set(sizes)

    def run(fn, *args):
        through_run.append(fn.__name__)
        return fn(*args)

    rpc.measure_project(_Engine(), ["a", "b"], pause=lambda: None, run=run)
    assert through_run == ["measure_bucket", "measure_bucket"]  # never the database calls
    assert direct == ["rev", "save", "rev", "save"]


@pytest.mark.unit
def test_in_thread_runs_inline_without_gevent_patching():
    rpc = _load_rpc()
    assert rpc.in_thread(lambda a, b=0: a + b, 2, b=3) == 5


@pytest.mark.unit
def test_a_scan_timeout_stops_the_project_instead_of_counting_an_error():
    rpc = _load_rpc()

    class _Engine:
        def get_size_rev(self, bucket):
            return 0

        def measure_bucket(self, bucket):
            return (1, 1)

        def save_bucket_sizes(self, sizes, expected_revs=None):
            return set(sizes)

    def run(fn, *args):
        if args == ("stuck",):
            raise rpc.ScanTimeout("measure_bucket('stuck',) took over 600s")
        return fn(*args)

    with pytest.raises(rpc.ScanTimeout):
        rpc.measure_project(_Engine(), ["a", "stuck", "never"], pause=lambda: None, run=run)


@pytest.mark.unit
def test_remove_bucket_deletes_its_meta_row_so_a_namesake_starts_clean(pg_engine, tmp_path, monkeypatch):
    # Before #7883-2 the row delete was never committed: a recreated bucket inherited old tags, retention and size.
    engine_db, table = pg_engine
    eng = _engine(tmp_path, 7, "base64")
    eng.project = {"id": 7}
    eng.event_manager = types.SimpleNamespace(fire_event=lambda *a, **k: None)
    eng.integration_id, eng.is_local = None, True
    monkeypatch.setattr(lc_mod, "StorageMeta", _orm_model(table), raising=True)
    eng.create_bucket("again", bucket_type="local", retention_days=30)
    _put(eng, "again", "f.bin", b"x" * 900)
    eng.add_bucket_size_delta("again", 900)
    eng.set_bucket_tags("again", {"is_pinned": "true"})
    key = eng._meta_key("again")  # pylint: disable=W0212
    assert _row(engine_db, table, key)["size"] == 900

    eng.remove_bucket("again")
    with engine_db.connect() as conn:
        assert conn.execute(table.select().where(table.c.id == key)).fetchall() == []
    other = eng._meta_key("untouched")  # pylint: disable=W0212
    eng.save_bucket_sizes({"untouched": (5, 1)})

    eng.create_bucket("again")
    row = _row(engine_db, table, key)
    assert row["size"] == 0 and "tags" not in row and "lifecycle" not in row
    assert _row(engine_db, table, other)["size"] == 5  # only the removed bucket's row went
