"""Process-wide read cache of the database secrets engine: hits, invalidation, stale-fill guard, copies."""
import pytest

from fixtures.secret_stores_loader import FakeSecretsDb


@pytest.fixture(name="db")
def _db(monkeypatch):
    import tools  # pylint: disable=C0415
    monkeypatch.setattr(tools.config, "SECRETS_MASTER_KEY", None)
    fake = FakeSecretsDb()
    database = fake.install()
    fired = []
    monkeypatch.setattr(
        database.context, "event_manager",
        type("EM", (), {"fire_event": staticmethod(lambda name, payload: fired.append((name, payload)))})(),
        raising=False,
    )
    fake.fired = fired
    return fake


def _engine(db, project_id=1):
    return db.install().Engine(project={"id": project_id})


def test_second_client_is_served_from_cache(db):
    assert _engine(db).get_secrets() == {"keep": "kept"}
    sessions = db.sessions
    # A fresh client per call is what the hot paths do; it must not hit the DB again
    other = _engine(db)
    assert other.get_secrets() == {"keep": "kept"} and other.get_hidden_secrets() == {"h": "hidden"}
    assert db.sessions == sessions


def test_cold_read_uses_one_session(db):
    sessions = db.sessions
    _engine(db).get_secrets()
    assert db.sessions == sessions + 1


def test_write_invalidates_and_announces(db):
    _engine(db).get_secrets()
    _engine(db).update_secrets(add={"n": "v"})
    assert _engine(db).get_secrets() == {"keep": "kept", "n": "v"}
    assert ("secrets_cache_invalidate", "project-1") in db.fired


@pytest.mark.parametrize("write", [
    lambda e: e.set_secrets({"a": "1"}),
    lambda e: e.set_hidden_secrets({"a": "1"}),
    lambda e: e.update_hidden_secrets(add={"a": "1"}),
    lambda e: e._write({"secrets": {"a": "1"}, "hidden_secrets": {}}),  # pylint: disable=W0212
])
def test_every_write_path_invalidates(db, write):
    database = db.install()
    _engine(db).get_secrets()
    assert "project-1" in database._read_cache  # pylint: disable=W0212
    write(_engine(db))
    assert "project-1" not in database._read_cache  # pylint: disable=W0212


def test_remote_event_evicts(db):
    database = db.install()
    _engine(db).get_secrets()
    database.invalidate_local("project-1")  # what the shared module's listener calls
    assert "project-1" not in database._read_cache  # pylint: disable=W0212


def test_read_overlapping_a_write_does_not_fill_cache(db, monkeypatch):
    # Simulates gevent interleaving: a write lands while a reader is between its DB read and its fill
    database = db.install()
    real_loads = database.json.loads

    def loads_with_concurrent_write(raw, *a, **kw):
        database.invalidate_local("project-1")
        return real_loads(raw, *a, **kw)

    monkeypatch.setattr(database.json, "loads", loads_with_concurrent_write)
    _engine(db).get_secrets()
    monkeypatch.setattr(database.json, "loads", real_loads)
    assert "project-1" not in database._read_cache  # pylint: disable=W0212


def test_caller_mutation_does_not_leak_into_cache(db):
    secrets = _engine(db).get_secrets()
    secrets["keep"] = "tampered"
    secrets["new"] = "x"
    assert _engine(db).get_secrets() == {"keep": "kept"}
    data = _engine(db)._read()  # pylint: disable=W0212
    data["secrets"]["keep"] = "tampered"
    assert _engine(db).get_secrets() == {"keep": "kept"}


def test_external_access_is_never_cached(db):
    _engine(db).update_external_access(add={"keep": True})
    _engine(db).get_secrets()
    sessions = db.sessions
    assert _engine(db).get_external_access() == {"keep": True}
    assert db.sessions == sessions + 1


def test_projects_do_not_share_cache_entries(db):
    _engine(db, 1).update_secrets(add={"only1": "v"})
    assert "only1" not in _engine(db, 2).get_secrets()


def test_missing_project_raises_clearly(db):
    with pytest.raises(RuntimeError, match="project-99"):
        _engine(db, 99).get_secrets()


def test_int_project_id_skips_rpc(db, monkeypatch):
    database = db.install()
    engines_pkg = __import__("sys").modules["shared.tools.secret_engines"]
    monkeypatch.setattr(engines_pkg.context, "rpc_manager", None, raising=False)  # any RPC use would fail
    assert database.Engine(project=1).project_id == 1


def test_empty_section_is_cached_per_instance(db):
    engine = _engine(db)
    engine.set_secrets({})
    sessions = db.sessions
    engine.get_secrets()
    engine.get_secrets()
    assert db.sessions == sessions


def test_entry_expires_after_ttl(db, monkeypatch):
    database = db.install()
    _engine(db).get_secrets()
    sessions = db.sessions
    now = database.time.monotonic()
    monkeypatch.setattr(database.time, "monotonic", lambda: now + database._READ_CACHE_TTL + 1)  # pylint: disable=W0212
    _engine(db).get_secrets()
    assert db.sessions == sessions + 1


def test_full_cache_evicts_one_entry_not_everything(db, monkeypatch):
    database = db.install()
    monkeypatch.setattr(database, "_READ_CACHE_MAX", 2)
    for project_id in (1, 2):
        _engine(db, project_id).get_secrets()
    db.keys["project-3"], db.rows["project-3"] = db.keys["project-1"], db.rows["project-1"]
    _engine(db, 3).get_secrets()
    assert set(database._read_cache) == {"project-2", "project-3"}  # pylint: disable=W0212


def test_expired_entries_are_dropped_on_next_fill(db, monkeypatch):
    database = db.install()
    _engine(db, 1).get_secrets()
    now = database.time.monotonic()
    monkeypatch.setattr(database.time, "monotonic", lambda: now + database._READ_CACHE_TTL + 1)  # pylint: disable=W0212
    _engine(db, 2).get_secrets()
    assert set(database._read_cache) == {"project-2"}  # pylint: disable=W0212


def test_other_engines_still_verify_project_with_rpc(db, monkeypatch):
    _, mock = db.install(), __import__("sys").modules["shared.tools.secret_engines.mock"]
    engines_pkg = __import__("sys").modules["shared.tools.secret_engines"]
    calls = []
    rpc = type("Rpc", (), {"call": type("Call", (), {"project_get_or_404": staticmethod(
        lambda project_id: calls.append(project_id) or type("P", (), {"id": project_id})())})()})()
    monkeypatch.setattr(engines_pkg.context, "rpc_manager", rpc, raising=False)
    assert mock.Engine(project=5).project_id == 5 and calls == [5]
    assert engines_pkg.get_project_id(5) == 5 and calls == [5, 5]
