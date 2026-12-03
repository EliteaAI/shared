"""bucket_exists() must agree with `name in list_bucket()` for every storage engine (#7862).

Loads the real engine modules with the pylon/tools/db imports stubbed. Needs apache-libcloud
and boto3, so it runs where the shared plugin requirements are installed (the pylon_main image).
"""
import sys
import types
from pathlib import Path

import pytest

libcloud = pytest.importorskip("libcloud")
botocore_exceptions = pytest.importorskip("botocore.exceptions")
# Other tests register a fake `libcloud` module; the real package has a version.
if not hasattr(libcloud, "__version__"):
    pytest.skip("libcloud is replaced by a test fake in this session", allow_module_level=True)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fixtures._module_loader import load_file_as_module  # noqa: E402  pylint: disable=C0413

SHARED_ROOT = Path(__file__).resolve().parent.parent.parent
PKG = "shared_bx"

# Names covering: plain, dotted, a prefix-collision with another bucket, unicode.
OWN = ["alpha", "alpha2", "my.bucket", "with-dash", "ünï"]
OTHER_PROJECT = ["alpha", "beta"]
MISSING = ["alph", "alpha22", "beta", "p--70.alpha", ""]


def _stub(name, **attrs):
    mod = types.ModuleType(name)
    for key, value in attrs.items():
        setattr(mod, key, value)
    sys.modules[name] = mod
    return mod


def _load_engines():
    # The stubs only live while the engines import; other tests' pylon/tools stubs are put back.
    saved = {k: sys.modules.get(k) for k in ("pylon", "pylon.core", "pylon.core.tools", "tools")}
    try:
        return _load_engines_stubbed()
    finally:
        for key, mod in saved.items():
            if mod is None:
                sys.modules.pop(key, None)
            else:
                sys.modules[key] = mod


def _load_engines_stubbed():
    if f"{PKG}.tools.minio_client" in sys.modules:
        return (sys.modules[f"{PKG}.tools.storage_engines.libcloud"],
                sys.modules[f"{PKG}.tools.storage_engines.filesystem"],
                sys.modules[f"{PKG}.tools.minio_client"])
    log = types.SimpleNamespace(info=lambda *a, **k: None, debug=lambda *a, **k: None,
                                warning=lambda *a, **k: None, error=lambda *a, **k: None,
                                exception=lambda *a, **k: None)
    _stub("pylon")
    _stub("pylon.core")
    _stub("pylon.core.tools", log=log)
    config = types.SimpleNamespace(STORAGE_ENGINE="s3", MINIO_ACCESS="a", MINIO_SECRET="s",
                                   MINIO_REGION="us-east-1", MINIO_URL="http://127.0.0.1:1")
    _stub("tools", context=types.SimpleNamespace(), config=config,
          this=types.SimpleNamespace(descriptor=types.SimpleNamespace(config={})))
    for name, sub in ((PKG, ""), (f"{PKG}.tools", "tools"), (f"{PKG}.models", "models"),
                      (f"{PKG}.tools.storage_engines", "tools/storage_engines")):
        mod = types.ModuleType(name)
        mod.__path__ = [str(SHARED_ROOT / sub)]
        sys.modules[name] = mod
    _stub(f"{PKG}.tools.db")
    _stub(f"{PKG}.tools.minio_tools", space_monitor=lambda f: f, throughput_monitor=lambda f: f)
    _stub(f"{PKG}.models.storage", StorageMeta=object)
    _stub(f"{PKG}.tools.rpc_tools", RpcMixin=object, EventManagerMixin=object)
    se_root = SHARED_ROOT / "tools" / "storage_engines"
    init = load_file_as_module(f"{PKG}.tools.storage_engines.__init__", se_root / "__init__.py",
                               f"{PKG}.tools.storage_engines")
    pkg = sys.modules[f"{PKG}.tools.storage_engines"]
    for attr in ("fs_encode_name", "fs_decode_name", "lifecycle_from_meta", "validate_file_name"):
        setattr(pkg, attr, getattr(init, attr))
    load_file_as_module(f"{PKG}.tools.storage_engines.storage_mixin", se_root / "storage_mixin.py",
                        f"{PKG}.tools.storage_engines")
    lc = load_file_as_module(f"{PKG}.tools.storage_engines.libcloud", se_root / "libcloud.py",
                             f"{PKG}.tools.storage_engines")
    fs = load_file_as_module(f"{PKG}.tools.storage_engines.filesystem", se_root / "filesystem.py",
                             f"{PKG}.tools.storage_engines")
    mc = load_file_as_module(f"{PKG}.tools.minio_client", SHARED_ROOT / "tools" / "minio_client.py",
                             f"{PKG}.tools")
    return lc, fs, mc


lc_mod, fs_mod, mc_mod = _load_engines()


def _libcloud_engine(root, project_id, encoder):
    from libcloud.storage.providers import get_driver  # pylint: disable=C0415
    from libcloud.storage.types import Provider  # pylint: disable=C0415

    class _Engine(lc_mod.EngineBase):
        bucket_prefix = f"p--{project_id}."

    engine = object.__new__(_Engine)
    engine.storage_libcloud_encoder = encoder
    engine.driver = get_driver(Provider.LOCAL)(str(root))
    return engine


def _fs_engine(root, project_id, encoder):
    class _Engine(fs_mod.EngineBase):
        bucket_prefix = f"p--{project_id}."

    engine = object.__new__(_Engine)
    engine.storage_filesystem_encoder = encoder
    engine.bucket_path = str(root)
    return engine


def _make_local(root, builder, encoder):
    own = builder(root, 7, encoder)
    other = builder(root, 70, encoder)
    for name in OWN:
        _create(own, name)
    for name in OTHER_PROJECT:
        _create(other, name)
    return own


def _create(engine, name):
    key = lc_mod.fs_encode_name(name=engine.format_bucket_name(name), kind="bucket",
                                encoder=getattr(engine, "storage_libcloud_encoder", None)
                                or getattr(engine, "storage_filesystem_encoder", None))
    root = engine.bucket_path if isinstance(engine, fs_mod.EngineBase) else engine.driver.key
    (Path(root) / key).mkdir()


def _assert_parity(engine):
    listed = set(engine.list_bucket())
    assert listed == set(OWN)
    for name in OWN + OTHER_PROJECT + MISSING:
        if not name:
            continue
        assert engine.bucket_exists(name) is (name in listed), name
    # Like every other engine call, an already-prefixed name is accepted as-is.
    assert engine.bucket_exists("p--7.alpha") is True


@pytest.mark.unit
@pytest.mark.parametrize("encoder", ["base64", "base32", None])
def test_libcloud_local_parity(tmp_path, encoder):
    _assert_parity(_make_local(tmp_path, _libcloud_engine, encoder))


@pytest.mark.unit
@pytest.mark.parametrize("encoder", ["base64", "base32", None])
def test_filesystem_parity(tmp_path, encoder):
    _assert_parity(_make_local(tmp_path, _fs_engine, encoder))


@pytest.mark.unit
def test_libcloud_reraises_other_errors(tmp_path):
    engine = _libcloud_engine(tmp_path, 7, "base64")

    def boom(_key):
        raise PermissionError("denied")

    engine.driver.get_container = boom
    with pytest.raises(PermissionError):
        engine.bucket_exists("alpha")


class _FakeS3:
    def __init__(self, names, fail_code=None):
        self.names = set(names)
        self.fail_code = fail_code

    def list_buckets(self):
        return {"Buckets": [{"Name": n} for n in sorted(self.names)]}

    def head_bucket(self, Bucket):  # pylint: disable=C0103
        if self.fail_code:
            raise botocore_exceptions.ClientError({"Error": {"Code": self.fail_code}}, "HeadBucket")
        if Bucket not in self.names:
            raise botocore_exceptions.ClientError({"Error": {"Code": "404"}}, "HeadBucket")
        return {}


def _s3_client(fake):
    client = object.__new__(mc_mod.S3MinioClient)
    client.project = {"id": 7}
    client.s3_client = fake
    return client


@pytest.mark.unit
def test_s3_parity():
    names = [f"p--7.{n}" for n in OWN] + [f"p--70.{n}" for n in OTHER_PROJECT]
    _assert_parity(_s3_client(_FakeS3(names)))


@pytest.mark.unit
@pytest.mark.parametrize("code", ["403", "AccessDenied", "500"])
def test_s3_reraises_non_missing(code):
    with pytest.raises(botocore_exceptions.ClientError):
        _s3_client(_FakeS3([], fail_code=code)).bucket_exists("alpha")


@pytest.mark.unit
def test_libcloud_create_bucket_tolerates_a_parallel_create(tmp_path):
    from libcloud.storage.types import ContainerAlreadyExistsError, ContainerDoesNotExistError  # pylint: disable=C0415

    engine = _libcloud_engine(tmp_path, 7, "base64")

    def missing(_key):
        raise ContainerDoesNotExistError(value="", driver=None, container_name="x")

    def lost_race(_key):
        raise ContainerAlreadyExistsError(value="", driver=None, container_name="x")

    engine.driver.get_container = missing
    engine.driver.create_container = lost_race
    assert engine.create_bucket("alpha") == {"Location": "/p--7.alpha"}


def _legacy_list_bucket(engine):
    # The pre-#7882 walk: every container, decode, filter by prefix.
    result = []
    for item in engine.driver.iterate_containers():
        try:
            name = lc_mod.fs_decode_name(name=item.name, kind="bucket", encoder=engine.storage_libcloud_encoder)
        except Exception:  # pylint: disable=W0703
            continue
        if name.startswith(engine.bucket_prefix):
            result.append(name.replace(engine.bucket_prefix, "", 1))
    return result


@pytest.mark.unit
@pytest.mark.parametrize("encoder", ["base64", "base32", None])
def test_libcloud_prefix_scan_matches_full_walk(tmp_path, encoder):
    # Project ids whose prefixes share leading characters (1, 10, 11, 100, 7 vs 70...) plus
    # names whose encoding is not on a block boundary, stray files and undecodable entries.
    ids = [1, 2, 7, 10, 11, 70, 100, 101, 1000, 9000001]
    names = ["a", "ab", "abc", "tasks", "attachments", "my.bucket", "ünï", "x" * 40]
    engines = {pid: _libcloud_engine(tmp_path, pid, encoder) for pid in ids}
    for engine in engines.values():
        for name in names:
            _create(engine, name)
    (tmp_path / "not-a-bucket-file").write_text("x")
    (tmp_path / "!!undecodable!!").mkdir()
    own_file = lc_mod.fs_encode_name(name="p--7.file", kind="bucket", encoder=encoder)
    (tmp_path / own_file).write_text("x")  # a file, not a directory: never a bucket
    for pid, engine in engines.items():
        assert sorted(engine.list_bucket()) == sorted(_legacy_list_bucket(engine)) == sorted(names), pid


@pytest.mark.unit
def test_libcloud_unknown_encoder_falls_back_to_full_walk(tmp_path):
    engine = _libcloud_engine(tmp_path, 7, None)
    _create(engine, "alpha")
    engine.storage_libcloud_encoder = "something-else"
    assert engine._encoded_prefix() is None  # pylint: disable=W0212
    assert engine.list_bucket() == _legacy_list_bucket(engine)
