# pylint: disable=C0116
#
#   Copyright 2026 EPAM Systems
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.

""" Storage engine impl """

import os
import sys
import json
import time
import queue
import base64
import datetime
from typing import Optional

from libcloud.storage.types import (  # pylint: disable=E0401
    Provider, ContainerDoesNotExistError, ContainerAlreadyExistsError,
)
from libcloud.storage.providers import get_driver  # pylint: disable=E0401

from pylon.core.tools import log  # pylint: disable=E0401,E0611

from tools import context, this  # pylint: disable=E0401
from tools import config as c  # pylint: disable=E0401

from ..minio_tools import space_monitor, throughput_monitor  # pylint: disable=E0401
from ...models.storage import StorageMeta
from . import fs_encode_name, fs_decode_name, lifecycle_from_meta, validate_file_name
from .storage_mixin import ManualCleanupMixin


SIZE_KEYS = ("size", "file_count", "size_updated_at", "size_rev")


class EngineMeta(type):
    """ Engine meta class """

    def __getattr__(cls, name):
        log.debug("StorageEngine.cls.__getattr__(%s)", name)


class EngineBase(ManualCleanupMixin, metaclass=EngineMeta):
    """ Engine base class """

    PROJECT_PREFIX = "p--"
    PROJECT_PREFIX_SEP = "."

    def purify_bucket_name(self, name: str) -> str:
        return name[len(self.bucket_prefix):] if name.startswith(self.bucket_prefix) else name

    @classmethod
    def project_bucket_prefix(cls, project_id) -> str:
        return f"{cls.PROJECT_PREFIX}{project_id}{cls.PROJECT_PREFIX_SEP}"

    @classmethod
    def split_project_bucket_name(cls, name: str):
        """Inverse of project_bucket_prefix: 'p--7.foo.bar' -> ('7', 'foo.bar'), else None.
        Kept beside the prefix builder so both sides of the convention change together."""
        if not name.startswith(cls.PROJECT_PREFIX):
            return None
        #
        project_id, sep, bucket = name[len(cls.PROJECT_PREFIX):].partition(cls.PROJECT_PREFIX_SEP)
        if not sep or not project_id:
            return None
        #
        return project_id, bucket

    def __getattr__(self, name):
        log.debug("StorageEngine.base.__getattr__(%s)", name)

    TASKS_BUCKET = "tasks"

    def __init__(
            self,
            *args,
            storage_libcloud_driver=None,
            storage_libcloud_params=None,
            storage_libcloud_encoder=None,
            **kwargs,
    ):
        _ = args, kwargs
        #
        self.event_manager = context.event_manager
        self.rpc_manager = context.rpc_manager
        #
        self.storage_libcloud_driver = storage_libcloud_driver \
            if storage_libcloud_driver is not None else \
            c.STORAGE_LIBCLOUD_DRIVER
        #
        self.storage_libcloud_params = storage_libcloud_params \
            if storage_libcloud_params is not None else \
            c.STORAGE_LIBCLOUD_PARAMS
        #
        self.storage_libcloud_encoder = storage_libcloud_encoder \
            if storage_libcloud_encoder is not None else \
            c.STORAGE_LIBCLOUD_ENCODER
        #
        driver_cls = get_driver(getattr(Provider, self.storage_libcloud_driver))
        #
        driver_params = self.storage_libcloud_params
        if not isinstance(driver_params, dict):
            driver_params = json.loads(driver_params)
        #
        driver_args = driver_params.get("args", [])
        driver_kwargs = driver_params.get("kwargs", {})
        #
        if self.storage_libcloud_driver == "LOCAL":
            base = driver_kwargs.get("key")
            os.makedirs(base, exist_ok=True)
        #
        self.driver = driver_cls(*driver_args, **driver_kwargs)

    def extract_access_data(self):
        if this.descriptor.config.get("always_use_shared_storage", True):
            return {}
        #
        filter_fields = dict(section='storage')
        if self.configuration_title:
            filter_fields['elitea_title'] = self.configuration_title
        try:
            rpc_call = self.rpc_manager.timeout(5)
            #
            if self.project:
                conf = rpc_call.configurations_get_filtered_project(
                    project_id=self.project['id'],
                    include_shared=True,
                    filter_fields=filter_fields
                )[0]
            else:
                conf = rpc_call.configurations_get_filtered_public(
                    filter_fields=filter_fields
                )[0]
        #
        except (queue.Empty, IndexError):
            conf = None
        #
        if conf:
            return dict(conf)
        #
        return {}

    @property
    def bucket_prefix(self):
        raise NotImplementedError

    def format_bucket_name(self, bucket):
        if bucket.startswith(self.bucket_prefix):
            return bucket
        #
        return f"{self.bucket_prefix}{bucket}"

    def _save_meta(self, bucket, meta):
        bucket_name = fs_encode_name(
            name=self.format_bucket_name(bucket),
            kind="meta",
            encoder=self.storage_libcloud_encoder,
        )
        with context.db.make_session() as session:
            query = session.query(StorageMeta)
            if hasattr(query, "with_for_update"):
                query = query.with_for_update()  # serialises with the size deltas on this row
            meta_obj = query.get(bucket_name)
            #
            if meta_obj is None:
                meta_obj = StorageMeta(id=bucket_name, data=meta)
                session.add(meta_obj)
            else:
                # Size keys belong to the size job and upload deltas; keep the row's current values.
                current = meta_obj.data or {}
                kept = {k: current[k] for k in SIZE_KEYS if k in current}
                meta_obj.data = {**{k: v for k, v in meta.items() if k not in SIZE_KEYS}, **kept}
            #
            try:
                session.commit()
            except:  # pylint: disable=W0702
                session.rollback()
                raise

    def _load_meta(self, bucket):
        bucket_name = fs_encode_name(
            name=self.format_bucket_name(bucket),
            kind="meta",
            encoder=self.storage_libcloud_encoder,
        )
        with context.db.make_session() as session:
            meta_obj = session.query(StorageMeta).get(bucket_name)
            #
            if meta_obj is None:
                return {}
            #
            return meta_obj.data

    def _encoded_prefix(self):
        """Leading characters every encoded name of this project's buckets shares, or None if unknown."""
        prefix = self.bucket_prefix.encode()
        encoder = self.storage_libcloud_encoder
        if encoder is None:
            return self.bucket_prefix
        if encoder == "base64":
            return base64.urlsafe_b64encode(prefix).decode()[:len(prefix) * 8 // 6]
        if encoder == "base32":
            return base64.b32encode(prefix).decode()[:len(prefix) * 8 // 5]
        return None

    def list_bucket(self):
        result = []
        #
        base_path = getattr(self.driver, "base_path", None)  # LOCAL driver only
        encoded_prefix = self._encoded_prefix() if base_path else None
        if encoded_prefix is not None:
            # One directory read; only names that can belong to this project are decoded and checked.
            with os.scandir(base_path) as entries:
                names = [entry.name for entry in entries if entry.name.startswith(encoded_prefix) and entry.is_dir()]
        else:
            names = [item.name for item in self.driver.iterate_containers()]
        #
        for item_name in names:
            try:
                name = fs_decode_name(
                    name=item_name,
                    kind="bucket",
                    encoder=self.storage_libcloud_encoder,
                )
            except:  # pylint: disable=W0702
                continue
            #
            if name.startswith(self.bucket_prefix):
                result.append(name.replace(self.bucket_prefix, "", 1))
        #
        return result

    def bucket_exists(self, bucket) -> bool:
        bucket_key = fs_encode_name(
            name=self.format_bucket_name(bucket),
            kind="bucket",
            encoder=self.storage_libcloud_encoder,
        )
        try:
            self.driver.get_container(bucket_key)
        except ContainerDoesNotExistError:
            return False
        return True

    def list_all_buckets_by_project(self, pause=None, chunk=1000):
        """File-system only (safe on a native thread). filesystem.EngineBase has no ManualCleanupMixin to batch for."""
        result = {}
        #
        base_path = getattr(self.driver, "base_path", None)  # LOCAL driver: one scandir, no stat per entry
        if base_path:
            names = []
            with os.scandir(base_path) as entries:
                for i, entry in enumerate(entries, 1):
                    if entry.is_dir():
                        names.append(entry.name)
                    if pause is not None and i % chunk == 0:
                        pause()
        else:
            names = [item.name for item in self.driver.iterate_containers()]
        #
        for i, item_name in enumerate(names, 1):
            if pause is not None and i % chunk == 0:
                pause()
            try:
                name = fs_decode_name(
                    name=item_name,
                    kind="bucket",
                    encoder=self.storage_libcloud_encoder,
                )
            except:  # pylint: disable=W0702
                continue
            #
            parsed = self.split_project_bucket_name(name)
            if parsed is None:
                continue
            #
            project_id, bucket = parsed
            result.setdefault(project_id, []).append(bucket)
        #
        return result

    def load_metas(self, buckets):
        """One IN query instead of one session per bucket. Missing buckets map to {}, same as _load_meta."""
        encoded_to_bucket = {
            fs_encode_name(
                name=self.format_bucket_name(bucket),
                kind="meta",
                encoder=self.storage_libcloud_encoder,
            ): bucket
            for bucket in buckets
        }
        #
        result = {bucket: {} for bucket in buckets}
        encoded_ids = list(encoded_to_bucket)
        #
        with context.db.make_session() as session:
            for i in range(0, len(encoded_ids), 1000):
                chunk = encoded_ids[i:i + 1000]
                for meta_obj in session.query(StorageMeta).filter(StorageMeta.id.in_(chunk)):
                    result[encoded_to_bucket[meta_obj.id]] = meta_obj.data
        #
        return result

    def create_bucket(self, bucket, bucket_type=None, retention_days=None) -> dict:
        bucket_name = self.format_bucket_name(bucket)
        bucket_key = fs_encode_name(
            name=bucket_name,
            kind="bucket",
            encoder=self.storage_libcloud_encoder,
        )
        #
        created = False
        try:
            self.driver.get_container(bucket_key)
        except:  # pylint: disable=W0702
            try:
                self.driver.create_container(bucket_key)
                created = True
            except ContainerAlreadyExistsError:  # a parallel request created it first
                pass
        #
        if created:
            self._mark_empty_bucket_measured(bucket)
        #
        if bucket_type and bucket_type in ("system", "autogenerated", "local"):
            self.set_bucket_tags(bucket=bucket, tags={"type": bucket_type})
        #
        if retention_days:
            self.configure_bucket_lifecycle(bucket_name, retention_days)
        #
        return {
            "Location": f"/{bucket_name}"
        }

    def list_files(self, bucket, next_continuation_token=None):
        _ = next_continuation_token
        #
        bucket_name = self.format_bucket_name(bucket)
        bucket_key = fs_encode_name(
            name=bucket_name,
            kind="bucket",
            encoder=self.storage_libcloud_encoder,
        )
        #
        files = []
        #
        container = self.driver.get_container(bucket_key)
        for entry in self.driver.iterate_container_objects(container):
            modify_time = entry.extra.get("modify_time", time.time())
            #
            files.append({
                "name": fs_decode_name(
                    name=entry.name,
                    kind="file",
                    encoder=self.storage_libcloud_encoder,
                ),
                "size": entry.size,
                "modified": datetime.datetime.fromtimestamp(modify_time).isoformat(),
            })
        #
        return files

    @space_monitor
    def upload_file(self, bucket, file_obj, file_name):
        bucket_name = self.format_bucket_name(bucket)
        bucket_key = fs_encode_name(
            name=bucket_name,
            kind="bucket",
            encoder=self.storage_libcloud_encoder,
        )
        file_key = fs_encode_name(
            name=file_name,
            kind="file",
            encoder=self.storage_libcloud_encoder,
        )
        #
        # TODO: memory-efficient 'any file-data iterator'
        #
        if isinstance(file_obj, bytes):
            data = file_obj
        elif isinstance(file_obj, str):
            data = file_obj.encode()
        else:
            data = file_obj.read()
        #
        container = self.driver.get_container(bucket_key)
        self.driver.upload_object_via_stream(iter([data]), container, file_key)
        #
        throughput_monitor(client=self, file_size=sys.getsizeof(file_obj))
        #
        # NB: No return response data emulated

    def download_file(self, bucket, file_name, project_id=None):
        bucket_name = self.format_bucket_name(bucket)
        bucket_key = fs_encode_name(
            name=bucket_name,
            kind="bucket",
            encoder=self.storage_libcloud_encoder,
        )
        file_key = fs_encode_name(
            name=file_name,
            kind="file",
            encoder=self.storage_libcloud_encoder,
        )
        #
        obj = self.driver.get_object(bucket_key, file_key)
        file_size = obj.size
        throughput_monitor(client=self, file_size=file_size, project_id=project_id)
        #
        return b"".join(self.driver.download_object_as_stream(obj))

    @space_monitor
    def remove_file(self, bucket, file_name):
        bucket_name = self.format_bucket_name(bucket)
        bucket_key = fs_encode_name(
            name=bucket_name,
            kind="bucket",
            encoder=self.storage_libcloud_encoder,
        )
        file_key = fs_encode_name(
            name=file_name,
            kind="file",
            encoder=self.storage_libcloud_encoder,
        )
        #
        obj = self.driver.get_object(bucket_key, file_key)
        self.driver.delete_object(obj)

    def remove_bucket(self, bucket):
        self._skip_size_delta = True  # the bucket's meta row is deleted below
        try:
            for file_obj in self.list_files(bucket):
                self.remove_file(bucket, file_obj["name"])
        finally:
            self._skip_size_delta = False
        #
        bucket_name = self.format_bucket_name(bucket)
        bucket_key = fs_encode_name(
            name=bucket_name,
            kind="bucket",
            encoder=self.storage_libcloud_encoder,
        )
        meta_key = fs_encode_name(
            name=bucket_name,
            kind="meta",
            encoder=self.storage_libcloud_encoder,
        )
        #
        container = self.driver.get_container(bucket_key)
        self.driver.delete_container(container)
        # Committed, and only once the bucket is gone: a stale row would hand its tags and size to a new namesake.
        from sqlalchemy import delete  # pylint: disable=C0415,E0401
        table = StorageMeta.__table__
        with context.db.make_session() as session:
            session.execute(delete(table).where(table.c.id == meta_key))
            session.commit()

    def configure_bucket_lifecycle(self, bucket, days):
        meta = self._load_meta(bucket)
        #
        meta["lifecycle"] = days
        #
        self._save_meta(bucket, meta)

    def get_bucket_lifecycle(self, bucket):
        return lifecycle_from_meta(self._load_meta(bucket))

    def get_bucket_size(self, bucket):
        total_size = 0
        #
        for file_obj in self.list_files(bucket):
            total_size += file_obj["size"]
        #
        return total_size

    def _meta_key(self, bucket):
        return fs_encode_name(
            name=self.format_bucket_name(bucket),
            kind="meta",
            encoder=self.storage_libcloud_encoder,
        )

    def get_stored_sizes(self, buckets, metas=None):
        """Measured sizes {bucket: {"size", "file_count", "size_updated_at"}}; unmeasured buckets are left out."""
        metas = metas if metas is not None else self.load_metas(buckets)
        result = {}
        for bucket in buckets:
            meta = metas.get(bucket) or {}
            if not meta.get("size_updated_at"):
                continue  # not measured yet: callers report it as unknown
            result[bucket] = {
                "size": max(int(meta.get("size") or 0), 0),
                "file_count": meta.get("file_count"),
                "size_updated_at": meta.get("size_updated_at"),
            }
        return result

    def add_bucket_size_delta(self, bucket, delta):
        """Atomic in SQL so a concurrent tag or retention edit is never overwritten."""
        if not delta:
            return
        from sqlalchemy import func, cast, update, BigInteger  # pylint: disable=C0415,E0401
        from sqlalchemy.dialects.postgresql import JSONB  # pylint: disable=C0415,E0401
        table = StorageMeta.__table__
        data = cast(table.c.data, JSONB)
        size = func.coalesce(cast(data["size"].astext, BigInteger), 0) + int(delta)
        rev = func.coalesce(cast(data["size_rev"].astext, BigInteger), 0) + 1
        # size_rev tells the size job a write happened while it was scanning.
        patched = func.jsonb_set(func.jsonb_set(data, "{size}", func.to_jsonb(func.greatest(size, 0))),
                                 "{size_rev}", func.to_jsonb(rev))
        new_data = cast(patched, table.c.data.type)
        # Without a measured baseline a delta would be a guess; the job measures the bucket first.
        stmt = update(table).where(table.c.id == self._meta_key(bucket)).where(
            data.has_key("size_updated_at")).values(data=new_data)
        with context.db.make_session() as session:
            session.execute(stmt)
            session.commit()

    def _apply_size_delta(self, bucket, delta):
        try:
            self.add_bucket_size_delta(bucket, delta)
        except Exception as e:  # pylint: disable=W0703
            log.warning("Failed to update stored bucket size for %s: %s", bucket, e)  # nightly job corrects it

    def _mark_empty_bucket_measured(self, bucket):
        """A just-created bucket is known to be empty, so live deltas can count from zero."""
        try:
            self.save_bucket_sizes({bucket: (0, 0)})
        except Exception as e:  # pylint: disable=W0703
            log.warning("Failed to set the initial size for %s: %s", bucket, e)  # nightly job sets it

    def get_size_rev(self, bucket):
        """Write counter of a bucket's stored size (0 when none); read before a measurement."""
        return int((self._load_meta(bucket) or {}).get("size_rev") or 0)

    def save_bucket_sizes(self, sizes, expected_revs=None):
        """Write measured {bucket: (size, file_count)}; only the size keys change.
        With expected_revs, a bucket whose size_rev moved is skipped; returns the buckets saved."""
        if not sizes:
            return set()
        from sqlalchemy import bindparam, cast, func, BigInteger  # pylint: disable=C0415,E0401
        from sqlalchemy.dialects.postgresql import JSONB, insert  # pylint: disable=C0415,E0401
        table = StorageMeta.__table__
        now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
        saved = set()
        with context.db.make_session() as session:
            for bucket, (size, file_count) in sizes.items():
                patch = {"size": int(size), "file_count": int(file_count), "size_updated_at": now}
                patch_param = bindparam(None, patch, type_=JSONB, unique=True)
                data = cast(table.c.data, JSONB)
                merged = cast(data.op("||")(patch_param), table.c.data.type)
                stmt = insert(table).values(id=self._meta_key(bucket), data=patch)
                where = None
                if expected_revs is not None:
                    where = func.coalesce(cast(data["size_rev"].astext, BigInteger), 0) == int(expected_revs.get(bucket, 0))
                stmt = stmt.on_conflict_do_update(index_elements=[table.c.id], set_={"data": merged}, where=where)
                if session.execute(stmt).rowcount:
                    saved.add(bucket)
            session.commit()
        return saved

    def measure_bucket(self, bucket, chunk=100, pause=None):
        """(size, file_count) of one bucket. File-system only (safe on a native thread); pause() every `chunk` entries."""
        bucket_key = fs_encode_name(
            name=self.format_bucket_name(bucket),
            kind="bucket",
            encoder=self.storage_libcloud_encoder,
        )
        base_path = getattr(self.driver, "base_path", None)
        total = count = seen = 0
        if base_path:
            # Same files the LOCAL driver lists (its .lock/.hash folders skipped); scandir yields while reading.
            folders = [os.path.join(base_path, bucket_key)]
            while folders:
                with os.scandir(folders.pop()) as entries:
                    for entry in entries:
                        seen += 1
                        if pause is not None and seen % chunk == 0:
                            pause()
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                if entry.name not in (".lock", ".hash"):
                                    folders.append(entry.path)
                            elif entry.is_file():
                                total += entry.stat().st_size
                                count += 1
                        except FileNotFoundError:
                            continue
            return total, count
        container = self.driver.get_container(bucket_key)
        for obj in self.driver.iterate_container_objects(container):
            total += obj.size
            count += 1
            if pause is not None and count % chunk == 0:
                pause()
        return total, count

    def get_file_size(self, bucket, filename):
        bucket_name = self.format_bucket_name(bucket)
        bucket_key = fs_encode_name(
            name=bucket_name,
            kind="bucket",
            encoder=self.storage_libcloud_encoder,
        )
        file_key = fs_encode_name(
            name=filename,
            kind="file",
            encoder=self.storage_libcloud_encoder,
        )
        #
        try:
            obj = self.driver.get_object(bucket_key, file_key)
            return obj.size
        except:  # pylint: disable=W0702
            return 0

    def get_bucket_tags(self, bucket):
        meta = self._load_meta(bucket)
        #
        if not meta or "tags" not in meta:
            return {}
        #
        result = {
            "TagSet": [],
        }
        #
        for key, value in meta["tags"].items():
            result["TagSet"].append({
                "Key": key,
                "Value": value,
            })
        #
        return result

    def set_bucket_tags(self, bucket, tags):
        meta = self._load_meta(bucket)
        #
        if "tags" not in meta:
            meta["tags"] = {}
        #
        meta["tags"].update(tags)
        #
        self._save_meta(bucket, meta)

    def select_object_content(self, bucket, file_name, expression_addon=""):
        # TODO: implement using py-partiql-parser or similiar
        log.info("select_object_content(%s, %s, %s)", bucket, file_name, expression_addon)
        return []

    def is_file_exist(self, bucket, file_name):
        bucket_name = self.format_bucket_name(bucket)
        bucket_key = fs_encode_name(
            name=bucket_name,
            kind="bucket",
            encoder=self.storage_libcloud_encoder,
        )
        file_key = fs_encode_name(
            name=file_name,
            kind="file",
            encoder=self.storage_libcloud_encoder,
        )
        #
        try:
            self.driver.get_object(bucket_key, file_key)
            return True
        except:  # pylint: disable=W0702
            return False

    def copy_object(self, source_bucket, source_filename, destination_bucket, destination_filename):
        import tempfile

        source_bucket_name = self.format_bucket_name(source_bucket)
        source_bucket_key = fs_encode_name(
            name=source_bucket_name,
            kind="bucket",
            encoder=self.storage_libcloud_encoder,
        )
        source_file_key = fs_encode_name(
            name=source_filename,
            kind="file",
            encoder=self.storage_libcloud_encoder,
        )
        #
        destination_bucket_name = self.format_bucket_name(destination_bucket)
        destination_bucket_key = fs_encode_name(
            name=destination_bucket_name,
            kind="bucket",
            encoder=self.storage_libcloud_encoder,
        )
        destination_file_key = fs_encode_name(
            name=destination_filename,
            kind="file",
            encoder=self.storage_libcloud_encoder,
        )
        #
        source_obj = self.driver.get_object(source_bucket_key, source_file_key)
        destination_container = self.driver.get_container(destination_bucket_key)
        size_before = self.get_file_size(destination_bucket, destination_filename)

        # Check if driver supports copy_object (not all drivers do, e.g., LocalStorageDriver)
        if hasattr(self.driver, 'copy_object') and callable(getattr(self.driver, 'copy_object')):
            self.driver.copy_object(
                source_obj,
                destination_container,
                destination_file_key
            )
        else:
            # Fallback: disk-based copy for drivers without copy_object support
            # Use temporary file to avoid loading entire file into memory
            temp_file_path = None
            try:
                # Download to temporary file
                with tempfile.NamedTemporaryFile(mode='wb', delete=False, suffix='.tmp') as temp_file:
                    for chunk in self.driver.download_object_as_stream(source_obj, chunk_size=8192):
                        temp_file.write(chunk)
                    temp_file_path = temp_file.name

                # Upload from temporary file
                with open(temp_file_path, 'rb') as f:
                    self.driver.upload_object_via_stream(iter(lambda: f.read(8192), b''),
                                                        destination_container,
                                                        destination_file_key)
            finally:
                # Clean up temporary file
                if temp_file_path and os.path.exists(temp_file_path):
                    try:
                        os.unlink(temp_file_path)
                    except Exception as e:
                        log.warning(f"Failed to delete temporary file {temp_file_path}: {e}")
        #
        self._apply_size_delta(destination_bucket, self.get_file_size(destination_bucket, destination_filename) - size_before)

    def move_object(self, source_bucket, source_filename, destination_bucket, destination_filename):
        # Check file size limit (128 MB)
        MAX_MOVE_SIZE = 128 * 1024 * 1024
        file_size = self.get_file_size(source_bucket, source_filename)

        if file_size > MAX_MOVE_SIZE:
            raise ValueError(
                f"File size ({file_size / (1024 * 1024):.2f} MB) exceeds the maximum allowed "
                f"for move operation ({MAX_MOVE_SIZE / (1024 * 1024)} MB)"
            )

        self.copy_object(source_bucket, source_filename, destination_bucket, destination_filename)
        self.remove_file(source_bucket, source_filename)

    def rename_file(self, bucket, old_name, new_name):
        validate_file_name(old_name, "old_name")
        validate_file_name(new_name, "new_name")
        if not self.is_file_exist(bucket, old_name):
            raise FileNotFoundError(f"Source file does not exist: {old_name}")
        if self.is_file_exist(bucket, new_name):
            raise FileExistsError(f"Destination file already exists: {new_name}")
        # For LOCAL driver, use direct filesystem rename instead of copy+delete
        if self.storage_libcloud_driver == "LOCAL":
            bucket_name = self.format_bucket_name(bucket)
            bucket_key = fs_encode_name(
                name=bucket_name,
                kind="bucket",
                encoder=self.storage_libcloud_encoder,
            )
            old_key = fs_encode_name(
                name=old_name,
                kind="file",
                encoder=self.storage_libcloud_encoder,
            )
            new_key = fs_encode_name(
                name=new_name,
                kind="file",
                encoder=self.storage_libcloud_encoder,
            )
            base_path = self.driver.base_path
            old_path = os.path.join(base_path, bucket_key, old_key)
            new_path = os.path.join(base_path, bucket_key, new_key)
            os.rename(old_path, new_path)
        else:
            self.move_object(bucket, old_name, bucket, new_name)


class Engine(EngineBase):
    """ Engine class """

    def __init__(self, project: dict, configuration_title: Optional[str] = 'elitea_s3_storage', **kwargs):
        _ = kwargs
        #
        if isinstance(project, dict):
            self.project = project
        else:
            self.project = project.to_json()
        #
        self.configuration_title = configuration_title if configuration_title is not None else 'elitea_s3_storage'
        #
        self.rpc_manager = context.rpc_manager
        #
        conf = self.extract_access_data()
        #
        if conf:
            log.debug("S3 configuration settings: %s", conf)
            #
            settings = conf['data']
            storage_libcloud_driver=settings["access_key"]
            storage_libcloud_params=settings["secret_access_key"]
            storage_libcloud_encoder=settings["region_name"]
            #
            if conf["elitea_title"] != 'elitea_s3_storage':
                if storage_libcloud_driver == "LOCAL":
                    raise RuntimeError("Non-default LOCAL configurations are not curently supported")
                #
                self.configuration = conf
                #
                super().__init__(
                    storage_libcloud_driver=storage_libcloud_driver,
                    storage_libcloud_params=storage_libcloud_params,
                    storage_libcloud_encoder=storage_libcloud_encoder,
                )
            else:
                super().__init__()
        else:
            super().__init__()

    @property
    def bucket_prefix(self):
        return self.project_bucket_prefix(self.project['id'])

    @classmethod
    def from_project_id(
            cls, project_id: int,
            configuration_title: Optional[str] = None,
            rpc_manager=None,
            **kwargs
    ):
        _ = kwargs
        #
        if not rpc_manager:
            rpc_manager = context.rpc_manager
        #
        project = rpc_manager.call.project_get_by_id(project_id=project_id)
        return cls(project, configuration_title=configuration_title)
