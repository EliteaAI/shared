#!/usr/bin/python3
# coding=utf-8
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

""" Secret engine base """
from typing import Any, Optional

import re

from functools import wraps, partial

from pylon.core.tools import log  # pylint: disable=E0401
from pylon.core.tools.context import Context as Holder  # pylint: disable=E0401

from tools import context  # pylint: disable=E0401


def get_project_id(project: Any, verify: bool = True) -> Optional[int]:
    if project is None:
        return None
    elif verify is False and isinstance(project, int) and not isinstance(project, bool):
        return project  # engines that fail loudly on a missing project opt out of the lookup RPC
    elif isinstance(project, (int, str)):
        project = context.rpc_manager.call.project_get_or_404(project_id=project)
        return project.id
    elif isinstance(project, dict):
        return project["id"]
    elif project is not None:
        return project.id


class EngineMeta(type):
    """ Engine meta class """

    def __getattr__(cls, name):
        log.info("SecretEngine.cls.__getattr__(%s)", name)


class EngineBase(metaclass=EngineMeta):  # pylint: disable=R0902
    """ Engine base class """

    _secret_pattern = re.compile(r'{{secret\.([A-Za-z0-9_]+)}}')

    def __getattr__(self, name):
        log.info("SecretEngine.__getattr__(%s)", name)

    template_node_name = "secret"
    verify_project = True  # database engine sets False: it raises on first read of a missing project

    @classmethod
    def from_project(cls, project, **kwargs):
        return cls(project=project, **kwargs)

    def __init__(
            self, project: Any = None,
            fix_project_auth: bool = False,
            track_used_secrets: bool = False,
            **kwargs
    ):
        _ = project, fix_project_auth, kwargs
        self.project_id = get_project_id(project, verify=self.verify_project)
        #
        self.track_used_secrets = track_used_secrets
        self.used_secrets = set()
        #
        self._cache = {
            "secrets": None,
            "hidden_secrets": None,
            "shared_secrets": None,
            "external_access": None,
        }
        #
        self.set_project_secrets = self.set_secrets
        self.set_project_hidden_secrets = self.set_hidden_secrets
        self.get_project_secrets = self.get_secrets
        self.get_project_hidden_secrets = self.get_hidden_secrets

    def _write(self, data):
        raise NotImplementedError

    def _read(self):
        raise NotImplementedError

    @property
    def db_data(self):
        raise RuntimeError("Not supported")

    @property
    def client(self):
        raise RuntimeError("Not supported")

    @staticmethod
    def init_vault(*args, **kwargs):
        _ = args, kwargs

    def with_admin_token(func):  # pylint: disable=E0213
        @wraps(func)
        def wrapper(self, *args, **kwargs):
            return func(self, *args, **kwargs)  # pylint: disable=E1102

        return wrapper

    def create_project_space(self, *args, **kwargs):
        _ = args, kwargs
        #
        result = Holder()
        result.dict = lambda *args, **kwargs: {}
        return result

    def remove_project_space(self, *args, **kwargs):
        _ = args, kwargs

    def set_secrets(self, secrets, **kwargs):
        _ = kwargs
        #
        data = self._read()
        data["secrets"] = secrets
        self._write(data)
        #
        self._cache["secrets"] = secrets

    def set_hidden_secrets(self, secrets, **kwargs):
        _ = kwargs
        #
        data = self._read()
        data["hidden_secrets"] = secrets
        self._write(data)
        #
        self._cache["hidden_secrets"] = secrets

    def update_secrets(self, add=None, remove=None, **kwargs):
        # Default fallback: same read-then-write pattern as set_secrets, still racy
        # under concurrent same-section writers. Engines that can lock override this.
        _ = kwargs
        secrets = self.get_secrets()
        secrets.update(add or {})
        for name in (remove or ()):
            secrets.pop(name, None)
        self.set_secrets(secrets)
        return secrets

    def update_hidden_secrets(self, add=None, remove=None, **kwargs):
        _ = kwargs
        secrets = self.get_hidden_secrets()
        secrets.update(add or {})
        for name in (remove or ()):
            secrets.pop(name, None)
        self.set_hidden_secrets(secrets)
        return secrets

    def set_external_access(self, flags, **kwargs):
        _ = kwargs
        #
        data = self._read()
        data["external_access"] = flags
        self._write(data)
        #
        self._cache["external_access"] = flags

    def update_external_access(self, add=None, remove=None, **kwargs):
        # Default fallback, racy like update_secrets above. Engines that can make this
        # atomic override it: database via FOR UPDATE, managed Vault via KV v2 CAS.
        _ = kwargs
        flags = self.get_external_access()
        flags.update(add or {})
        for name in (remove or ()):
            flags.pop(name, None)
        self.set_external_access(flags)
        return flags

    def get_external_access(self, *args, **kwargs):
        _ = args, kwargs
        #
        if self._cache["external_access"] is None:
            data = self._read()
            # Absent section means nothing is shareable, which is the safe default
            # and is why no migration is needed for pre-existing projects.
            self._cache["external_access"] = data.get("external_access", {})
        #
        return self._cache["external_access"].copy()

    def get_secrets(self, *args, **kwargs):
        _ = args, kwargs
        #
        if self._cache["secrets"] is None:
            data = self._read()
            self._cache["secrets"] = data["secrets"]
        #
        return self._cache["secrets"].copy()

    def get_hidden_secrets(self, *args, **kwargs):
        _ = args, kwargs
        #
        if self._cache["hidden_secrets"] is None:
            data = self._read()
            self._cache["hidden_secrets"] = data["hidden_secrets"]
        #
        return self._cache["hidden_secrets"].copy()

    def get_all_secrets(self, *args, **kwargs):
        _ = args, kwargs
        #
        if self._cache["shared_secrets"] is None:
            self._cache["shared_secrets"] = self.__class__().get_secrets()
        #
        all_secrets = self._cache["shared_secrets"].copy()
        all_secrets.update(self.get_hidden_secrets())
        all_secrets.update(self.get_secrets())
        #
        return all_secrets

    def _unsecret_list(self, array, secrets, **kwargs):
        for i in range(len(array)):  # pylint: disable=C0200
            array[i] = self.unsecret(array[i], secrets, **kwargs)
        #
        return array

    def _unsecret_json(self, json_data, secrets, **kwargs):
        for key in json_data.keys():
            json_data[key] = self.unsecret(json_data[key], secrets, **kwargs)
        #
        return json_data

    def __unsecret_string(self, value, secrets):
        if self.track_used_secrets:
            for i in re.findall(self._secret_pattern, value):
                secret_value = secrets.get(i)
                if secret_value:
                    self.used_secrets.add(secret_value)
        replacer = partial(self._replacer, secrets=secrets)
        return re.sub(self._secret_pattern, replacer, value)

    def _replacer(self, match: re.Match, secrets: dict) -> str:
        secret_key = match.group(1)
        return str(secrets.get(secret_key, match.group(0)))

    def unsecret(self, value, secrets=None, **kwargs):
        _ = kwargs
        #
        if not secrets:
            secrets = self.get_all_secrets()

        from ..secret_field import SecretString
        if isinstance(value, SecretString):
            value.vault_client = self
            return value.unsecret(self.project_id)
        #
        if isinstance(value, str):
            return self.__unsecret_string(value, secrets)
        #
        if isinstance(value, list):
            return self._unsecret_list(value, secrets)
        #
        if isinstance(value, dict):
            return self._unsecret_json(value, secrets)
        #
        return value
