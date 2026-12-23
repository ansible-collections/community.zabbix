# -*- coding: utf-8 -*-
# Copyright: (c) 2026, Ansible Project
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function
__metaclass__ = type

import io
import json
import pytest
from types import SimpleNamespace
from unittest.mock import patch

from ansible.errors import AnsibleParserError
from ansible.inventory.data import InventoryData
from ansible.parsing.dataloader import DataLoader
from ansible.plugins.loader import inventory_loader

from ansible_collections.community.zabbix.plugins.inventory import zabbix_inventory

PLUGIN_NAME = "community.zabbix.zabbix_inventory"
REQUEST_PATH = "ansible_collections.community.zabbix.plugins.inventory.zabbix_inventory.Request"
SERVER_URL = "https://zabbix.example.com"
TOKEN = "zbx-secret-token-12345"
SESSION_TOKEN = "session-auth-token"
USER_PASSWORD = {"login_user": "Admin", "login_password": "zabbix_password"}
ZABBIX_ENV_VARS = (
    "ZABBIX_SERVER",
    "ZABBIX_USERNAME",
    "ZABBIX_PASSWORD",
    "ZABBIX_AUTH_TOKEN",
    "ZABBIX_API_KEY",
    "ZABBIX_VALIDATE_CERTS",
)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    """Keep the caller's environment out of option resolution.

    The plugin also sets the proxy variables on every request; setting them through
    ``monkeypatch`` makes sure they are restored after each test.
    """
    for var in ZABBIX_ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    for var in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
        monkeypatch.setenv(var, "")


@pytest.fixture
def inventory_plugin():
    """Load the plugin like Ansible does, so aliases, env vars and defaults resolve as at runtime."""
    return inventory_loader.get(PLUGIN_NAME)


def _write_config(tmp_path, config):
    path = tmp_path / "zabbix_inventory.yml"
    path.write_text(json.dumps(dict(plugin=PLUGIN_NAME, server_url=SERVER_URL, **config)))
    return str(path)


def _mock_response(data):
    """Return a file-like HTTP response body containing serialized JSON data."""
    return io.BytesIO(json.dumps(data).encode("utf-8"))


def _fake_zabbix_api(version, hosts=None):
    """Emulate the API of a Zabbix ``version``.

    Returns a stand-in for ``Request`` and the calls it records, as a dict of API method to a list of requests.
    """
    calls = {}

    def make_request(headers=None, **kwargs):
        def post(url, data=None, **kw):
            payload = json.loads(data)
            method = payload["method"]
            calls.setdefault(method, []).append({"payload": payload, "headers": headers or {}})
            result = {
                "apiinfo.version": version,
                "user.login": SESSION_TOKEN,
                "host.get": hosts or [],
            }.get(method, {})
            return _mock_response({"jsonrpc": "2.0", "result": result, "id": "1"})
        return SimpleNamespace(post=post)
    return make_request, calls


def _run_parse(inventory_plugin, tmp_path, config, version, hosts=None):
    """Run the full ``parse()`` path against a fake Zabbix API.

    Returns the calls recorded by ``_fake_zabbix_api`` and the ``atexit.register`` mock.
    """
    path = _write_config(tmp_path, config)
    fake_request, calls = _fake_zabbix_api(version, hosts)

    with patch(REQUEST_PATH, side_effect=fake_request), patch.object(zabbix_inventory.atexit, "register") as mock_atexit:
        inventory_plugin.parse(InventoryData(), DataLoader(), path, cache=False)

    return calls, mock_atexit


@pytest.mark.parametrize("config, env", [
    pytest.param({"auth_token": TOKEN}, {}, id="auth_token"),
    pytest.param({"login_token": TOKEN}, {}, id="login_token"),
    pytest.param({}, {"ZABBIX_AUTH_TOKEN": TOKEN}, id="ZABBIX_AUTH_TOKEN"),
    pytest.param({}, {"ZABBIX_API_KEY": TOKEN}, id="ZABBIX_API_KEY"),
])
def test_auth_token_sources(inventory_plugin, tmp_path, monkeypatch, config, env):
    """A token from any source is used as is.

    ``user.login`` must never be called and no logout handler may be registered.
    """
    for var, value in env.items():
        monkeypatch.setenv(var, value)
    hosts = [{"host": "node1.example.com", "status": "0"}]

    # any version >= 6.4, so the token shows up in the Authorization header
    calls, mock_atexit = _run_parse(inventory_plugin, tmp_path, config, "8.0.0", hosts)

    assert inventory_plugin.get_option("auth_token") == TOKEN
    assert list(calls) == ["apiinfo.version", "host.get"]
    mock_atexit.assert_not_called()

    # unpacking also checks that each method is called only once
    [version_call] = calls["apiinfo.version"]
    [host_get] = calls["host.get"]
    # apiinfo.version is an unauthenticated call
    assert "Authorization" not in version_call["headers"]
    assert host_get["headers"]["Authorization"] == "Bearer " + TOKEN

    assert "node1.example.com" in inventory_plugin.inventory.hosts


def test_auth_with_user_password(inventory_plugin, tmp_path):
    """Username/password login keeps working through the real config parsing path.

    With no ``auth_token``/``login_token`` configured, option lookups must not fail and
    the plugin falls back to ``user.login`` and registers a logout handler.
    """
    calls, mock_atexit = _run_parse(inventory_plugin, tmp_path, USER_PASSWORD, "6.0.12")

    assert inventory_plugin.get_option("auth_token") is None
    assert inventory_plugin.zabbix_version == "6.0.12"
    assert list(calls) == ["apiinfo.version", "user.login", "host.get"]
    [login] = calls["user.login"]
    assert login["payload"]["params"] == {"username": "Admin", "password": "zabbix_password"}
    mock_atexit.assert_called_once_with(inventory_plugin.logout_zabbix)


@pytest.mark.parametrize("config, token", [
    pytest.param({"auth_token": TOKEN}, TOKEN, id="api-token"),
    pytest.param(USER_PASSWORD, SESSION_TOKEN, id="session-token"),
])
@pytest.mark.parametrize("version, in_header", [
    ("6.0.49", False),
    ("6.4.0", True),
    ("7.0.33", True),
    ("8.0.0", True),
])
def test_auth_placement_by_version(inventory_plugin, tmp_path, config, token, version, in_header):
    """Zabbix 6.4 and later get the token as a Bearer header, older versions in the payload."""
    calls = _run_parse(inventory_plugin, tmp_path, config, version)[0]

    [host_get] = calls["host.get"]
    if in_header:
        assert host_get["headers"]["Authorization"] == "Bearer " + token
        assert "auth" not in host_get["payload"]
    else:
        assert host_get["payload"]["auth"] == token
        assert "Authorization" not in host_get["headers"]


def test_api_request_raises_on_jsonrpc_error(inventory_plugin):
    """JSON-RPC errors returned by Zabbix are reported instead of raising ``KeyError: 'result'``."""
    inventory_plugin.set_options(direct={
        "server_url": SERVER_URL,
        "auth_token": TOKEN,
    })

    error_response = {
        "jsonrpc": "2.0",
        "error": {
            "code": -32602,
            "message": "Invalid params.",
            "data": "The \"auth\" parameter must not be used if the authorization HTTP header is present."
        },
        "id": "1"
    }

    with patch(REQUEST_PATH) as mock_req_class:
        mock_req_class.return_value.post.return_value = _mock_response(error_response)

        with pytest.raises(AnsibleParserError) as excinfo:
            inventory_plugin._api_request("host.get", {})
    assert "Zabbix API error (-32602): Invalid params." in str(excinfo.value)
