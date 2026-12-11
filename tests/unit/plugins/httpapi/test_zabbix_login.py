# SPDX-License-Identifier: GPL-3.0-or-later

import json
from io import BytesIO
from unittest.mock import Mock

import pytest

from ansible_collections.community.zabbix.plugins.httpapi.zabbix import HttpApi


@pytest.fixture
def httpapi(monkeypatch):
    connection = Mock(spec=["_auth", "_url", "send", "queue_message", "get_option"])
    connection._url = "http://example.test"
    options = {"zabbix_url_path": ""}
    api = HttpApi(connection)
    monkeypatch.setattr(api, "get_option", options.get)
    return api, connection, options


def response(result):
    reply = Mock()
    reply.getcode.return_value = 200
    return reply, BytesIO(json.dumps({"result": result}).encode("utf-8"))


@pytest.mark.parametrize(
    "version, login_key",
    [("5.2.2", "user"), ("5.4.0", "username"), ("6.4.0", "username"), ("7.0.0", "username"), ("8.0.0", "username")],
)
@pytest.mark.parametrize("url_path", ["", "zabbix", "custom"])
def test_password_login(httpapi, version, login_key, url_path):
    api, connection, options = httpapi
    options["zabbix_url_path"] = url_path
    connection.send.side_effect = [response(version), response("session-token")]

    api.login("test-user", "test-password")

    requests = [json.loads(call.args[1]) for call in connection.send.call_args_list]
    assert [request["method"] for request in requests] == ["apiinfo.version", "user.login"]
    assert requests[0]["params"] == {}
    assert requests[1]["params"] == {login_key: "test-user", "password": "test-password"}
    assert all("auth" not in request for request in requests)
    expected_path = ("/" + url_path if url_path else "") + "/api_jsonrpc.php"
    assert all(call.args[0] == expected_path for call in connection.send.call_args_list)
    assert api.auth == "session-token"
    assert api.api_version() == version
    assert connection.send.call_count == 2

    connection.send.side_effect = [response("new-session-token")]
    api.login("test-user", "test-password")
    assert connection.send.call_count == 3
    assert json.loads(connection.send.call_args.args[1])["params"] == {login_key: "test-user", "password": "test-password"}
    assert api.auth == "new-session-token"


def test_token_login(httpapi):
    api, connection, options = httpapi
    options["zabbix_auth_key"] = "api-token"

    api.login(None, None)

    assert api.auth == "api-token"
    connection.send.assert_not_called()
