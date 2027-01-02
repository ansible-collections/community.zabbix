# -*- coding: utf-8 -*-
# Copyright: (c) 2026, Ansible Project
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function
__metaclass__ = type

from unittest.mock import MagicMock, patch
import pytest

from ansible_collections.community.zabbix.plugins.modules import zabbix_itemprototype


class FailJsonCalled(Exception):
    pass


def _make_itemprototype(discoveryrules=None, itemprototypes=None, items=None):
    module = MagicMock()
    module.fail_json.side_effect = FailJsonCalled

    zapi = MagicMock()
    zapi.api_version.return_value = "7.0.18"
    zapi.discoveryrule.get.return_value = discoveryrules if discoveryrules is not None else [{"itemid": "10"}]
    zapi.itemprototype.get.return_value = itemprototypes if itemprototypes is not None else []
    zapi.item.get.return_value = items if items is not None else []

    with patch(
        "ansible_collections.community.zabbix.plugins.module_utils.base.ZabbixApiRequest",
        return_value=zapi,
    ):
        obj = zabbix_itemprototype.Itemprototype(module)
    return obj, module, zapi


def test_master_item_resolves_item_prototype_with_discoveryrule():
    obj, module, zapi = _make_itemprototype(
        discoveryrules=[{"itemid": "10"}],
        itemprototypes=[{"itemid": "101"}],
        items=[{"itemid": "999"}],
    )
    params = {
        "type": "dependent_item",
        "key": "dep.key[{#ID}]",
        "value_type": "text",
        "master_item": {
            "item_name": "ProtoMaster",
            "discoveryrule_name": "ExampleRule",
            "host_name": "ExampleHost",
        },
    }

    obj.sanitize_params("DepProto", "ExampleRule", params, host_name="ExampleHost")

    assert params["master_itemid"] == "101"
    assert "master_item" not in params
    zapi.itemprototype.get.assert_called_once_with(
        {"discoveryids": ["10"], "filter": {"name": "ProtoMaster", "host": "ExampleHost"}}
    )
    zapi.item.get.assert_not_called()
    module.fail_json.assert_not_called()


def test_master_item_falls_back_to_regular_item_when_discoveryrule_given():
    obj, module, zapi = _make_itemprototype(
        discoveryrules=[{"itemid": "20"}],
        itemprototypes=[],
        items=[{"itemid": "202"}],
    )
    params = {
        "type": "dependent_item",
        "key": "manual_rate_error.json[{#ERROR_ID}]",
        "value_type": "text",
        "master_item": {
            "template_name": "WOW App",
            "item_name": "Manual exchange rate: error list (JSON)",
            "discoveryrule_name": "Manual rate error discovery",
        },
    }

    obj.sanitize_params(
        "Manual rate error JSON ({#ERROR_ID})",
        "Manual rate error discovery",
        params,
        template_name="WOW App",
    )

    assert params["master_itemid"] == "202"
    assert "master_item" not in params
    zapi.itemprototype.get.assert_called_once_with(
        {
            "discoveryids": ["20"],
            "filter": {
                "name": "Manual exchange rate: error list (JSON)",
                "host": "WOW App",
            },
        }
    )
    zapi.item.get.assert_called_once_with(
        {"filter": {"name": "Manual exchange rate: error list (JSON)", "host": "WOW App"}}
    )
    module.fail_json.assert_not_called()


def test_master_item_resolves_regular_item_without_discoveryrule():
    obj, module, zapi = _make_itemprototype(
        discoveryrules=[{"itemid": "30"}],
        itemprototypes=[],
        items=[{"itemid": "303"}],
    )
    params = {
        "type": "dependent_item",
        "key": "dep.key[{#ID}]",
        "value_type": "text",
        "master_item": {
            "item_name": "RegularMaster",
            "host_name": "ExampleHost",
        },
    }

    obj.sanitize_params("DepProto", "ExampleRule", params, host_name="ExampleHost")

    assert params["master_itemid"] == "303"
    assert "master_item" not in params
    zapi.itemprototype.get.assert_not_called()
    zapi.item.get.assert_called_once_with(
        {"filter": {"name": "RegularMaster", "host": "ExampleHost"}}
    )
    module.fail_json.assert_not_called()


@pytest.mark.parametrize("discoveryrule_value", [None, ""])
def test_master_item_resolves_regular_item_with_falsy_discoveryrule(discoveryrule_value):
    obj, module, zapi = _make_itemprototype(
        discoveryrules=[{"itemid": "40"}],
        itemprototypes=[],
        items=[{"itemid": "404"}],
    )
    params = {
        "type": "dependent_item",
        "key": "dep.key[{#ID}]",
        "value_type": "text",
        "master_item": {
            "item_name": "RegularMaster",
            "discoveryrule_name": discoveryrule_value,
            "template_name": "ExampleTemplate",
        },
    }

    obj.sanitize_params("DepProto", "ExampleRule", params, template_name="ExampleTemplate")

    assert params["master_itemid"] == "404"
    assert "master_item" not in params
    zapi.itemprototype.get.assert_not_called()
    zapi.item.get.assert_called_once_with(
        {"filter": {"name": "RegularMaster", "host": "ExampleTemplate"}}
    )
    module.fail_json.assert_not_called()


def test_master_item_inherits_module_host_or_template_when_omitted():
    obj, module, zapi = _make_itemprototype(
        discoveryrules=[{"itemid": "45"}],
        itemprototypes=[],
        items=[{"itemid": "405"}],
    )
    params = {
        "type": "dependent_item",
        "key": "dep.key[{#ID}]",
        "value_type": "text",
        "master_item": {
            "item_name": "RegularMaster",
        },
    }

    obj.sanitize_params("DepProto", "ExampleRule", params, template_name="InheritedTemplate")

    assert params["master_itemid"] == "405"
    assert "master_item" not in params
    zapi.itemprototype.get.assert_not_called()
    zapi.item.get.assert_called_once_with(
        {"filter": {"name": "RegularMaster", "host": "InheritedTemplate"}}
    )
    module.fail_json.assert_not_called()


def test_get_itemprototypes_returns_empty_when_no_discoveryrules():
    obj, module, zapi = _make_itemprototype(discoveryrules=[], itemprototypes=[{"itemid": "999"}])

    result = obj.get_itemprototypes("ProtoMaster", "MissingRule", "ExampleHost", None)

    assert result == []
    zapi.itemprototype.get.assert_not_called()
    module.fail_json.assert_not_called()


def test_master_item_fails_when_neither_prototype_nor_item_exists():
    obj, module, zapi = _make_itemprototype(
        discoveryrules=[{"itemid": "50"}],
        itemprototypes=[],
        items=[],
    )
    params = {
        "type": "dependent_item",
        "key": "dep.key[{#ID}]",
        "value_type": "text",
        "master_item": {
            "item_name": "MissingItem",
            "discoveryrule_name": "ExampleRule",
            "template_name": "ExampleTemplate",
        },
    }

    with pytest.raises(FailJsonCalled):
        obj.sanitize_params("DepProto", "ExampleRule", params, template_name="ExampleTemplate")

    zapi.itemprototype.get.assert_called_once_with(
        {"discoveryids": ["50"], "filter": {"name": "MissingItem", "host": "ExampleTemplate"}}
    )
    zapi.item.get.assert_called_once_with(
        {"filter": {"name": "MissingItem", "host": "ExampleTemplate"}}
    )
    module.fail_json.assert_called_once_with(
        msg="No items with the name MissingItem exist to depend on"
    )


def test_master_item_fails_when_regular_item_not_found_without_discoveryrule():
    obj, module, zapi = _make_itemprototype(
        discoveryrules=[{"itemid": "60"}],
        itemprototypes=[],
        items=[],
    )
    params = {
        "type": "dependent_item",
        "key": "dep.key[{#ID}]",
        "value_type": "text",
        "master_item": {
            "item_name": "MissingRegular",
            "host_name": "ExampleHost",
        },
    }

    with pytest.raises(FailJsonCalled):
        obj.sanitize_params("DepProto", "ExampleRule", params, host_name="ExampleHost")

    zapi.itemprototype.get.assert_not_called()
    zapi.item.get.assert_called_once_with(
        {"filter": {"name": "MissingRegular", "host": "ExampleHost"}}
    )
    module.fail_json.assert_called_once_with(
        msg="No items with the name MissingRegular exist to depend on"
    )


def test_get_items_handles_api_exception():
    obj, module, zapi = _make_itemprototype()
    zapi.item.get.side_effect = RuntimeError("API down")

    with pytest.raises(FailJsonCalled):
        obj.get_items("RegularMaster", "ExampleHost", None)

    zapi.item.get.assert_called_once_with(
        {"filter": {"name": "RegularMaster", "host": "ExampleHost"}}
    )
    module.fail_json.assert_called_once_with(msg="Failed to get item: API down")
