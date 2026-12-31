# -*- coding: utf-8 -*-
# Copyright: (c) 2026, Ansible Project
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function
__metaclass__ = type

from unittest.mock import MagicMock

import pytest

from ansible_collections.community.zabbix.plugins.modules.zabbix_itemprototype import (
    Itemprototype,
)


def _make_itemprototype(discoveryrules=None, itemprototypes=None, items=None):
    module = MagicMock(name="AnsibleModule")
    module.fail_json.side_effect = RuntimeError("fail_json called")

    zapi = MagicMock(name="ZabbixAPI")
    zapi.discoveryrule.get.return_value = (
        discoveryrules if discoveryrules is not None else [{"itemid": "100"}]
    )
    zapi.itemprototype.get.return_value = (
        itemprototypes if itemprototypes is not None else []
    )
    zapi.item.get.return_value = items if items is not None else []

    obj = Itemprototype.__new__(Itemprototype)
    obj._module = module
    obj._zapi = zapi
    return obj, module, zapi


def test_master_item_resolves_itemprototype():
    obj, module, zapi = _make_itemprototype(
        itemprototypes=[{"itemid": "2001"}],
        items=[{"itemid": "9999"}],
    )
    params = {
        "type": "dependent_item",
        "key": "dep.key[{#ID}]",
        "value_type": "text",
        "master_item": {
            "item_name": "Master Prototype {#ID}",
            "discoveryrule_name": "ExampleRule",
            "host_name": "ExampleHost",
        },
    }

    obj.sanitize_params("Dep Proto", "ExampleRule", params, host_name="ExampleHost")

    assert params["master_itemid"] == "2001"
    assert "master_item" not in params
    zapi.itemprototype.get.assert_called_once_with(
        {
            "filter": {
                "name": "Master Prototype {#ID}",
                "host": "ExampleHost",
                "discoveryids": ["100"],
            }
        }
    )
    zapi.item.get.assert_not_called()
    module.fail_json.assert_not_called()


def test_master_item_falls_back_to_regular_item_when_discoveryrule_given():
    obj, module, zapi = _make_itemprototype(
        itemprototypes=[],
        items=[{"itemid": "3001"}],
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

    assert params["master_itemid"] == "3001"
    assert "master_item" not in params
    zapi.itemprototype.get.assert_called_once()
    zapi.item.get.assert_called_once_with(
        {
            "filter": {
                "name": "Manual exchange rate: error list (JSON)",
                "host": "WOW App",
            }
        }
    )
    module.fail_json.assert_not_called()


def test_master_item_resolves_regular_item_without_discoveryrule_name():
    obj, module, zapi = _make_itemprototype(
        items=[{"itemid": "4001"}],
    )
    params = {
        "type": "dependent_item",
        "key": "dep.key[{#ID}]",
        "value_type": "text",
        "master_item": {
            "host_name": "ExampleHost",
            "item_name": "Regular Master Item",
        },
    }

    obj.sanitize_params("Dep Proto", "ExampleRule", params, host_name="ExampleHost")

    assert params["master_itemid"] == "4001"
    assert "master_item" not in params
    zapi.itemprototype.get.assert_not_called()
    zapi.item.get.assert_called_once_with(
        {"filter": {"name": "Regular Master Item", "host": "ExampleHost"}}
    )
    module.fail_json.assert_not_called()


def test_master_item_fails_when_neither_prototype_nor_item_exists():
    obj, module, zapi = _make_itemprototype(itemprototypes=[], items=[])
    params = {
        "type": "dependent_item",
        "key": "dep.key[{#ID}]",
        "value_type": "text",
        "master_item": {
            "template_name": "WOW App",
            "item_name": "Missing Item",
            "discoveryrule_name": "ExampleRule",
        },
    }

    with pytest.raises(RuntimeError):
        obj.sanitize_params(
            "Dep Proto", "ExampleRule", params, template_name="WOW App"
        )

    zapi.itemprototype.get.assert_called_once()
    zapi.item.get.assert_called_once_with(
        {"filter": {"name": "Missing Item", "host": "WOW App"}}
    )
    module.fail_json.assert_called_once_with(
        msg="No items with the name Missing Item exist to depend on"
    )


def test_master_item_without_discoveryrule_fails_when_item_missing():
    obj, module, zapi = _make_itemprototype(items=[])
    params = {
        "type": "dependent_item",
        "key": "dep.key[{#ID}]",
        "value_type": "text",
        "master_item": {
            "host_name": "ExampleHost",
            "item_name": "Missing Regular Item",
        },
    }

    with pytest.raises(RuntimeError):
        obj.sanitize_params(
            "Dep Proto", "ExampleRule", params, host_name="ExampleHost"
        )

    zapi.itemprototype.get.assert_not_called()
    zapi.item.get.assert_called_once_with(
        {"filter": {"name": "Missing Regular Item", "host": "ExampleHost"}}
    )
    module.fail_json.assert_called_once_with(
        msg="No items with the name Missing Regular Item exist to depend on"
    )


def test_get_items_handles_api_exception():
    obj, module, zapi = _make_itemprototype()
    zapi.item.get.side_effect = Exception("API timeout")

    with pytest.raises(RuntimeError):
        obj.get_items("Master Item", "ExampleHost", None)

    module.fail_json.assert_called_once_with(msg="Failed to get item: API timeout")
