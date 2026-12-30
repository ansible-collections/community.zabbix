#!/usr/bin/python
# -*- coding: utf-8 -*-

# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function
__metaclass__ = type


DOCUMENTATION = r'''
---
module: zabbix_graphprototype
short_description: Create/update/delete Zabbix graph prototypes
description:
    - Create graph prototypes if they do not exist.
    - Update existing graph prototypes if they differ from the given options.
    - Delete existing graph prototypes.
author:
    - "David Sieg (@david-sieg)"
requirements:
    - "python >= 3.9"
version_added: 4.5.0
options:
    state:
        description:
            - Create/update or delete the graph prototype.
        type: str
        default: present
        choices: [ "present", "absent" ]
    name:
        description:
            - Name of the graph prototype.
        type: str
        required: true
    new_name:
        description:
            - New name for the graph prototype.
            - If no graph prototype called I(name) exists but one called I(new_name) does, the latter is managed.
        type: str
    discoveryrule_name:
        description:
            - Name of the discovery rule the graph prototype belongs to.
            - Required if graph prototypes called I(name) or I(new_name) exist in more than one discovery rule of the host or template.
            - If not set, an existing graph prototype is searched in all discovery rules of the host or template.
              A new one belongs to the discovery rule of the item prototypes in I(graph_items).
        type: str
    host_name:
        description:
            - Technical name of the host the graph prototype belongs to.
            - Required when I(template_name) is not used.
            - Mutually exclusive with I(template_name).
        type: str
    template_name:
        description:
            - Technical name of the template the graph prototype belongs to.
            - Required when I(host_name) is not used.
            - Mutually exclusive with I(host_name).
        type: str
    graph_items:
        description:
            - Items and item prototypes to show in the graph, in drawing order.
            - At least one of them has to be an item prototype. All item prototypes have to belong to the same discovery rule.
            - Required when the graph prototype does not exist yet.
            - The list replaces all existing graph items. If not set, existing graph items are left unchanged.
        type: list
        elements: dict
        suboptions:
            item_key:
                description:
                    - Key of an item prototype of the discovery rule or of an item.
                    - Mutually exclusive with I(item_name), one of them is required.
                type: str
            item_name:
                description:
                    - Name of an item prototype of the discovery rule or of an item.
                    - Fails if the name is not unique. Use I(item_key) in this case.
                    - Mutually exclusive with I(item_key), one of them is required.
                type: str
            host_name:
                description:
                    - Technical name of the host the item belongs to, if it is not the host of the graph prototype.
                    - Only items of other hosts can be used, not their item prototypes.
                    - Not allowed for graph prototypes on templates, as Zabbix does not support it.
                type: str
            color:
                description:
                    - Color as a hexadecimal color code, for example C(00AA00).
                    - Quote the value, as YAML reads some color codes as numbers.
                type: str
                required: true
            calc_fnc:
                description:
                    - Value of the item to show.
                    - C(last) can only be used by C(pie) and C(exploded) graphs.
                type: str
                default: avg
                choices: [ "min", "avg", "max", "all", "last" ]
            draw_type:
                description:
                    - Draw style of the graph item.
                type: str
                default: line
                choices: [ "line", "filled_region", "bold_line", "dot", "dashed_line", "gradient_line" ]
            type:
                description:
                    - Type of the graph item.
                    - C(graph_sum) can only be used by C(pie) and C(exploded) graphs.
                type: str
                default: simple
                choices: [ "simple", "graph_sum" ]
            yaxis_side:
                description:
                    - Side of the graph where the Y scale of the graph item is drawn.
                type: str
                default: left
                choices: [ "left", "right" ]
    width:
        description:
            - Width of the graph in pixels.
            - New graph prototypes are created with a width of C(900) if not set.
        type: int
    height:
        description:
            - Height of the graph in pixels.
            - New graph prototypes are created with a height of C(200) if not set.
        type: int
    graph_type:
        description:
            - Layout type of the graph.
            - Zabbix creates C(normal) graph prototypes if not set.
        type: str
        choices: [ "normal", "stacked", "pie", "exploded" ]
    show_legend:
        description:
            - Whether to show the legend.
        type: bool
    show_work_period:
        description:
            - Whether to show the working time.
        type: bool
    show_triggers:
        description:
            - Whether to show simple triggers.
        type: bool
    show_3d:
        description:
            - Whether to show C(pie) and C(exploded) graphs in 3D.
        type: bool
    percent_left:
        description:
            - Left percentile.
        type: float
    percent_right:
        description:
            - Right percentile.
        type: float
    ymin_type:
        description:
            - How the minimum value of the Y axis is determined.
        type: str
        choices: [ "calculated", "fixed", "item" ]
    ymin_value:
        description:
            - Minimum value of the Y axis.
            - Required if I(ymin_type=fixed), not allowed otherwise.
        type: float
    ymin_item_key:
        description:
            - Key of the item or item prototype that provides the minimum value of the Y axis.
            - Required if I(ymin_type=item), not allowed otherwise.
        type: str
    ymax_type:
        description:
            - How the maximum value of the Y axis is determined.
        type: str
        choices: [ "calculated", "fixed", "item" ]
    ymax_value:
        description:
            - Maximum value of the Y axis.
            - Required if I(ymax_type=fixed), not allowed otherwise.
        type: float
    ymax_item_key:
        description:
            - Key of the item or item prototype that provides the maximum value of the Y axis.
            - Required if I(ymax_type=item), not allowed otherwise.
        type: str
    discover:
        description:
            - Whether to create graphs from the graph prototype.
            - This is the only option that can be changed on a graph prototype inherited from a template.
        type: bool

notes:
    - Options that are not set are left unchanged on existing graph prototypes.

extends_documentation_fragment:
    - community.zabbix.zabbix
'''

EXAMPLES = r'''
# If you want to use Username and Password to be authenticated by Zabbix Server
- name: Set credentials to access Zabbix Server API
  ansible.builtin.set_fact:
    ansible_user: Admin
    ansible_httpapi_pass: zabbix

# If you want to use API token to be authenticated by Zabbix Server
# https://www.zabbix.com/documentation/current/en/manual/web_interface/frontend_sections/administration/general#api-tokens
- name: Set API token
  ansible.builtin.set_fact:
    ansible_zabbix_auth_key: 8ec0d52432c15c91fcafe9888500cf9a607f44091ab554dbee860f6b44fac895

- name: Create graph prototype on a template
  # set task level variables as we change ansible_connection plugin here
  vars:
    ansible_network_os: community.zabbix.zabbix
    ansible_connection: httpapi
    ansible_httpapi_port: 443
    ansible_httpapi_use_ssl: true
    ansible_httpapi_validate_certs: false
    ansible_zabbix_url_path: "zabbixeu"  # If Zabbix WebUI runs on non-default (zabbix) path ,e.g. http://<FQDN>/zabbixeu
    ansible_host: zabbix-example-fqdn.org
  community.zabbix.zabbix_graphprototype:
    name: "{% raw %}Disk space usage {#FSNAME}{% endraw %}"
    discoveryrule_name: Mounted filesystem discovery
    template_name: example_template
    ymin_type: fixed
    ymin_value: 0
    ymax_type: item
    ymax_item_key: "{% raw %}vfs.fs.size[{#FSNAME},total]{% endraw %}"
    graph_items:
      - item_key: "{% raw %}vfs.fs.size[{#FSNAME},total]{% endraw %}"
        color: "3333FF"
      - item_key: "{% raw %}vfs.fs.size[{#FSNAME},used]{% endraw %}"
        color: "00AA00"
        draw_type: filled_region
        calc_fnc: max
    state: present

- name: Create graph prototype on a host with an item of another host
  # set task level variables as we change ansible_connection plugin here
  vars:
    ansible_network_os: community.zabbix.zabbix
    ansible_connection: httpapi
    ansible_httpapi_port: 443
    ansible_httpapi_use_ssl: true
    ansible_httpapi_validate_certs: false
    ansible_zabbix_url_path: "zabbixeu"  # If Zabbix WebUI runs on non-default (zabbix) path ,e.g. http://<FQDN>/zabbixeu
    ansible_host: zabbix-example-fqdn.org
  community.zabbix.zabbix_graphprototype:
    name: "{% raw %}Traffic on {#IFNAME} and uplink{% endraw %}"
    host_name: example_host
    graph_items:
      - item_key: "{% raw %}net.if.in[{#IFNAME}]{% endraw %}"
        color: "00AA00"
      - item_key: net.if.in[uplink]
        host_name: example_router
        color: "3333FF"
    state: present

- name: Change the size of a graph prototype
  # set task level variables as we change ansible_connection plugin here
  vars:
    ansible_network_os: community.zabbix.zabbix
    ansible_connection: httpapi
    ansible_httpapi_port: 443
    ansible_httpapi_use_ssl: true
    ansible_httpapi_validate_certs: false
    ansible_zabbix_url_path: "zabbixeu"  # If Zabbix WebUI runs on non-default (zabbix) path ,e.g. http://<FQDN>/zabbixeu
    ansible_host: zabbix-example-fqdn.org
  community.zabbix.zabbix_graphprototype:
    name: "{% raw %}Disk space usage {#FSNAME}{% endraw %}"
    discoveryrule_name: Mounted filesystem discovery
    template_name: example_template
    width: 1100
    height: 400
    state: present

- name: Rename a graph prototype
  # set task level variables as we change ansible_connection plugin here
  vars:
    ansible_network_os: community.zabbix.zabbix
    ansible_connection: httpapi
    ansible_httpapi_port: 443
    ansible_httpapi_use_ssl: true
    ansible_httpapi_validate_certs: false
    ansible_zabbix_url_path: "zabbixeu"  # If Zabbix WebUI runs on non-default (zabbix) path ,e.g. http://<FQDN>/zabbixeu
    ansible_host: zabbix-example-fqdn.org
  community.zabbix.zabbix_graphprototype:
    name: "{% raw %}Disk space usage {#FSNAME}{% endraw %}"
    new_name: "{% raw %}{#FSNAME}: Disk space usage{% endraw %}"
    discoveryrule_name: Mounted filesystem discovery
    template_name: example_template
    state: present

- name: Delete a graph prototype
  # set task level variables as we change ansible_connection plugin here
  vars:
    ansible_network_os: community.zabbix.zabbix
    ansible_connection: httpapi
    ansible_httpapi_port: 443
    ansible_httpapi_use_ssl: true
    ansible_httpapi_validate_certs: false
    ansible_zabbix_url_path: "zabbixeu"  # If Zabbix WebUI runs on non-default (zabbix) path ,e.g. http://<FQDN>/zabbixeu
    ansible_host: zabbix-example-fqdn.org
  community.zabbix.zabbix_graphprototype:
    name: "{% raw %}Disk space usage {#FSNAME}{% endraw %}"
    discoveryrule_name: Mounted filesystem discovery
    host_name: example_host
    state: absent
'''

RETURN = r'''
result:
    description: Response of the Zabbix API, containing the IDs of the created, updated or deleted graph prototypes.
    returned: changed, except in check mode
    type: dict
    sample: { "graphids": [ "652" ] }
'''


import re

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.community.zabbix.plugins.module_utils.base import ZabbixBase
import ansible_collections.community.zabbix.plugins.module_utils.helpers as zabbix_utils


class GraphPrototype(ZabbixBase):

    GRAPH_TYPES = {'normal': 0, 'stacked': 1, 'pie': 2, 'exploded': 3}
    AXIS_TYPES = {'calculated': 0, 'fixed': 1, 'item': 2}
    CALC_FNCS = {'min': 1, 'avg': 2, 'max': 4, 'all': 7, 'last': 9}
    DRAW_TYPES = {'line': 0, 'filled_region': 1, 'bold_line': 2, 'dot': 3, 'dashed_line': 4, 'gradient_line': 5}
    ITEM_TYPES = {'simple': 0, 'graph_sum': 2}
    AXIS_SIDES = {'left': 0, 'right': 1}

    def get_hostid(self, host_name, template_name):
        """Return the ID of the host or template, None if it does not exist"""
        if host_name is not None:
            hosts = self._zapi.host.get({'output': ['hostid'], 'filter': {'host': host_name}})
            return hosts[0]['hostid'] if hosts else None
        templates = self._zapi.template.get({'output': ['templateid'], 'filter': {'host': template_name}})
        return templates[0]['templateid'] if templates else None

    def get_ruleid(self, name, hostid):
        """Return the ID of the discovery rule, None if it does not exist"""
        rules = self._zapi.discoveryrule.get({'output': ['itemid'], 'hostids': hostid, 'filter': {'name': name}})
        if len(rules) > 1:
            self._module.fail_json(msg="Discovery rule name '%s' is not unique" % name)
        return rules[0]['itemid'] if rules else None

    def get_graphprototype(self, name, hostid, ruleid):
        """Return the graph prototype including its graph items, None if it does not exist"""
        query = {
            'output': 'extend',
            'selectGraphItems': 'extend',
            'selectDiscoveryRule': ['itemid'],
            'hostids': hostid,
            'filter': {'name': name}
        }
        if ruleid:
            query['discoveryids'] = ruleid
        graphs = self._zapi.graphprototype.get(query)
        if len(graphs) > 1:
            self._module.fail_json(msg="Graph prototype '%s' exists in more than one discovery rule, discoveryrule_name is required" % name)
        return graphs[0] if graphs else None

    def get_source_template(self, graph):
        """Return the name of the template an inherited graph prototype is defined in, None if it is not accessible"""
        template = None
        # Templates can be nested, follow the graph prototype up to the one that is not inherited
        while graph['templateid'] != '0':
            parents = self._zapi.graphprototype.get({
                'output': ['templateid'],
                'selectTemplates': ['host'],
                'graphids': graph['templateid']
            })
            if not parents:
                return None
            graph = parents[0]
            template = graph['templates'][0]['host']
        return template

    def fail_inherited(self, graph, hint):
        template = self.get_source_template(graph)
        source = "template '%s'" % template if template else "a template the API user has no access to"
        self._module.fail_json(msg="Graph prototype '%s' is inherited from %s. %s" % (graph['name'], source, hint))

    def get_itemid(self, field, value, hostid, ruleid, other_host_name=None):
        """Return the ID of the item with the given key or name

        Item prototypes are only considered on the host or template of the graph prototype.
        """
        if other_host_name is not None:
            hostid = self.get_hostid(other_host_name, None)
            if hostid is None:
                self._module.fail_json(msg="Host '%s' not found" % other_host_name)
        query = {'output': ['itemid'], 'hostids': hostid, 'filter': {field: value}}
        items = self._zapi.item.get(dict(query, webitems=True))
        if other_host_name is None:
            if ruleid:
                query['discoveryids'] = ruleid
            items += self._zapi.itemprototype.get(query)
        label = {'key_': 'key', 'name': 'name'}[field]
        if not items:
            if other_host_name is not None:
                where = "item with the %s '%s' found on host '%s'" % (label, value, other_host_name)
            elif ruleid:
                where = "item with the %s '%s' found, neither on the host or template nor as item prototype in the discovery rule" % (label, value)
            else:
                where = "item or item prototype with the %s '%s' found" % (label, value)
            self._module.fail_json(msg="No " + where)
        if len(items) > 1:
            self._module.fail_json(msg="More than one item or item prototype with the %s '%s' found, use the item key instead" % (label, value))
        return items[0]['itemid']

    def build_graph_items(self, params, hostid, ruleid):
        gitems = []
        for position, graph_item in enumerate(params['graph_items']):
            color = graph_item['color'].upper()
            if not re.match(r'^[0-9A-F]{6}$', color):
                self._module.fail_json(
                    msg="Invalid color '%s', expected six hexadecimal digits. Color codes have to be quoted in YAML." % graph_item['color'])
            other_host_name = graph_item['host_name']
            if other_host_name == params['host_name']:
                other_host_name = None
            if graph_item['item_key'] is not None:
                itemid = self.get_itemid('key_', graph_item['item_key'], hostid, ruleid, other_host_name)
            else:
                itemid = self.get_itemid('name', graph_item['item_name'], hostid, ruleid, other_host_name)
            gitems.append({
                'itemid': itemid,
                'color': color,
                'calc_fnc': self.CALC_FNCS[graph_item['calc_fnc']],
                'drawtype': self.DRAW_TYPES[graph_item['draw_type']],
                'type': self.ITEM_TYPES[graph_item['type']],
                'yaxisside': self.AXIS_SIDES[graph_item['yaxis_side']],
                'sortorder': position
            })
        return gitems

    def build_graph(self, params, hostid, ruleid):
        """Translate the module options that are set to properties of the graph prototype API object"""
        graph = {'name': params['new_name'] or params['name']}
        for option in ['width', 'height', 'percent_left', 'percent_right']:
            if params[option] is not None:
                graph[option] = params[option]
        for option in ['show_legend', 'show_work_period', 'show_triggers', 'show_3d']:
            if params[option] is not None:
                graph[option] = int(params[option])
        if params['discover'] is not None:
            # 0 - new graphs will be discovered, 1 - they will not
            graph['discover'] = int(not params['discover'])
        if params['graph_type'] is not None:
            graph['graphtype'] = self.GRAPH_TYPES[params['graph_type']]
        for axis in ['ymin', 'ymax']:
            axis_type = params[axis + '_type']
            if axis_type is None:
                continue
            graph[axis + '_type'] = self.AXIS_TYPES[axis_type]
            if axis_type == 'fixed':
                graph['yaxis' + axis[1:]] = params[axis + '_value']
            elif axis_type == 'item':
                graph[axis + '_itemid'] = self.get_itemid('key_', params[axis + '_item_key'], hostid, ruleid)
        if params['graph_items'] is not None:
            graph['gitems'] = self.build_graph_items(params, hostid, ruleid)
        return graph

    @staticmethod
    def graph_items_differ(gitems, existing_gitems):
        # The absolute sortorder is irrelevant, only the resulting order counts
        existing_gitems = sorted(existing_gitems, key=lambda gitem: int(gitem['sortorder']))
        if len(gitems) != len(existing_gitems):
            return True
        for gitem, existing in zip(gitems, existing_gitems):
            for key, value in gitem.items():
                if key != 'sortorder' and str(value) != str(existing[key]).upper():
                    return True
        return False

    def get_changes(self, graph, existing):
        """Return the properties of graph that differ from the existing graph prototype"""
        changes = {}
        for key, value in graph.items():
            # The API returns all values as strings
            if key == 'gitems':
                differs = self.graph_items_differ(value, existing['gitems'])
            elif isinstance(value, str):
                differs = value != existing[key]
            else:
                differs = value != float(existing[key])
            if differs:
                changes[key] = value
        return changes


def main():
    argument_spec = zabbix_utils.zabbix_common_argument_spec()
    argument_spec.update(dict(
        state=dict(type='str', default='present', choices=['present', 'absent']),
        name=dict(type='str', required=True),
        new_name=dict(type='str'),
        discoveryrule_name=dict(type='str'),
        host_name=dict(type='str'),
        template_name=dict(type='str'),
        graph_items=dict(
            type='list',
            elements='dict',
            options=dict(
                item_key=dict(type='str', no_log=False),
                item_name=dict(type='str'),
                host_name=dict(type='str'),
                color=dict(type='str', required=True),
                calc_fnc=dict(type='str', default='avg', choices=['min', 'avg', 'max', 'all', 'last']),
                draw_type=dict(
                    type='str',
                    default='line',
                    choices=['line', 'filled_region', 'bold_line', 'dot', 'dashed_line', 'gradient_line']
                ),
                type=dict(type='str', default='simple', choices=['simple', 'graph_sum']),
                yaxis_side=dict(type='str', default='left', choices=['left', 'right']),
            ),
            required_one_of=[['item_key', 'item_name']],
            mutually_exclusive=[['item_key', 'item_name']],
        ),
        width=dict(type='int'),
        height=dict(type='int'),
        graph_type=dict(type='str', choices=['normal', 'stacked', 'pie', 'exploded']),
        show_legend=dict(type='bool'),
        show_work_period=dict(type='bool'),
        show_triggers=dict(type='bool'),
        show_3d=dict(type='bool'),
        percent_left=dict(type='float'),
        percent_right=dict(type='float'),
        ymin_type=dict(type='str', choices=['calculated', 'fixed', 'item']),
        ymin_value=dict(type='float'),
        ymin_item_key=dict(type='str', no_log=False),
        ymax_type=dict(type='str', choices=['calculated', 'fixed', 'item']),
        ymax_value=dict(type='float'),
        ymax_item_key=dict(type='str', no_log=False),
        discover=dict(type='bool'),
    ))
    module = AnsibleModule(
        argument_spec=argument_spec,
        required_one_of=[['host_name', 'template_name']],
        mutually_exclusive=[['host_name', 'template_name']],
        required_if=[
            ['ymin_type', 'fixed', ['ymin_value']],
            ['ymin_type', 'item', ['ymin_item_key']],
            ['ymax_type', 'fixed', ['ymax_value']],
            ['ymax_type', 'item', ['ymax_item_key']],
        ],
        supports_check_mode=True
    )
    params = module.params
    name = params['name']
    new_name = params['new_name']

    for axis in ['ymin', 'ymax']:
        for option, axis_type in [(axis + '_value', 'fixed'), (axis + '_item_key', 'item')]:
            if params[option] is not None and params[axis + '_type'] != axis_type:
                module.fail_json(msg="%s can only be used if %s_type is %s" % (option, axis, axis_type))

    if params['template_name'] and any(graph_item['host_name'] for graph_item in params['graph_items'] or []):
        module.fail_json(msg="Graph prototypes on templates cannot contain items of hosts, host_name is not allowed in graph_items")

    graphprototype = GraphPrototype(module)

    rule_name = params['discoveryrule_name']
    hostid = graphprototype.get_hostid(params['host_name'], params['template_name'])
    ruleid = graphprototype.get_ruleid(rule_name, hostid) if hostid and rule_name else None
    rule_missing = rule_name is not None and ruleid is None

    if params['state'] == 'absent':
        if hostid is None or rule_missing:
            module.exit_json(changed=False)
        existing = graphprototype.get_graphprototype(name, hostid, ruleid)
        if existing is None:
            module.exit_json(changed=False)
        if existing['templateid'] != '0':
            graphprototype.fail_inherited(existing, "It can only be deleted there.")
        if module.check_mode:
            module.exit_json(changed=True)
        module.exit_json(changed=True, result=graphprototype._zapi.graphprototype.delete([existing['graphid']]))

    if hostid is None:
        module.fail_json(msg="Host or template '%s' not found" % (params['host_name'] or params['template_name']))
    if rule_missing:
        module.fail_json(msg="Discovery rule '%s' not found" % rule_name)

    existing = graphprototype.get_graphprototype(name, hostid, ruleid)
    if new_name and new_name != name:
        renamed = graphprototype.get_graphprototype(new_name, hostid, ruleid)
        if existing and renamed:
            msg = "Cannot rename graph prototype '%s', '%s' already exists" % (name, new_name)
            if rule_name is None:
                msg += ". Set discoveryrule_name if it belongs to another discovery rule"
            module.fail_json(msg=msg)
        existing = existing or renamed
        if existing is None:
            module.fail_json(msg="Cannot rename graph prototype '%s', it does not exist" % name)
    # Without discoveryrule_name, do not move an existing graph prototype to another discovery rule
    if existing and existing['discoveryRule']:
        ruleid = existing['discoveryRule']['itemid']

    if existing is None and not params['graph_items']:
        module.fail_json(msg="graph_items is required to create graph prototype '%s'" % name)

    graph = graphprototype.build_graph(params, hostid, ruleid)

    if existing is None:
        graph.setdefault('width', 900)
        graph.setdefault('height', 200)
        if module.check_mode:
            module.exit_json(changed=True)
        module.exit_json(changed=True, result=graphprototype._zapi.graphprototype.create(graph))

    changes = graphprototype.get_changes(graph, existing)
    if not changes:
        module.exit_json(changed=False)
    # The API silently ignores everything but discover for inherited graph prototypes
    if existing['templateid'] != '0' and set(changes) != set(['discover']):
        graphprototype.fail_inherited(existing, "Only discover can be changed here. Differing properties: %s" % ', '.join(sorted(changes)))
    if module.check_mode:
        module.exit_json(changed=True)
    changes['graphid'] = existing['graphid']
    module.exit_json(changed=True, result=graphprototype._zapi.graphprototype.update(changes))


if __name__ == '__main__':
    main()
