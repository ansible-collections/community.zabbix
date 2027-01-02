# community.zabbix.zabbix_proxy role

![Zabbix Proxy](https://github.com/ansible-collections/community.zabbix/workflows/community.zabbix.zabbix_proxy/badge.svg)

**Table of Contents**

- [Overview](#overview)
  * [Operating systems](#operating-systems)
  * [Zabbix Versions](#zabbix-versions)
- [Role Variables](#role-variables)
  * [Main variables](#main-variables)
    + [Overall Zabbix](#overall-zabbix)
    + [SElinux](#selinux)
    + [Zabbix Proxy](#zabbix-proxy)
    + [Database specific](#database-specific)
    + [TLS Specific configuration](#tls-specific-configuration)
  * [proxy](#proxy)
  * [Database](#database)
    + [MySQL](#mysql)
      - [Local Setup](#local-setup)
      - [Separate Setup](#separate-setup)
    + [PostgreSQL](#postgresql)
      - [Local Setup](#local-setup-1)
      - [Separate Setup](#separate-setup-1)
    + [SQLite3](#sqlite3)
  * [Zabbix API variables](#zabbix-api-variables)
- [Example Playbook](#example-playbook)
- [Molecule](#molecule)
- [License](#license)
- [Author Information](#author-information)

# Overview

## Operating systems

This role will work on the following operating systems:

 * Red Hat
 * Debian
 * Ubuntu

So, you'll need one of those operating systems.. :-)
Please send Pull Requests or suggestions when you want to use this role for other Operating systems.

# Requirements
## Ansible 2.10 and higher

With the release of Ansible 2.10, modules have been moved into collections.  With the exception of ansible.builtin modules, this means additonal collections must be installed in order to use modules such as seboolean (now ansible.posix.seboolean).  The following collection is now required: `ansible.posix`.  Installing the collection:

```sh
ansible-galaxy collection install ansible.posix
```

If you are willing to create proxy in Zabbix via API as a part of this role execution then you need to install `ansible.netcommon` collection too:

```
ansible-galaxy collection install ansible.netcommon
```

### MySQL

When you are a MySQL user and using Ansible 2.10 or newer, then there is a dependency on the collection named `community.mysql`. This collections are needed as the `mysql_` modules are now part of collections and not standard in Ansible anymmore. Installing the collection:

```sh
ansible-galaxy collection install community.mysql
```

### PostgreSQL

When you are a PostgreSQL user and using Ansible 2.10 or newer, then there is a dependency on the collection named `community.postgresql`. This collections are needed as the `postgresql_` modules are now part of collections and not standard in Ansible anymmore. Installing the collection:

```sh
ansible-galaxy collection install community.postgresql
```

## Zabbix Versions

See the following list of supported Operating systems with the Zabbix releases.

| Zabbix                | 8.0 | 7.4 | 7.2 | 7.0 | 6.0 |
|-----------------------|-----|-----|-----|-----|-----|
| Red Hat Fam 10        |  V  |  V  |     |  V  |     |
| Red Hat Fam 9         |  V  |  V  |  V  |  V  |  V  |
| Red Hat Fam 8         |  V  |  V  |  V  |  V  |  V  |
| Ubuntu 26.04 resolute |  V  |  V  |     |  V  |     |
| Ubuntu 24.04 noble    |  V  |  V  |  V  |  V  |  V  |
| Ubuntu 22.04 jammy    |  V  |  V  |  V  |  V  |  V  |
| Debian 13 trixie      |  V  |  V  |     |  V  |  V  |
| Debian 12 bookworm    |  V  |  V  |  V  |  V  |  V  |
| Debian 11 bullseye    |  V  |  V  |  V  |  V  |  V  |
| Suse Fam 15           |  V  |  V  |  V  |  V  |  V  |

You can bypass this matrix by setting `zabbix_proxy_version_check: false`. The former `enable_version_check` variable is still honoured but deprecated, and will be removed in community.zabbix 5.0.0.

# Role Variables

## Main variables

The following is an overview of all available configuration default for this role.

### Zabbix Proxy

* `zabbix_proxy_version`:  Optional. The latest available major.minor version of Zabbix will be installed on the host(s). If you want to use an older version, please specify this in the major.minor format. Example: `zabbix_proxy_version: 6.0`.
* `zabbix_proxy_version_minor`: When you want to specify a minor version to be installed. RedHat only. Default set to: `*` (latest available)
* `zabbix_proxy_ip`: The IP address of the host. When not provided, it will be determined via the `ansible_default_ipv4` fact, with a fallback to the first available IP address.
* `zabbix_proxy_server`: The ip or dns name for the zabbix-server machine.
* `zabbix_proxy_install_database_client`: Default: `True`. False does not install database client.
* `zabbix_proxy_manage_service`: Default: `True`. When you run multiple Zabbix proxies in a High Available cluster setup (e.g. pacemaker), you don't want Ansible to manage the zabbix-proxy service, because Pacemaker is in control of zabbix-proxy service.
* `zabbix_proxy_conf_dir`: Default: `/etc/zabbix`. The absolute path for general Zabbix configuration files.
* `zabbix_proxy_conf_file`: Default: `/etc/zabbix/zabbix_proxy.conf`. The absolute path for the Zabbix proxy configuration file.
* `zabbix_proxy_conf_mode`: Default: `0640`. The "mode" for the Zabbix proxy configuration file.
* `zabbix_proxy_include_mode`: Default: `0755`. The "mode" for the directory configured with `zabbix_proxy_include_dir`.
* `zabbix_manage_repo`: Have the collection install and configure the Zabbix repo Default `true`.

### Database specific

* `zabbix_proxy_dbhost_run_install`: Default: `True`. When set to `True`, sql files will be executed on the host running the database.
* `zabbix_proxy_database`: Default: `mysql`. The type of database used. Can be: `mysql`, `pgsql` or `sqlite3`
* `zabbix_proxy_dbuser`: Default: zabbix_proxy. The database username which is used by the Zabbix Proxy. Will be ignored when `sqlite3` is used as database.
* `zabbix_proxy_dbpassword`: Default: zabbix_proxy. The database user password which is used by the Zabbix Proxy. Will be ignored when `sqlite3` is used as database.
* `zabbix_proxy_dbpassword_hash_method`: Default: `md5`. Allow switching postgresql user password creation to `scram-sha-256`, when anything other than `md5` is used then ansible won't hash the password with `md5`.
* `zabbix_proxy_dbhost`: Default: localhost. The hostname on which the database is running. Will be ignored when `sqlite3` is used as database.
* `zabbix_proxy_dbport`: The database port which is used by the Zabbix Proxy. Will be ignored when `sqlite3` is used as database.
* `zabbix_proxy_real_dbhost`: The hostname of the dbhost that is running behind a loadbalancer/VIP (loadbalancers doesn't accept ssh connections) Will be ignored when `sqlite3` is used as database.
* `zabbix_proxy_dbname`: Default: zabbix_proxy. The database name which is used by the Zabbix Proxy.
* `zabbix_proxy_database_creation`: Default: `True`. When you don't want to create the database including user, you can set it to False.
* `zabbix_proxy_install_database_client`: Default: `True`. False does not install database client. Default true
* `zabbix_proxy_database_sqlload`:True / False. When you don't want to load the sql files into the database, you can set it to False.
* `zabbix_proxy_dbencoding`: Default: `utf8`. The encoding for the MySQL database.
* `zabbix_proxy_dbcollation`: Default: `utf8_bin`. The collation for the MySQL database.zabbix_proxy_
* `zabbix_proxy_mysql_auth_plugin`: Default: `empty`, means selected automatically. Allows manually selecting MySQL authentication plugin (`mysql_native_password`, `caching_sha2_password`, `sha256_password`)
* `zabbix_proxy_mysql_auth_salt`: Default: Generated by `ansible.builtin.password`.  Required for idempotency when creating a MySQL user using `caching_sha2_password` or `sha256_password` authentication plugins. Has to be exactly 20 characters

### TLS Specific configuration

The role can write the TLS files, or use files that are already on the host.

* `zabbix_proxy_tlsca`, `zabbix_proxy_tlscrl`, `zabbix_proxy_tlscert`, `zabbix_proxy_tlskey`: (Optional) The contents of the CA certificate, certificate revocation list, certificate and private key. The role writes each one that is set to the matching `zabbix_proxy_tls*file`, readable only by `zabbix_proxy_user`.
* `zabbix_proxy_tlscafile`, `zabbix_proxy_tlscrlfile`, `zabbix_proxy_tlscertfile`, `zabbix_proxy_tlskeyfile`: The path of each file on the host. Default: `zabbix_proxy.ca`, `zabbix_proxy.crl`, `zabbix_proxy.crt` and `zabbix_proxy.key` in `/var/lib/zabbix/enc` when the contents are set, otherwise empty.
* `zabbix_proxy_tlspsk`: (Optional) The pre-shared key, as hexadecimal digits. The role writes it to `zabbix_proxy_tlspskfile`, readable only by `zabbix_proxy_user`. Set `zabbix_proxy_tlspskidentity` as well.
* `zabbix_proxy_tlspskfile`: The path of the pre-shared key file on the host. Default: `/var/lib/zabbix/enc/zabbix_proxy.psk` when `zabbix_proxy_tlspsk` is set, otherwise empty.

Example, with files from the controller:

```yaml
zabbix_proxy_tlsca: "{{ lookup('file', 'ca.crt') }}"
zabbix_proxy_tlscert: "{{ lookup('file', 'zabbix-proxy.crt') }}"
zabbix_proxy_tlskey: "{{ lookup('file', 'zabbix-proxy.key') }}"
zabbix_proxy_tlspsk: "{{ lookup('password', 'psk/' ~ inventory_hostname ~ '.psk chars=hexdigits length=64') }}"
```

### Yum/APT
* `zabbix_repo_yum`: A list with Yum repository configuration.
* `zabbix_repo_yum_schema`: Default: `https`. Option to change the web schema for the yum repository(http/https)
* `zabbix_proxy_disable_repo`: A list of repos to disable during install.  Default `epel`.
* `zabbix_proxy_package_state`: Default: `present`. Can be overridden to `latest` to update packages
* `zabbix_repo_deb_url`: The URL to the Zabbix repository.  Default `http://repo.zabbix.com/zabbix/{{ zabbix_proxy_version }}/{{ ansible_distribution.lower() }}`
* `zabbix_repo_deb_component`: The repository component for Debian installs. Default `main`.
* `zabbix_repo_deb_gpg_key_url`: The URL to download the Zabbix GPG key from. Default `http://repo.zabbix.com/zabbix-official-repo.key`.
* `zabbix_repo_deb_include_deb_src`: True, if deb-src should be included in the zabbix.sources entry. Default `true`.

### SElinux

Selinux changes will be installed based on the status of selinux running on the target system.

* `selinux_allow_zabbix_can_network`: Default: `True`.

## Proxy

When the target host does not have access to the internet, but you do have a proxy available then the following properties needs to be set to download the packages via the proxy:

* `zabbix_http_proxy`
* `zabbix_https_proxy`

## Database

With Zabbix Proxy you can make use of 2 different databases:

* MySQL
* PostgreSQL
* SQLite3

In the following paragraphs we dive into both setups.

### MySQL

To make the Zabbix Proxy work with a `MySQL` database, there are 2 types on setup:

1. Local setup, `MySQL` running on same host as the Zabbix Proxy;
2. Separate setup, `MySQL` running on a different host than the Zabbix Proxy.

#### Local Setup

We need to have the following dependencies met:

1. Find an (Ansible) role that will install a `MySQL` instance on the host. Example: `geerlingguy.mysql` can be used, but also others can be used. Please make sure that before installing the Zabbix Proxy, you have a fully functional `MySQL` instance running.
2. We need to set some variables, either as input for the playbook or set them into the `group_vars` or `host_vars` (Your preference choice). We need to set the following properties:

```yaml
zabbix_proxy_database: mysql
zabbix_proxy_dbport: 3306
zabbix_proxy_dbpassword: <SOME_SECRET_STRING>
```

Please generate a value for the `zabbix_proxy_dbpassword` property (Maybe use `ansible-vault` for this). The zabbix-proxy role will create an database and username (With the provided value for the password) in `MySQL`.

3. Execute the role by running the Ansible playbook that calls this role. At the end of this run, the Zabbix Proxy with `MySQL` will be running.

#### Separate Setup

We need to have the following dependencies met:

1. We need to either have a `MySQL` instance running somewhere in the environment. If this is the case, we need to have a username/password combination that is allowed to create a database and an user account. If there isn't one, please make sure there is one.
2. We need to set some variables, either as input for the playbook or set them into the `group_vars` or `host_vars` (Your preference choice). We need to set the following properties:

```yaml
zabbix_proxy_database: mysql
zabbix_proxy_dbport: 3306
zabbix_proxy_dbhost: mysql-host
zabbix_proxy_dbhost_run_install: false
zabbix_proxy_dbpassword: <SOME_SECRET_STRING>
zabbix_proxy_privileged_host: '%'
zabbix_proxy_mysql_login_host: mysql-host
zabbix_proxy_mysql_login_user: root
zabbix_proxy_mysql_login_password: changeme
zabbix_proxy_mysql_login_port: 3306
```

Please generate a value for the `zabbix_proxy_dbpassword` property (Maybe use `ansible-vault` for this). The zabbix-proxy role will create an database and username (With the provided value for the password) in `MySQL`.

The `zabbix_proxy_privileged_host` can be set to the hostname/ip of the host running Zabbix Proxy for security related purposes. Also make sure that `zabbix_proxy_mysql_login_password` is set to the correct password for the user provided with `zabbix_proxy_mysql_login_host` to create a database and user in the `MySQL` instance.

3. Execute the role by running the Ansible playbook that calls this role. At the end of this run, the Zabbix Proxy with `MySQL` on a different host will be running.

### PostgreSQL

To make the Zabbix Proxy work with a `PgSQL` database, there are 2 types on setup:

1. Local setup, `PgSQL` running on same host as the Zabbix Proxy;
2. Separate setup, `PgSQL` running on a different host than the Zabbix Proxy.

#### Local Setup

We need to have the following dependencies met:

1. Find an (Ansible) role that will install a `PgSQL` instance on the host. Example: `geerlingguy.postgresql` can be used, but also others can be used. Please make sure that before installing the Zabbix Proxy, you have a fully functional `PgSQL` instance running.
2. We need to set some variables, either as input for the playbook or set them into the `group_vars` or `host_vars` (Your preference choice). We need to set the following properties:

```yaml
zabbix_proxy_database: pgsql
zabbix_proxy_dbport: 5432
zabbix_proxy_dbpassword: <SOME_SECRET_STRING>
```

Please generate a value for the `zabbix_proxy_dbpassword` property (Maybe use `ansible-vault` for this). The zabbix-proxy role will create an database and username (With the provided value for the password) in `PgSQL`.
3. Execute the role by running the Ansible playbook that calls this role. At the end of this run, the Zabbix Proxy with `PgSQL` will be running.

#### Separate Setup

We need to have the following dependencies met:

1. We need to either have a `PgSQL` instance running somewhere in the environment. If this is the case, we need to have a username/password combination that is allowed to create a database and an user account. If there isn't one, please make sure there is one.
2. We need to set some variables, either as input for the playbook or set them into the `group_vars` or `host_vars` (Your preference choice). We need to set the following properties:

```yaml
zabbix_proxy_database: pgsql
zabbix_proxy_dbport: 5432
zabbix_proxy_dbhost: pgsql-host
zabbix_proxy_dbhost_run_install: false
zabbix_proxy_dbpassword: <SOME_SECRET_STRING>
zabbix_proxy_privileged_host: '%'
zabbix_proxy_pgsql_login_host: pgsql-host
zabbix_proxy_pgsql_login_user: postgres
zabbix_proxy_pgsql_login_password: changeme
zabbix_proxy_pgsql_login_port: 5432
```

Please generate a value for the `zabbix_proxy_dbpassword` property (Maybe use `ansible-vault` for this). The zabbix-proxy role will create an database and username (With the provided value for the password) in `PgSQL`.

The `zabbix_proxy_privileged_host` can be set to the hostname/ip of the host running Zabbix Proxy for security related purposes. Also make sure that `zabbix_proxy_mysql_login_password` is set to the correct password for the user provided with `zabbix_proxy_mysql_login_host` to create a database and user in the `PgSQL` instance.

3. Execute the role by running the Ansible playbook that calls this role. At the end of this run, the Zabbix Proxy with `PgSQL` on a different host will be running.zabbix_proxy_

### SQLite3

The SQLite3 can only be used on the same host as on which the Zabbix Proxy is running. If you want to use a seperate host for running the database for the proxy, please consider going for MySQL or PostGreSQL.

The following properties needs to be set when using `SQLite3` as the database:

```yaml
zabbix_proxy_database: sqlite3
zabbix_proxy_dbname: /path/to/sqlite3.db
```

NOTE: When using `zabbix_proxy_dbname: zabbix_proxy` (Which is default with this role), it will automatically be stored on `/var/lib/zabbix/zabbix_proxy.db`

## Zabbix API variables

These variables need to be overridden when you want to make use of the Zabbix API for automatically creating and or updating proxies, i.e. when `zabbix_api_create_proxy` is set to `True`.

* `zabbix_api_server_host`: The IP or hostname/FQDN of Zabbix server. Example: zabbix.example.com
* `zabbix_api_use_ssl`: Is SSL required to connect to the Zabbix API server?  Default: `false`
* `zabbix_api_server_port`: 80 if `zabbix_api_use_ssl` is `false` and 443 if `true` (Default) TCP port to use to connect to Zabbix server. Example: 8080
* `zabbix_api_login_user`: Username of user which has API access.
* `zabbix_api_login_pass`: Password for the user which has API access.
* `zabbix_api_http_user`: The http user to access zabbix url with Basic Auth (if your Zabbix is behind a proxy with HTTP Basic Auth).
* `zabbix_api_http_password`: The http password to access zabbix url with Basic Auth (if your Zabbix is behind a proxy with HTTP Basic Auth).
* `zabbix_api_validate_certs`: yes (Default) if we need to validate tls certificates of the API. Use `no` in case self-signed certificates are used.
* `zabbix_api_timeout`: timeout for API calls (default to 30 seconds)
* `ansible_zabbix_url_path`: URL path if Zabbix WebUI running on non-default (zabbix) path, e.g. if http://<FQDN>/zabbixeu then set to `zabbixeu`
* `zabbix_api_create_proxy`: When you want to enable the Zabbix API to create/delete the proxy. This has to be set to `True` if you want to make use of `zabbix_proxy_state`. Default: `False`
* `zabbix_proxy_name`: name of the Zabbix proxy as it is seen by Zabbix server
* `zabbix_proxy_state`: present (Default) if the proxy needs to be created or absent if you want to delete it. This only works when `zabbix_api_create_proxy` is set to `True`.
* `zabbix_proxy_status`: active (Default) if the proxy needs to be active or passive.
* `zabbix_proxy_api_tls_connect`: How the server connects to a passive proxy: `unencrypted`, `psk` or `cert`. Default: the first value in `zabbix_proxy_tlsaccept`. Not used for an active proxy, where it must be `unencrypted` (Default).
* `zabbix_proxy_api_tls_accept`: What the server accepts from an active proxy: `unencrypted`, `psk` or `cert`. Default: `{{ zabbix_proxy_tlsconnect }}`. Not used for a passive proxy, where it must be `unencrypted` (Default).
* `zabbix_proxy_api_tls_issuer`: The issuer the server requires in the proxy's certificate. Empty (Default) allows any.
* `zabbix_proxy_api_tls_subject`: The subject the server requires in the proxy's certificate. Empty (Default) allows any.
* `zabbix_api_create_proxy_group`: When you want to enable the Zabbix API to create/delete the proxy group. This has to be set to `True` if you want to make use of `zabbix_proxy_group_state`. Is using the same API connectivity options as `zabbix_api_create_proxy`. Default: `False`. Version 7.0 or Greater.
* `zabbix_proxy_group_name`: Name of the Zabbix proxy group as it is seen by Zabbix server. Version 7.0 or Greater.
* `zabbix_proxy_group_state`: Present (Default) if the proxy group needs to be created or absent if you want to delete it. This only works when `zabbix_api_create_proxy_group` is set to `True`. The Zabbix proxy this variable is used together with, will be automatically assigned to that `zabbix_proxy_group_name` proxy group. Version 7.0 or Greater.
* `zabbix_proxy_group_description`: Zabbix proxy group description. Default `omit`. Version 7.0 or Greater.
* `zabbix_proxy_group_failover_delay`: Failover period for each proxy in the group to have online/offline state. Default `1m`. Version 7.0 or Greater.
* `zabbix_proxy_group_min_online`: Minimum number of online proxies required for the group to be online. Possible values range: 1-1000. Default `1`. Version 7.0 or Greater.

## Configuration Variables

The following table lists all variables that are exposed to modify the configuration of the zabbix_proxy.conf file.  Specific details of each variable can be found in the Zabbix documentation.

| Zabbix Name                  | Variable Name                             | Default Value                           | Notes |
|------------------------------|-------------------------------------------|-----------------------------------------|-------|
| ProxyMode                    | zabbix_proxy_proxymode                    | 0 (Active)                              | `0/1` |
| Server                       | zabbix_proxy_server                       | 127.0.0.1                               |       |
| Hostname                     | zabbix_proxy_hostname                     | `{{ inventory_hostname }}`              |       |
| HostnameItem                 | zabbix_proxy_hostnameitem                 |                                         |       |
| ListenIP                     | zabbix_proxy_listenip                     | 0.0.0.0                                 |       |
| ListenPort                   | zabbix_proxy_listenport                   | 10051                                   |       |
| SourceIP                     | zabbix_proxy_sourceip                     |                                         |       |
| LogType                      | zabbix_proxy_logtype                      | file                                    |       |
| LogFile                      | zabbix_proxy_logfile                      | /var/log/zabbix/zabbix_proxy.log        |       |
| LogFileSize                  | zabbix_proxy_logfilesize                  | 10                                      |       |
| DebugLevel                   | zabbix_proxy_debuglevel                   | 3                                       |       |
| EnableRemoteCommands         | zabbix_proxy_enableremotecommands         | `false`                                 | bool  |
| LogRemoteCommands            | zabbix_proxy_logremotecommands            | `false`                                 | bool  |
| PidFile                      | zabbix_proxy_pidfile                      | /var/run/zabbix/zabbix_proxy.pid        |       |
| SocketDir                    | zabbix_proxy_socketdir                    | /var/run/zabbix                         |       |
| DBHost                       | zabbix_proxy_dbhost                       | localhost                               |       |
| DBName                       | zabbix_proxy_dbname                       | zabbix_proxy                            |       |
| DBSchema                     | zabbix_proxy_dbschema                     | public                                  |       |
| DBUser                       | zabbix_proxy_dbuser                       | zabbix_proxy                            |       |
| DBPassword                   | zabbix_proxy_dbpassword                   | zabbix_proxy                            |       |
| DBSocket                     | zabbix_proxy_dbsocket                     |                                         | MySQL only |
| DBPort                       | zabbix_proxy_dbport                       | Varies by database                      | Not written when `zabbix_proxy_dbsocket` is set |
| AllowUnsupportedDBVersions   | zabbix_proxy_allowunsupporteddbversions   | `false`                                 | bool  |
| TelemetryProvider            | zabbix_proxy_telemetryprovider            | `{{ zabbix_server_telemetryprovider }}` | dict, v8.0+. Same format as [`zabbix_server_telemetryprovider`](ZABBIX_SERVER_ROLE.md#apm). Set to `{}` to use the global data source |
| ProxyLocalBuffer             | zabbix_proxy_proxylocalbuffer             | 0                                       |       |
| ProxyOfflineBuffer           | zabbix_proxy_proxyofflinebuffer           | 1                                       |       |
| HeartbeatFrequency           | zabbix_proxy_heartbeatfrequency           | 60 (deprecated)                         | v6.2- |
| ProxyBufferMode              | zabbix_proxy_proxybuffermode              | disk                                    | v7.0+ |
| ProxyMemoryBufferSize        | zabbix_proxy_proxymemorybuffersize        | 0                                       | v7.0+ |
| ProxyMemoryBufferAge         | zabbix_proxy_proxymemorybufferage         | 0                                       | v7.0+ |
| ConfigFrequency              | zabbix_proxy_configfrequency              | 3600                                    | deprecated |
| ProxyConfigFrequency         | zabbix_proxy_proxyconfigfrequency         | 10                                      | v6.4+ |
| DataSenderFrequency          | zabbix_proxy_datasenderfrequency          | 1                                       |       |
| StartPollers                 | zabbix_proxy_startpollers                 | 5                                       |       |
| StartInternalPollers         | zabbix_proxy_startinternalpollers         |                                         | v7.0.33+, v8.0.1+, not in v7.4 |
| StartAgentPollers            | zabbix_proxy_startagentpollers            | 1                                       | v7.0+ |
| StartHTTPAgentPollers        | zabbix_proxy_starthttpagentpollers        | 1                                       | v7.0+ |
| StartSNMPPollers             | zabbix_proxy_startsnmppollers             | 1                                       | v7.0+ |
| StartTelemetryQueryPollers   | zabbix_proxy_starttelemetryquerypollers   | 1                                       | v8.0+ |
| MaxConcurrentChecksPerPoller | zabbix_proxy_maxconcurrentchecksperpoller | 1000                                    | v7.0+ |
| StartIPMIPollers             | zabbix_proxy_startipmipollers             | 0                                       |       |
| StartPreprocessors           | zabbix_proxy_startpreprocessors           | 16                                      |       |
| StartPollersUnreachable      | zabbix_proxy_startpollersunreachable      | 1                                       |       |
| StartHistoryPollers          | zabbix_proxy_starthistorypollers          | 1 (deprecated)                          | v6.0- |
| StartTrappers                | zabbix_proxy_starttrappers                | 5                                       |       |
| StartPingers                 | zabbix_proxy_startpingers                 | 1                                       |       |
| StartDiscoverers             | zabbix_proxy_startdiscoverers             | 5                                       |       |
| StartHTTPPollers             | zabbix_proxy_starthttppollers             | 1                                       |       |
| JavaGateway                  | zabbix_proxy_javagateway                  |                                         |       |
| JavaGatewayPort              | zabbix_proxy_javagatewayport              | 10052                                   |       |
| StartJavaPollers             | zabbix_proxy_startjavapollers             | 0                                       |       |
| StartVMwareCollectors        | zabbix_proxy_startvmwarecollectors        | 0                                       |       |
| VMwareFrequency              | zabbix_proxy_vmwarefrequency              | 60                                      |       |
| VMwarePerfFrequency          | zabbix_proxy_vmwareperffrequency          | 60                                      |       |
| VMwareCacheSize              | zabbix_proxy_vmwarecachesize              | 8M                                      |       |
| VMwareTimeout                | zabbix_proxy_vmwaretimeout                | 10                                      |       |
| SNMPTrapperFile              | zabbix_proxy_snmptrapperfile              | /tmp/zabbix_traps.tmp                   |       |
| StartSNMPTrapper             | zabbix_proxy_startsnmptrapper             | 0                                       |       |
| HousekeepingFrequency        | zabbix_proxy_housekeepingfrequency        | 1                                       |       |
| CacheSize                    | zabbix_proxy_cachesize                    | 32M                                     |       |
| StartDBSyncers               | zabbix_proxy_startdbsyncers               | 4                                       |       |
| HistoryCacheSize             | zabbix_proxy_historycachesize             | 16M                                     |       |
| HistoryIndexCacheSize        | zabbix_proxy_historyindexcachesize        | 4M                                      |       |
| Timeout                      | zabbix_proxy_timeout                      | 3                                       |       |
| TrapperTimeout               | zabbix_proxy_trappertimeout               | 300                                     |       |
| UnreachablePeriod            | zabbix_proxy_unreachableperiod            | 45                                      |       |
| UnavailableDelay             | zabbix_proxy_unavailabledelay             | 60                                      |       |
| UnreachableDelay             | zabbix_proxy_unreachabledelay             | 15                                      |       |
| StartODBCPollers             | zabbix_proxy_startodbcpollers             | 1                                       |       |
| StartAPMCollector            | zabbix_proxy_startapmcollector            | 0                                       | v8.0+ |
| APMListenIP                  | zabbix_proxy_apmlistenip                  |                                         | v8.0+ |
| APMListenPort                | zabbix_proxy_apmlistenport                |                                         | v8.0+ |
| APMTLSCAFile                 | zabbix_proxy_apmtlscafile                 |                                         | v8.0+ |
| APMTLSCertFile               | zabbix_proxy_apmtlscertfile               |                                         | v8.0+ |
| APMTLSKeyFile                | zabbix_proxy_apmtlskeyfile                |                                         | v8.0+ |
| ExternalScripts              | zabbix_proxy_externalscripts              | /usr/lib/zabbix/externalscripts         |       |
| FpingLocation                | zabbix_proxy_fpinglocation                | OS Specific Value                       |       |
| Fping6Location               | zabbix_proxy_fping6location               | OS Specific Value                       |       |
| SSHKeyLocation               | zabbix_proxy_sshkeylocation               |                                         |       |
| LogSlowQueries               | zabbix_proxy_logslowqueries               | 0                                       |       |
| TmpDir                       | zabbix_proxy_tmpdir                       | /tmp                                    |       |
| AllowRoot                    | zabbix_proxy_allowroot                    | `false`                                 | bool  |
| User                         | zabbix_proxy_user                         | zabbix                                  |       |
| SSLCertLocation              | zabbix_proxy_sslcertlocation              |                                         |       |
| SSLKeyLocation               | zabbix_proxy_sslkeylocation               |                                         |       |
| SSLCALocation                | zabbix_proxy_sslcalocation                |                                         |       |
| LoadModulePath               | zabbix_proxy_loadmodulepath               | OS Specific Value                       |       |
| LoadModule                   | zabbix_proxy_loadmodules                  | `[]`                                    | list  |
| StatsAllowedIP               | zabbix_proxy_statsallowedip               | "127.0.0.1"                             |       |
| TLSConnect                   | zabbix_proxy_tlsconnect                   | unencrypted                             |       |
| TLSAccept                    | zabbix_proxy_tlsaccept                    | unencrypted                             | Comma-separated |
| TLSCAFile                    | zabbix_proxy_tlscafile                    |                                         | See [TLS](#tls-specific-configuration) |
| TLSCRLFile                   | zabbix_proxy_tlscrlfile                   |                                         | See [TLS](#tls-specific-configuration) |
| TLSServerCertIssuer          | zabbix_proxy_tlsservercertissuer          |                                         |       |
| TLSServerCertSubject         | zabbix_proxy_tlsservercertsubject         |                                         |       |
| TLSCertFile                  | zabbix_proxy_tlscertfile                  |                                         | See [TLS](#tls-specific-configuration) |
| TLSKeyFile                   | zabbix_proxy_tlskeyfile                   |                                         | See [TLS](#tls-specific-configuration) |
| TLSPSKIdentity               | zabbix_proxy_tlspskidentity               |                                         |       |
| TLSPSKFile                   | zabbix_proxy_tlspskfile                   |                                         | See [TLS](#tls-specific-configuration) |
| TLSListen                    | zabbix_proxy_tlslisten                    |                                         | v7.4+ |
| TLSCipherCert13              | zabbix_proxy_tlsciphercert13              |                                         |       |
| TLSCipherCert                | zabbix_proxy_tlsciphercert                |                                         |       |
| TLSCipherPSK13               | zabbix_proxy_tlscipherpsk13               |                                         |       |
| TLSCipherPSK                 | zabbix_proxy_tlscipherpsk                 |                                         |       |
| TLSCipherAll13               | zabbix_proxy_tlscipherall13               |                                         |       |
| TLSCipherAll                 | zabbix_proxy_tlscipherall                 |                                         |       |
| DBTLSConnect                 | zabbix_proxy_dbtlsconnect                 |                                         |       |
| DBTLSCAFile                  | zabbix_proxy_dbtlscafile                  |                                         |       |
| DBTLSCertFile                | zabbix_proxy_dbtlscertfile                |                                         |       |
| DBTLSKeyFile                 | zabbix_proxy_dbtlskeyfile                 |                                         |       |
| DBTLSCipher                  | zabbix_proxy_dbtlscipher                  |                                         |       |
| DBTLSCipher13                | zabbix_proxy_dbtlscipher13                |                                         |       |
| Vault                        | zabbix_proxy_vault                        |                                         | v6.2+ |
| VaultAppRoleID               | zabbix_proxy_vaultapproleid               |                                         | v8.0+ |
| VaultAppSecretID             | zabbix_proxy_vaultappsecretid             |                                         | v8.0+ |
| VaultToken                   | zabbix_proxy_vaulttoken                   |                                         |       |
| VaultURL                     | zabbix_proxy_vaulturl                     | https://127.0.0.1:8200                  |       |
| VaultPrefix                  | zabbix_proxy_vaultprefix                  |                                         | v7.0+ |
| VaultDBPath                  | zabbix_proxy_vaultdbpath                  |                                         |       |
| VaultTLSCertFile             | zabbix_proxy_vaulttlscertfile             |                                         | v6.2+ |
| VaultTLSKeyFile              | zabbix_proxy_vaulttlskeyfile              |                                         | v6.2+ |
| ListenBacklog                | zabbix_proxy_listenbacklog                |                                         |       |
| WebDriverURL                 | zabbix_proxy_webdriverurl                 |                                         | v7.0+ |
| StartBrowserPollers          | zabbix_proxy_startbrowserpollers          | 1                                       | v7.0+ |
| Include                      | zabbix_proxy_includes                     | [`/etc/zabbix/zabbix_proxy.d/*.conf`]   | list  |

## Tags

The majority of tasks within this role are tagged as follows:

* `install`:  Tasks associated with the installation of software.
* `dependencies`:  Installation tasks related to dependencies that aren't part of the core zabbix installation.
* `database`: Tasks associated with the installation or configuration of the database.
* `api`:  Tasks associated with using the Zabbix API to connect and modify the Zabbix server.
* `config`:  Tasks associated with the configuration of Zabbix or a supporting service.
* `service`:  Tasks associated with managing a service.

# Example Playbook

Including an example of how to use your role (for instance, with variables passed in as parameters) is always nice for users too:

```yaml
  - hosts: zabbix-proxy
    roles:
      - role: community.zabbix.zabbix_proxy
        zabbix_proxy_server: 192.168.1.1
        zabbix_proxy_database: mysql
```

# Molecule

This role is configured to be tested with Molecule. You can find on this page some more information regarding Molecule:

* http://werner-dijkerman.nl/2016/07/10/testing-ansible-roles-with-molecule-testinfra-and-docker/
* http://werner-dijkerman.nl/2016/07/27/extending-ansible-role-testing-with-molecule-by-adding-group_vars-dependencies-and-using-travis-ci/
* http://werner-dijkerman.nl/2016/07/31/testing-ansible-roles-in-a-cluster-setup-with-docker-and-molecule/

With each Pull Request, Molecule will be executed via travis.ci. Pull Requests will only be merged once these tests run successfully.

# License

GNU General Public License v3.0 or later

See LICENCE to see the full text.

# Author Information

Please send suggestion or pull requests to make this role better. Also let us know if you encounter any issues installing or using this role.

Github: https://github.com/ansible-collections/community.zabbix
