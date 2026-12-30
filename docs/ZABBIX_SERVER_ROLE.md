# community.zabbix.zabbix_server role

![Zabbix Server](https://github.com/ansible-collections/community.zabbix/workflows/community.zabbix.zabbix_server/badge.svg)

**Table of Contents**

- [Overview](#overview)
- [Requirements](#requirements)
  * [Operating systems](#operating-systems)
  * [Database server](#database-server)
  * [Zabbix Versions](#zabbix-versions)
- [Installation](#installation)
- [Role Variables](#role-variables)
  * [Main variables](#main-variables)
    + [Overall Zabbix](#overall-zabbix)
    + [SElinux](#selinux)
    + [Zabbix Server](#zabbix-server)
    + [Database specific](#database-specific)
    + [History storage providers](#history-storage-providers)
    + [APM](#apm)
    + [TLS Specific configuration](#tls-specific-configuration)
    + [Custom Zabbix Scripts](#custom-zabbix-scripts)
  * [proxy](#proxy)
  * [Database](#database)
    + [MySQL](#mysql)
      - [Local Setup](#local-setup)
      - [Separate Setup](#separate-setup)
    + [PostgreSQL](#postgresql)
      - [Local Setup](#local-setup-1)
      - [Separate Setup](#separate-setup-1)
- [Example Playbook](#example-playbook)
- [Molecule](#molecule)
- [License](#license)
- [Author Information](#author-information)

# Overview

This is a Ansible role for installing and maintaining the zabbix-server. This will only install the Zabbix Server component and not the Zabbix Web.

# Requirements

## Operating systems

This role will work on the following operating systems:

 * Red Hat
 * Debian
 * Ubuntu

So, you'll need one of those operating systems.. :-)
Please send Pull Requests or suggestions when you want to use this role for other Operating systems.

## Database server

This role does not install a database server. A MySQL or PostgreSQL instance must already be installed and running, either on the Zabbix Server host or on a separate host, before you run this role. By default the role then creates the Zabbix database and user and loads the schema (see `zabbix_server_database_creation` and `zabbix_server_database_sqlload`); see [Database](#database) for the supported setups.

If you use ClickHouse for history or telemetry storage, ClickHouse must also be installed and running before you run this role. Its databases and users must already exist. The role imports missing schemas when `zabbix_server_database_providers_sqlload` is enabled; see [APM](#apm).

## Ansible 2.10 and higher

With the release of Ansible 2.10, modules have been moved into collections.  With the exception of ansible.builtin modules, this means additonal collections must be installed in order to use modules such as seboolean (now ansible.posix.seboolean).  The following collection is now required: `ansible.posix`.  Installing the collection:

```sh
ansible-galaxy collection install ansible.posix
```

### MySQL

When you are a MySQL user and using Ansible 2.10 or newer, then there is a dependency on the collection named `community.mysql`. This collections are needed as the `mysql_` modules are now part of collections and not standard in Ansible anymore. Installing the collection:

```sh
ansible-galaxy collection install community.mysql
```

### PostgreSQL

When you are a PostgreSQL user and using Ansible 2.10 or newer, then there is a dependency on the collection named `community.postgresql`, version 2.4.2 or newer. This collections are needed as the `postgresql_` modules are now part of collections and not standard in Ansible anymmore. Installing the collection:

```sh
ansible-galaxy collection install 'community.postgresql:>=2.4.2'
```

## Zabbix Versions

See the following list of supported Operating systems with the Zabbix releases:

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
| Debian 11 bullseye    |     |     |     |     |  V  |
| Suse Fam 15           |  V  |  V  |  V  |  V  |  V  |

You can bypass this matrix by setting `zabbix_server_version_check: false`

# Installation

Installing this role is very simple: `ansible-galaxy install community.zabbix.zabbix_server`

Please be aware that this role only installs the Zabbix Server and not the Zabbix Web. If you do want to have a Zabbix Web, please execute the following command: `ansible-galaxy install community.zabbix.zabbix_web`

# Role Variables

## Main variables

The following is an overview of all available configuration default for this role.

### Overall Zabbix

* `zabbix_service_state`: Default: `started`. Can be overridden to stopped if needed
* `zabbix_service_enabled`: Default: `True` Can be overridden to `False` if needed
* `zabbix_manage_repo`: Have the collection install and configure the Zabbix repo Default `true`.


### Zabbix Server

* `zabbix_server_version`: Optional. The latest available major.minor version of Zabbix will be installed on the host(s). If you want to use an older version, please specify this in the major.minor format. Example: `zabbix_server_version: 6.0`.
* `zabbix_server_version_minor`: When you want to specify a minor version to be installed. RedHat only. Default set to: `*` (latest available)
* `zabbix_server_packages`: List of packages to install, can be overridden for a non-supported/custom setup.
* `zabbix_server_package_state`: Default: `present`. Can be overridden to `latest` to update packages when needed.
* `zabbix_server_disable_repo`: A list of repos to disable during install.  Default `epel`.
* `zabbix_server_install_recommends`: Default: `True`. `False` does not install the recommended packages that come with the zabbix-server install.
* `zabbix_server_manage_service`: Default: `True`. When you run multiple Zabbix servers in a High Available cluster setup (e.g. pacemaker), you don't want Ansible to manage the zabbix-server service, because Pacemaker is in control of zabbix-server service and in this case, it needs to be set to `False`.
* `zabbix_server_conf_dir`: Default: `/etc/zabbix`. The absolute path for general Zabbix configuration files.
* `zabbix_server_conf_file`: Default: `/etc/zabbix/zabbix_server.conf`. The absolute path for the Zabbix server configuration file.
* `zabbix_server_conf_mode`: Default: `0640`. The "mode" for the Zabbix server configuration file.
* `zabbix_server_user`: Default: `zabbix`. The OS user the server runs as. This user, and the group with the same name, own the files the role writes.
* `zabbix_server_include_mode`: Default: `0755`. The "mode" for the directory configured with `zabbix_server_include_dir`.

### Database specific

* `zabbix_server_dbhost_run_install`: Default: `True`. When set to `True`, sql files will be executed on the host running the database.
* `zabbix_server_database`: Default: `pgsql`. The type of database used. Can be: `mysql` or `pgsql`
* `zabbix_server_dbuser`: The database username which is used by the Zabbix Server.
* `zabbix_server_dbpassword`: The database user password which is used by the Zabbix Server.
* `zabbix_server_dbpassword_hash_method`: Default: `md5`. Allow switching postgresql user password creation to `scram-sha-256`, when anything other than `md5` is used then ansible won't hash the password with `md5`.
* `zabbix_server_dbhost`: The hostname on which the database is running. With PostgreSQL and Zabbix 8.0 or newer, this can be a comma-separated list, see [Multiple Hosts (Failover)](#multiple-hosts-failover).
* `zabbix_server_pgsql_login_host`: The PostgreSQL host used to create the database and user. Default: the local socket, or `zabbix_server_dbhost` when `zabbix_server_dbhost_run_install` is `false` and it is a list or contains a port.
* `zabbix_server_pgsql_login_unix_socket`: The directory of the PostgreSQL socket used to create the database and user. Not set by default.
* `zabbix_server_dbport`: The database port which is used by the Zabbix Server.
* `zabbix_server_dbname`: The database name which is used by the Zabbix Server.
* `zabbix_server_real_dbhost`: The hostname of the dbhost that is running behind a loadbalancer/VIP (loadbalancers doesn't accept ssh connections)
* `zabbix_server_database_creation`: Default: `True`. When you don't want to create the database including user, you can set it to False.
* `zabbix_server_install_database_client`: Default: `True`. False does not install database client. Default true
* `zabbix_server_database_sqlload`:True / False. When you don't want to load the sql files into the database, you can set it to False.
* `zabbix_server_database_providers_sqlload`: True / False. Defaults to `true`. Controls schema loading for configured ClickHouse history and telemetry providers. Set to `false` to manage these schemas separately.
* `zabbix_server_database_timescaledb`:False / True. When you want to use timescaledb extension into the database, you can set it to True (this option only works for postgreSQL database).
* `zabbix_server_database_timescaledb_force_schema`:False / True. When you want to use timescaledb extension into the database, and force the extension to be created in the schema deefined in zabbix_server_database_schemas. If the extension is not already in the zabbix_server_database_schemas it will be dropped (lost of data) and created in the defined one.
* `zabbix_server_database_schemas`: List of schemas to load, can be overridden for a non-supported/custom setup.
* `zabbix_server_dbencoding`: Default: `utf8`. The encoding for the MySQL database.
* `zabbix_server_dbcollation`: Default: `utf8_bin`. The collation for the MySQL database.
* `zabbix_server_mysql_auth_plugin`: Default: `empty`, means selected automatically. Allows selecting MySQL authentication plugin (`mysql_native_password`, `caching_sha2_password`, `sha256_password`)
* `zabbix_server_mysql_auth_salt`: Default: Generated by `ansible.builtin.password`. Required for idempotency when creating a MySQL user using `caching_sha2_password` or `sha256_password` authentication plugins. Has to be exactly 20 characters

### History storage providers

For Zabbix 8.0 and later, `zabbix_server_historyproviders` accepts a list of dictionaries. Each dictionary generates one `HistoryProvider` line. The default is an empty list, which keeps the existing history storage configuration.

When this list is populated, the role omits the legacy `HistoryStorageURL`, `HistoryStorageTypes` and `HistoryStorageDateIndex` settings, which conflict with `HistoryProvider`.

Set `provider` to `clickhouse`, `elasticsearch` or `sql`, and define the required `value_types` as a list (for example `[uint, dbl, str]`). Each value type can belong to only one provider. `value_types` is rendered first, joined with commas. Connection options use their Zabbix names, including a full `url`. Every other key except `provider` is rendered as an option in alphabetical order, exactly as given: write values the way Zabbix expects them (for example `ssl_verify_peer: 0`). Numbers are rendered unquoted, and strings are quoted with `"` and `\` escaped. See the [server configuration reference](https://www.zabbix.com/documentation/8.0/en/manual/concepts/server/server_params#historyprovider).

```yaml
zabbix_server_historyproviders:
  - provider: clickhouse
    value_types: [uint, dbl, str]
    url: http://clickhouse.example.com:8123
    db: zabbixapm
    username: zabbix
    password: "{{ clickhouse_password }}"
  - provider: elasticsearch
    value_types: [log, text, json]
    url: http://elasticsearch.example.com:9200
    date_index: 0
```

### APM

Zabbix 8.0 and later can query telemetry stored in a ClickHouse database. The role imports missing ClickHouse history and telemetry tables using the installed `zabbix-sql-scripts` package when `zabbix_server_database_providers_sqlload` is `true`. History imports cover only the provider's configured `value_types`; telemetry imports cover traces, logs and all four metric types. Existing tables and data are preserved, including when only part of the schema is missing. Existing schemas are not upgraded.

ClickHouse, its databases and its users must already exist. The role uses each provider's connection credentials, which need permission to inspect tables and create missing schemas. For Vault-backed connections, provision the schema separately and set `zabbix_server_database_providers_sqlload: false`. A global data source configured only through the Zabbix API is not initialized by the role; supply an explicit provider dictionary to initialize it. HTTPS schema loading verifies both the certificate and hostname unless both `ssl_verify_peer` and `ssl_verify_host` are set to `0`. MySQL or PostgreSQL is still required for the Zabbix database.

Provide the ClickHouse endpoint as a full `url`, for example `https://clickhouse.example.com:8443` or `http://clickhouse.example.com:8123`. Include an explicit port so table checks and the official import scripts use the same endpoint. The URL is passed through unchanged, including paths and query strings. Schema initialization uses the provider's `url` and `db`, so both are required when `zabbix_server_database_providers_sqlload` is `true`.

Table checks and the official packaged schema scripts use the same login, CA location and certificate checks. The scripts require Bash and curl. Only when there are tables to create, the role writes the credentials to a private temporary curl configuration for the scripts, and removes it afterwards.

Set credentials and TLS files in the provider dictionary. A telemetry provider can also set `source_ip`, `ssl_ca_location`, `ssl_cert_location` and `ssl_key_location`, and inherits the server settings when they're omitted. History providers always use the server settings, and Zabbix won't start if one of them sets these. `ssl_ca_location` is a directory of CA certificates.

The role doesn't use client certificates or `source_ip` when it creates the tables. If your ClickHouse requires them, create the tables yourself and set `zabbix_server_database_providers_sqlload: false`.

Use a ClickHouse version that meets the [Zabbix requirements for a telemetry data source](https://www.zabbix.com/documentation/8.0/en/manual/installation/requirements).

* `zabbix_server_telemetryprovider`: Provider dictionary configuring `TelemetryProvider`. Default: `{}`, which leaves Zabbix using the global data source configured in **Administration > Data source**. Set `provider: clickhouse` and define `url`, connection, TLS or Vault options using their names in the [server documentation](https://www.zabbix.com/documentation/8.0/en/manual/concepts/server/server_params#telemetryprovider). Every key except `provider` is rendered as an option in alphabetical order, exactly as given: write values the way Zabbix expects them (for example `ssl_verify_peer: 0`). Numbers are rendered unquoted, and strings are quoted with `"` and `\` escaped.
* `zabbix_server_starttelemetryquerypollers`: Number of telemetry query pollers. Default: `1`. Set to `0` to disable these pollers.

```yaml
- hosts: zabbix-server
  roles:
    - role: community.zabbix.zabbix_server
      zabbix_server_version: "8.0"
      zabbix_server_telemetryprovider:
        provider: clickhouse
        url: https://clickhouse.example.com:8443
        db: zabbixapm
        username: zabbix
        password: "{{ clickhouse_password }}"
      zabbix_server_starttelemetryquerypollers: 2
```

Frontend connections and telemetry ingestion are configured separately. Telemetry must already be written to ClickHouse by an external collector or an APM-enabled Zabbix proxy. This role does not configure telemetry ingestion.

### TLS Specific configuration

The role can write the TLS files, or use files that are already on the host.

* `zabbix_server_tlsca`, `zabbix_server_tlscrl`, `zabbix_server_tlscert`, `zabbix_server_tlskey`: (Optional) The contents of the CA certificate, certificate revocation list, certificate and private key. The role writes each one that is set to the matching `zabbix_server_tls*file`, readable only by `zabbix_server_user`.
* `zabbix_server_tlscafile`, `zabbix_server_tlscrlfile`, `zabbix_server_tlscertfile`, `zabbix_server_tlskeyfile`: The path of each file on the host. Default: `zabbix_server.ca`, `zabbix_server.crl`, `zabbix_server.crt` and `zabbix_server.key` in `/var/lib/zabbix/enc` when the contents are set, otherwise empty.

Example, with files from the controller:

```yaml
zabbix_server_tlsca: "{{ lookup('file', 'ca.crt') }}"
zabbix_server_tlscert: "{{ lookup('file', 'zabbix-server.crt') }}"
zabbix_server_tlskey: "{{ lookup('file', 'zabbix-server.key') }}"
```

### Custom Zabbix Scripts

Define these variables to copy scripts to your respective scripts path.

* `zabbix_server_alertscripts`: List of alertscripts to be added to `zabbix_server_alertscriptspath`
* `zabbix_server_externalscripts`: List of alertscripts to be added to `zabbix_server_externalscriptspath`

Example:

```yaml
   zabbix_server_alertscripts:
    - path: "{{ lookup('first_found', 'zabbix-scripts/somescript.php') }}"
      name: "somescript.php"
```

### SElinux

Selinux changes will be installed based on the status of selinux running on the target system.

* `selinux_allow_zabbix_can_network`: Default: `True`.


## proxy

When the target host does not have access to the internet, but you do have a proxy available then the following properties needs to be set to download the packages via the proxy:

* `zabbix_http_proxy`
* `zabbix_https_proxy`

## Database

With Zabbix Server you can make use of 2 different databases:

* `mysql`
* `postgresql`

In the following paragraphs we dive into both setups.

### MySQL

To make the Zabbix Server work with a `MySQL` database, there are 2 types on setup:

1. Local setup, `MySQL` running on same host as the Zabbix Server;
2. Separate setup, `MySQL` running on a different host than the Zabbix Server.

#### Local Setup

We need to have the following dependencies met:

1. Find an (Ansible) role that will install a `MySQL` instance on the host. Example: `geerlingguy.mysql` can be used, but also others can be used. Please make sure that before installing the Zabbix Server, you have a fully functional `MySQL` instance running.
2. We need to set some variables, either as input for the playbook or set them into the `group_vars` or `host_vars` (Your preference choice). We need to set the following properties:

```yaml
zabbix_server_database: mysql
zabbix_server_database_long: mysql
zabbix_server_dbport: 3306
zabbix_server_dbpassword: <SOME_SECRET_STRING>
```

Please generate a value for the `zabbix_server_dbpassword` property (Maybe use `ansible-vault` for this). The zabbix-server role will create an database and username (With the provided value for the password) in `MySQL`.
3. Execute the role by running the Ansible playbook that calls this role. At the end of this run, the Zabbix Server with `MySQL` will be running.

#### Separate Setup

We need to have the following dependencies met:

1. We need to either have a `MySQL` instance running somewhere in the environment. If this is the case, we need to have a username/password combination that is allowed to create a database and an user account. If there isn't one, please make sure there is one.
2. We need to set some variables, either as input for the playbook or set them into the `group_vars` or `host_vars` (Your preference choice). We need to set the following properties:

```yaml
zabbix_server_database: mysql
zabbix_server_database_long: mysql
zabbix_server_dbport: 3306
zabbix_server_dbhost: mysql-host
zabbix_server_dbhost_run_install: false
zabbix_server_dbpassword: <SOME_SECRET_STRING>
zabbix_server_privileged_host: '%'
zabbix_server_mysql_login_host: mysql-host
zabbix_server_mysql_login_user: root
zabbix_server_mysql_login_password: changeme
zabbix_server_mysql_login_port: 3306
zabbix_server_mysql_login_unix_socket: /var/run/mysqld/mysqld.sock
```

Please generate a value for the `zabbix_server_dbpassword` property (Maybe use `ansible-vault` for this). The zabbix-server role will create an database and username (With the provided value for the password) in `MySQL`.

The `zabbix_server_privileged_host` can be set to the hostname/ip of the host running Zabbix Server for security related purposes. Also make sure that `zabbix_server_mysql_login_password` is set to the correct password for the user provided with `zabbix_server_mysql_login_host` to create a database and user in the `MySQL` instance.

3. Execute the role by running the Ansible playbook that calls this role. At the end of this run, the Zabbix Server with `MySQL` on a different host will be running.

### PostgreSQL

To make the Zabbix Server work with a `PgSQL` database, there are 2 types on setup:

1. Local setup, `PgSQL` running on same host as the Zabbix Server;
2. Separate setup, `PgSQL` running on a different host than the Zabbix Server.

#### Local Setup

We need to have the following dependencies met:

1. Find an (Ansible) role that will install a `PgSQL` instance on the host. Example: `geerlingguy.postgresql` can be used, but also others can be used. Please make sure that before installing the Zabbix Server, you have a fully functional `PgSQL` instance running.
2. We need to set some variables, either as input for the playbook or set them into the `group_vars` or `host_vars` (Your preference choice). We need to set the following properties:

```yaml
zabbix_server_database: pgsql
zabbix_server_database_long: postgresql
zabbix_server_dbport: 5432
zabbix_server_dbpassword: <SOME_SECRET_STRING>
```

Please generate a value for the `zabbix_server_dbpassword` property (Maybe use `ansible-vault` for this). The zabbix-server role will create an database and username (With the provided value for the password) in `PgSQL`. Set `zabbix_server_dbpassword_hash_method` for PostgreSQL 10 and newer if they default to `scram-sha-256`.
3. Execute the role by running the Ansible playbook that calls this role. At the end of this run, the Zabbix Server with `PgSQL` will be running.

#### Separate Setup

We need to have the following dependencies met:

1. We need to either have a `PgSQL` instance running somewhere in the environment. If this is the case, we need to have a username/password combination that is allowed to create a database and an user account. If there isn't one, please make sure there is one.
2. We need to set some variables, either as input for the playbook or set them into the `group_vars` or `host_vars` (Your preference choice). We need to set the following properties:

```yaml
zabbix_server_database: pgsql;
zabbix_server_database_long: postgresql
zabbix_server_dbport: 5432
zabbix_server_dbhost: pgsql-host
zabbix_server_dbhost_run_install: false
zabbix_server_dbpassword: <SOME_SECRET_STRING>
zabbix_server_privileged_host: '%'
zabbix_server_pgsql_login_host: pgsql-host
zabbix_server_pgsql_login_user: postgres
zabbix_server_pgsql_login_password: changeme
zabbix_server_pgsql_login_port: 5432
```

Please generate a value for the `zabbix_server_dbpassword` property (Maybe use `ansible-vault` for this). The zabbix-server role will create an database and username (With the provided value for the password) in `PgSQL`.  Set `zabbix_server_dbpassword_hash_methodh` for PostgreSQL 10 and newer if they default to `scram-sha-256`.

The `zabbix_server_privileged_host` can be set to the hostname/ip of the host running Zabbix Server for security related purposes. Also make sure that `zabbix_server_mysql_login_password` is set to the correct password for the user provided with `zabbix_server_mysql_login_host` to create a database and user in the `PgSQL` instance.

3. Execute the role by running the Ansible playbook that calls this role. At the end of this run, the Zabbix Server with `PgSQL` on a different host will be running.

#### Multiple Hosts (Failover)

With Zabbix 8.0 or newer, `zabbix_server_dbhost` accepts a comma-separated list of `host:port` entries. Hosts without a port use `zabbix_server_dbport`, and IPv6 addresses need square brackets when a port or multiple hosts are given (`[2001:db8::1]:5432`).

```yaml
zabbix_server_database: pgsql
zabbix_server_dbhost: "db1.example.com:5432,db2.example.com:5432"
zabbix_server_dbpassword: <SOME_SECRET_STRING>
```

Older Zabbix versions accept a list without ports, but do not check which host accepts writes.

The list is written to `DBHost` unchanged. The schema is loaded by `zabbix_server_dbuser` on the first host that accepts writes, so the role can be run again after a failover. How the database and user are created depends on `zabbix_server_dbhost_run_install`:

* `true` (default): The role connects to each host over SSH, asks PostgreSQL through the local socket whether it accepts writes, and creates the database on the first one that does. The `postgres` user needs no remote access. Hosts that are down are skipped. Leave `zabbix_server_pgsql_login_host` unset.
* `false`: The role connects from the Zabbix host with `zabbix_server_pgsql_login_user` and uses the first host that accepts writes. `zabbix_server_pgsql_login_host` accepts the same list; a single host or `zabbix_server_pgsql_login_unix_socket` is used as is.

A virtual IP or load balancer usually does not accept SSH connections. Set `zabbix_server_real_dbhost` to the hosts to connect to over SSH instead. A single host without a port is used without checking whether it accepts writes, and must listen on `zabbix_server_dbport`:

```yaml
zabbix_server_dbhost: "vip1.example.com:5000,vip2.example.com:5000"
zabbix_server_real_dbhost: "db1.example.com:5432,db2.example.com:5432"
```

## Configuration Variables

The following table lists all variables that are exposed to modify the configuration of the zabbix_server.conf file.  Specific details of each variable can be found in the Zabbix documentation.

**NOTE**:  Only variables with a default value appear in the defaults file, all others must be added.

| Zabbix Name                 | Variable Name                              | Default Value                           | Notes |
|-----------------------------|--------------------------------------------|-----------------------------------------|-------|
|ListenIP                     | zabbix_server_listenip                     | 0.0.0.0                                 |       |
|ListenPort                   | zabbix_server_listenport                   | 10051                                   |       |
|SourceIP                     | zabbix_server_sourceip                     |                                         |       |
|LogType                      | zabbix_server_logtype                      | file                                    |       |
|LogFile                      | zabbix_server_logfile                      | /var/log/zabbix/zabbix_server.log       |       |
|LogFileSize                  | zabbix_server_logfilesize                  | 10                                      |       |
|DebugLevel                   | zabbix_server_debuglevel                   | 3                                       |       |
|PidFile                      | zabbix_server_pidfile                      | /var/run/zabbix/zabbix_server.pid       |       |
|SocketDir                    | zabbix_server_socketdir                    | /var/run/zabbix                         |       |
|DBHost                       | zabbix_server_dbhost                       | localhost                               |       |
|DBName                       | zabbix_server_dbname                       | zabbix-server                           |       |
|DBSchema                     | zabbix_server_dbschema                     | public                                  |       |
|DBUser                       | zabbix_server_dbuser                       | zabbix-server                           |       |
|DBPassword                   | zabbix_server_dbpassword                   | zabbix-server                           |       |
|DBSocket                     | zabbix_server_dbsocket                     |                                         | MySQL only |
|DBPort                       | zabbix_server_dbport                       | varies by database                      | Not written when `zabbix_server_dbsocket` is set |
|AllowUnsupportedDBVersions   | zabbix_server_allowunsupporteddbversions   | `false`                                 | bool  |
|HistoryStorageURL            | zabbix_server_historystorageurl            |                                         |       |
|HistoryStorageTypes          | zabbix_server_historystoragetypes          | uint,dbl,str,log,text                   | v8.0+ adds `,json` |
|HistoryStorageDateIndex      | zabbix_server_historystoragedateindex      | `false`                                 | bool  |
|HistoryProvider              | zabbix_server_historyproviders             | `[]`                                    | list, v8.0+ |
|TelemetryProvider            | zabbix_server_telemetryprovider            | `{}`                                    | dict, v8.0+ |
|ExportDir                    | zabbix_server_exportdir                    |                                         |       |
|ExportFileSize               | zabbix_server_exportfilesize               | 1G                                      |       |
|ExportType                   | zabbix_server_exporttype                   |                                         |       |
|StartPollers                 | zabbix_server_startpollers                 | 5                                       |       |
|StartInternalPollers         | zabbix_server_startinternalpollers         |                                         | v7.0.33+, v8.0.1+, not in v7.4 |
|StartAgentPollers            | zabbix_server_startagentpollers            | 1                                       | v7.0+ |
|StartHTTPAgentPollers        | zabbix_server_starthttpagentpollers        | 1                                       | v7.0+ |
|StartSNMPPollers             | zabbix_server_startsnmppollers             | 1                                       | v7.0+ |
|StartTelemetryQueryPollers   | zabbix_server_starttelemetryquerypollers   | 1                                       | v8.0+ |
|MaxConcurrentChecksPerPoller | zabbix_server_maxconcurrentchecksperpoller | 1000                                    | v7.0+ |
|StartIPMIPollers             | zabbix_server_startipmipollers             | 0                                       |       |
|StartPreprocessors           | zabbix_server_startpreprocessors           | 16                                      |       |
|StartConnectors              | zabbix_server_startconnectors              | 0                                       | v6.4+ |
|StartPollersUnreachable      | zabbix_server_startpollersunreachable      | 1                                       |       |
|StartHistoryPollers          | zabbix_server_starthistorypollers          | 5                                       |       |
|StartTrappers                | zabbix_server_starttrappers                | 5                                       |       |
|StartPingers                 | zabbix_server_startpingers                 | 1                                       |       |
|StartDiscoverers             | zabbix_server_startdiscoverers             | 5                                       |       |
|StartHTTPPollers             | zabbix_server_starthttppollers             | 1                                       |       |
|StartTimers                  | zabbix_server_starttimers                  | 1                                       |       |
|StartEscalators              | zabbix_server_startescalators              | 1                                       |       |
|StartAlerters                | zabbix_server_startalerters                | 3                                       |       |
|JavaGateway                  | zabbix_server_javagateway                  |                                         |       |
|JavaGatewayPort              | zabbix_server_javagatewayport              | 10052                                   |       |
|StartJavaPollers             | zabbix_server_startjavapollers             | 0                                       |       |
|StartVMwareCollectors        | zabbix_server_startvmwarecollectors        | 0                                       |       |
|VMwareFrequency              | zabbix_server_vmwarefrequency              | 60                                      |       |
|VMwarePerfFrequency          | zabbix_server_vmwareperffrequency          | 60                                      |       |
|VMwareCacheSize              | zabbix_server_vmwarecachesize              | 8M                                      |       |
|VMwareTimeout                | zabbix_server_vmwaretimeout                | 10                                      |       |
|SNMPTrapperFile              | zabbix_server_snmptrapperfile              | /tmp/zabbix_traps.tmp                   | Must match the file your trap receiver writes to |
|StartSNMPTrapper             | zabbix_server_startsnmptrapper             | 0                                       |       |
|HousekeepingFrequency        | zabbix_server_housekeepingfrequency        | 1                                       |       |
|MaxHousekeeperDelete         | zabbix_server_maxhousekeeperdelete         | 5000                                    |       |
|CacheSize                    | zabbix_server_cachesize                    | 32M                                     |       |
|CacheUpdateFrequency         | zabbix_server_cacheupdatefrequency         | 10                                      |       |
|StartDBSyncers               | zabbix_server_startdbsyncers               | 4                                       |       |
|HistoryCacheSize             | zabbix_server_historycachesize             | 16M                                     |       |
|HistoryIndexCacheSize        | zabbix_server_historyindexcachesize        | 4M                                      |       |
|TrendCacheSize               | zabbix_server_trendcachesize               | 4M                                      |       |
|TrendFunctionCacheSize       | zabbix_server_trendfunctioncachesize       | 4M                                      |       |
|ValueCacheSize               | zabbix_server_valuecachesize               | 8M                                      |       |
|Timeout                      | zabbix_server_timeout                      | 3                                       |       |
|TrapperTimeout               | zabbix_server_trappertimeout               | 300                                     |       |
|UnreachablePeriod            | zabbix_server_unreachableperiod            | 45                                      |       |
|UnavailableDelay             | zabbix_server_unavailabledelay             | 60                                      |       |
|UnreachableDelay             | zabbix_server_unreachabledelay             | 15                                      |       |
|AlertScriptsPath             | zabbix_server_alertscriptspath             | /usr/lib/zabbix/alertscripts            |       |
|ExternalScripts              | zabbix_server_externalscriptspath          | /usr/lib/zabbix/externalscripts         |       |
|FpingLocation                | zabbix_server_fpinglocation                | OS Specific Value                       |       |
|Fping6Location               | zabbix_server_fping6location               | OS Specific Value                       |       |
|SSHKeyLocation               | zabbix_server_sshkeylocation               |                                         |       |
|LogSlowQueries               | zabbix_server_logslowqueries               | 0                                       | Milliseconds, 0 is off. Needs `zabbix_server_debuglevel` 3 or higher |
|TmpDir                       | zabbix_server_tmpdir                       | /tmp                                    |       |
|StartProxyPollers            | zabbix_server_startproxypollers            | 1                                       |       |
|ProxyConfigFrequency         | zabbix_server_proxyconfigfrequency         | 10                                      |       |
|ProxyDataFrequency           | zabbix_server_proxydatafrequency           | 1                                       |       |
|StartLLDProcessors           | zabbix_server_startlldprocessors           | 2                                       |       |
|AllowRoot                    | zabbix_server_allowroot                    | `false`                                 | bool  |
|User                         | zabbix_server_user                         | zabbix                                  |       |
|SSLCertLocation              | zabbix_server_sslcertlocation              | /usr/share/zabbix/ssl/certs             |       |
|SSLKeyLocation               | zabbix_server_sslkeylocation               | /usr/share/zabbix/ssl/keys              |       |
|SSLCALocation                | zabbix_server_sslcalocation                |                                         |       |
|StatsAllowedIP               | zabbix_server_statsallowedip               | 127.0.0.1                               |       |
|LoadModulePath               | zabbix_server_loadmodulepath               | OS Specific Value                       |       |
|LoadModule                   | zabbix_server_loadmodules                  | []                                      | list  |
|TLSCAFile                    | zabbix_server_tlscafile                    |                                         | See [TLS](#tls-specific-configuration) |
|TLSCRLFile                   | zabbix_server_tlscrlfile                   |                                         | See [TLS](#tls-specific-configuration) |
|TLSCertFile                  | zabbix_server_tlscertfile                  |                                         | See [TLS](#tls-specific-configuration) |
|TLSKeyFile                   | zabbix_server_tlskeyfile                   |                                         | See [TLS](#tls-specific-configuration) |
|TLSListen                    | zabbix_server_tlslisten                    |                                         | v7.4+ |
|TLSFrontendAccept            | zabbix_server_tlsfrontendaccept            | unencrypted                             | v7.4+ |
|FrontendAllowedIP            | zabbix_server_frontendallowedip            |                                         | v7.4+ |
|TLSFrontendCertIssuer        | zabbix_server_tlsfrontendcertissuer        |                                         | v7.4+ |
|TLSFrontendCertSubject       | zabbix_server_tlsfrontendcertsubject       |                                         | v7.4+ |
|TLSCipherCert13              | zabbix_server_tlsciphercert13              |                                         |       |
|TLSCipherCert                | zabbix_server_tlsciphercert                |                                         |       |
|TLSCipherPSK13               | zabbix_server_tlscipherpsk13               |                                         |       |
|TLSCipherPSK                 | zabbix_server_tlscipherpsk                 |                                         |       |
|TLSCipherAll13               | zabbix_server_tlscipherall13               |                                         |       |
|TLSCipherAll                 | zabbix_server_tlscipherall                 |                                         |       |
|DBTLSConnect                 | zabbix_server_dbtlsconnect                 |                                         |       |
|DBTLSCAFile                  | zabbix_server_dbtlscafile                  |                                         |       |
|DBTLSCertFile                | zabbix_server_dbtlscertfile                |                                         |       |
|DBTLSKeyFile                 | zabbix_server_dbtlskeyfile                 |                                         |       |
|DBTLSCipher                  | zabbix_server_dbtlscipher                  |                                         |       |
|DBTLSCipher13                | zabbix_server_dbtlscipher13                |                                         |       |
|Vault                        | zabbix_server_vault                        |                                         | v6.2+ |
|VaultAppRoleID               | zabbix_server_vaultapproleid               |                                         | v8.0+, cannot be combined with `zabbix_server_vaulttoken` |
|VaultAppSecretID             | zabbix_server_vaultappsecretid             |                                         | v8.0+ |
|VaultToken                   | zabbix_server_vaulttoken                   |                                         |       |
|VaultURL                     | zabbix_server_vaulturl                     | https://127.0.0.1:8200                  |       |
|VaultPrefix                  | zabbix_server_vaultprefix                  |                                         | v7.0+ |
|VaultDBPath                  | zabbix_server_vaultdbpath                  |                                         |       |
|VaultTLSCertFile             | zabbix_server_vaulttlscertfile             |                                         | v6.2+ |
|VaultTLSKeyFile              | zabbix_server_vaulttlskeyfile              |                                         | v6.2+ |
|StartReportWriters           | zabbix_server_startreportwriters           | 0                                       |       |
|WebServiceURL                | zabbix_server_webserviceurl                |                                         |       |
|ServiceManagerSyncFrequency  | zabbix_server_servicemanagersyncfrequency  | 60                                      |       |
|ProblemHousekeepingFrequency | zabbix_server_problemhousekeepingfrequency | 60                                      |       |
|StartODBCPollers             | zabbix_server_startodbcpollers             | 1                                       |       |
|EnableGlobalScripts          | zabbix_server_enableglobalscripts          | `false`                                 | v7.0+ |
|AllowSoftwareUpdateCheck     | zabbix_server_allowsoftwareupdatecheck     | `true`                                  | v7.0+ |
|SMSDevices                   | zabbix_server_smsdevices                   |                                         | v7.0+ |
|ListenBacklog                | zabbix_server_listenbacklog                |                                         |       |
|HANodeName                   | zabbix_server_hanodename                   |                                         |       |
|NodeAddress                  | zabbix_server_nodeaddress                  |                                         |       |
|WebDriverURL                 | zabbix_server_webdriverurl                 |                                         | v7.0+ |
|StartBrowserPollers          | zabbix_server_startbrowserpollers          | 1                                       | v7.0+ |
|EnableMobileDevices          | zabbix_server_enablemobiledevices          | `true`                                  | v8.0+ |
|BridgeAdapterURL             | zabbix_server_bridgeadapterurl             |                                         | v8.0+ |
|Include                      | zabbix_server_includes                     | [`/etc/zabbix/zabbix_server.d/*.conf`]  | list  |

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
  - hosts: zabbix-server
    roles:
      - role: community.zabbix.zabbix_server
        zabbix_server_database: mysql
        zabbix_server_database_long: mysql
```

# Molecule

This role is configured to be tested with Molecule. You can find on this page some more information regarding Molecule: 

* http://werner-dijkerman.nl/2016/07/10/testing-ansible-roles-with-molecule-testinfra-and-docker/
* http://werner-dijkerman.nl/2016/07/27/extending-ansible-role-testing-with-molecule-by-adding-group_vars-dependencies-and-using-travis-ci/
* http://werner-dijkerman.nl/2016/07/31/testing-ansible-roles-in-a-cluster-setup-with-docker-and-molecule/

With each Pull Request, Molecule will be executed via Github Actions to validate the change on a new installation. Each PR should result into a correct working Zabbix Server installation and PR's will not be merged once this process fails.

# License

GNU General Public License v3.0 or later

See LICENCE to see the full text.

# Author Information

Please send suggestion or pull requests to make this role better. Also let us know if you encounter any issues installing or using this role.

Github: https://github.com/ansible-collections/community.zabbix
