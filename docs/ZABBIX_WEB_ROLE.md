# community.zabbix.zabbix_web role

![Zabbix Web](https://github.com/ansible-collections/community.zabbix/workflows/community.zabbix.zabbix_web/badge.svg)

**Table of Contents**

- [Overview](#overview)
- [Requirements](#requirements)
  - [Operating Systems](#operating-systems)
  - [Web server](#web-server)
  - [Zabbix Versions](#zabbix-versions)
- [Installation](#installation)
- [Role Variables](#role-variables)
  - [Main variables](#main-variables)
    - [Overall Zabbix](#overall-zabbix)
    - [Zabbix Web specific](#zabbix-web-specific)
      - [Apache configuration](#apache-configuration)
      - [Nginx configuration](#nginx-configuration)
      - [PHP-FPM](#php-fpm)
    - [SElinux](#selinux)
    - [Zabbix Server](#zabbix-server)
    - [Zabbix Frontend Encrypt](#zabbix-frontend-encrypt)
    - [APM](#apm)
  * [proxy](#proxy)
- [Example Playbook](#example-playbook)
  - [Single instance](#single-instance)
  - [Multi host setup](#multi-host-setup)
  - [Adding Environment Variables for zabbix_web](#adding-environment-variables-for-zabbixweb)
  - [Using Elasticsearch for history storage](#using-elasticsearch-for-history-storage)
- [Molecule](#molecule)
- [License](#license)
- [Author Information](#author-information)

# Overview

# Requirements
## Operating Systems

This role will work on the following operating systems:

 * RedHat
 * Debian
 * Ubuntu

So, you'll need one of those operating systems.. :-)
Please send Pull Requests or suggestions when you want to use this role for other Operating systems.

## Web server

This role installs the Zabbix frontend and configures its virtual host, but it does not install or configure the web server itself. Apache or Nginx, PHP and any required modules need to be in place before running the role.

With Apache on Debian and Ubuntu, enable these modules (for example with `a2enmod` or `community.general.apache2_module`):

 * `rewrite`, always.
 * `ssl`, when `zabbix_web_tls` is enabled.
 * `proxy_fcgi`, when PHP is served by php-fpm (`zabbix_web_create_php_fpm`). This is the default from Ubuntu 26.04, where Zabbix's `zabbix-apache-conf` package moved from mod_php to php-fpm.

See `molecule/zabbix_web/prepare.yml` for a working example.

## Ansible 2.10 and higher

With the release of Ansible 2.10, modules have been moved into collections.  With the exception of ansible.builtin modules, this means additonal collections must be installed in order to use modules such as seboolean (now ansible.posix.seboolean).  The following collections are now required: `ansible.posix`.  Installing the collections:

```sh
ansible-galaxy collection install ansible.posix
ansible-galaxy collection install community.general
```

## Zabbix Versions

See the following list of supported Operating Systems with the Zabbix releases.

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

You can bypass this matrix by setting `zabbix_web_version_check: false`. The former `enable_version_check` variable is still honoured but deprecated, and will be removed in community.zabbix 5.0.0.

# Installation

Installing this role is very simple: `ansible-galaxy install community.zabbix.zabbix_web`

When the Zabbix Web needs to be running on the same host as the Zabbix Server, please also install the Zabbix Server by executing the following command: `ansible-galaxy install community.zabbix.zabbix_server`

Default username/password for the Zabbix Web interface is the default.

Username: Admin
Password: zabbix

# Role Variables

## Main variables

The following is an overview of all available configuration defaults for this role.

### Overall Zabbix

* `zabbix_web_version`: Optional. The latest available major.minor version of Zabbix will be installed on the host(s). If you want to use an older version, please specify this in the major.minor format. Example: `zabbix_web_version: 6.0`.
* `zabbix_web_version_minor`: When you want to specify a minor version to be installed. RedHat only. Default set to: `*` (latest available)
* `zabbix_web_disable_repo`: A list of repos to disable during install.  Default `epel`.
* `zabbix_web_packages`: A list of packages to install for the zabbix web frontend.
* `zabbix_web_package_state`: Default: `present`. Can be overridden to `latest` to update packages when needed.
* `zabbix_web_doubleprecision`: Default: `False`. For upgraded installations, please read database [upgrade notes](https://www.zabbix.com/documentation/current/manual/installation/upgrade_notes_500) (Paragraph "Enabling extended range of numeric (float) values") before enabling this option.
* `zabbix_web_conf_mode`: Default: `0644`. The "mode" for the Zabbix configuration file.
* `zabbix_manage_repo`: Have the collection install and configure the Zabbix repo Default `true`.


### Zabbix Web specific

* `zabbix_web_http_server`: Which web server is in use.  Valid values are 'apache' and 'nginx'.  Default is `apache`
* `zabbix_timezone`: Default: `Europe/Amsterdam`. This is the timezone. The Apache Virtual Host needs this parameter.
* `zabbix_web_create_vhost`: Default: `true`. When you don't want to create an Apache Virtual Host configuration, you can set it to False.
* `zabbix_web_create_php_fpm`: Configure php-fpm (Debian hosts only).  Default is to use the same value as `zabbix_web_create_vhost`.
* `zabbix_web_env`: (Optional) A Dictionary of PHP Environments settings.
* `zabbix_web_user`: When provided, the user (which should already exist on the host) will be used for ownership for web/php related processes. (Default set to either `apache` (`www-data` for Debian) or `nginx`).
* `zabbix_web_group`: When provided, the group (which should already exist on the host) will be used for ownership for web/php related processes. (Default set to either `apache` (`www-data` for Debian) or `nginx`).
* `zabbix_web_connect_ha_backend`: (Optional) Default: `false`. When set to `true` values for Zabbix server will not be written and frontend gets values from database to connect to active cluster node. Set `true` when operating Zabbix servers in a cluste (only >=6.0).
* `zabbix_saml_idp_crt`: (Optional) The path to the certificate of the Identity Provider used for SAML authentication
* `zabbix_saml_sp_crt`: (Optional) The path to the public certificate of Zabbix as Service Provider
* `zabbix_saml_sp_key`: (Optional) The path to the private certificate of Zabbix as Service Provider
* `zabbix_web_custom_zabbix_conf_php`: (Optional) Any custom php options appended to zabbix.conf.php

#### Apache/Nginx Configuration

`zabbix_api_server_url` and `zabbix_url_aliases` were renamed to `zabbix_web_vhost_name` and `zabbix_web_vhost_aliases`. The old names still work but are deprecated and will be removed in community.zabbix 5.0.0; the role prints a notice when one is set.

* `zabbix_web_vhost_name`: The host name the virtual host answers to (`ServerName` / `server_name`). Default: `zabbix.example.com`; set it to your frontend's host name. For example, see "Example Playbook".
* `zabbix_web_vhost_aliases`: A list of aliases (extra host names) for the Apache or nginx virtual host.
* `zabbix_web_vhost_listen_ip`: On which interface the Apache Virtual Host is available.
* `zabbix_web_vhost_port`: The port on which Zabbix HTTP vhost is running.
* `zabbix_web_vhost_tls_port`: The port on which Zabbix HTTPS vhost is running.
* `zabbix_web_max_execution_time`: PHP max execution time
* `zabbix_web_memory_limit`: PHP memory limit
* `zabbix_web_post_max_size`: PHP maximum post size
* `zabbix_web_upload_max_filesize`: PHP maximum file size
* `zabbix_web_max_input_time`:
* `zabbix_web_tls`: If the Apache vhost should be configured with TLS encryption or not.
* `zabbix_web_redirect`: If a redirect should take place from HTTP to HTTPS
* `zabbix_web_tls_crt`: The path to the TLS certificate file.
* `zabbix_web_tls_key`: The path to the TLS key file.
* `zabbix_web_tls_chain`: The path to the TLS certificate chain file.
* `zabbix_web_SSLPassPhraseDialog`: Type of pass phrase dialog for encrypted private keys.
* `zabbix_web_ssl_session_cache`: Type of the global/inter-process SSL Session Cache
* `zabbix_web_ssl_session_cache_timeout`: Number of seconds before an SSL session expires in the Session Cache
* `zabbix_web_SSLCryptoDevice`: Enable use of a cryptographic hardware accelerator
* `zabbix_apache_custom_includes`: Configure custom includes. Default: `[]`
* `zabbix_web_tls_http2`: Bool (default: `false`)
* `zabbix_web_ssl_session_protocols`: Space seperated list of ssl protocols to explicitly allow (Nginx only)
* `zabbix_web_ssl_session_prefer_server_ciphers`: (`on`/`off`)  Should server ciphers be prefered over client ciphers (Nginx only)
* `zabbix_web_ssl_session_stapling`: (`on`/`off`)  Should enable/disable stapling of OCSP responses by server (Nginx only)


When `zabbix_web_tls_crt`, `zabbix_web_tls_key` and/or `zabbix_web_tls_chain` are used, make sure that these files exists before executing this role. The Zabbix-Web role will not install the mentioned files.

See https://httpd.apache.org/docs/current/mod/mod_ssl.html for SSL* configuration options for Apache HTTPD.

#### Nginx configuration


#### PHP-FPM

The following properties are for the PHP(-FPM) configuration:

* `zabbix_php_fpm_session`: The directory where sessions will be stored. If none are provided, defaults are used.
* `zabbix_php_fpm_conf_user`: The user the PHP-FPM worker processes run as.
* `zabbix_php_fpm_conf_group`: The group the PHP-FPM worker processes run as.
* `zabbix_php_fpm_listen`: The absolute path to a socket file or ipaddress:port combination on which the zabbix PHP-FPM pool needs to listen. If none are provided, defaults are used.
* `zabbix_php_fpm_conf_listen_owner`: Default: php-fpm user. The user that owns the pool socket file, controlling which web server process can connect to the pool.
* `zabbix_php_fpm_conf_listen_group`: (Optional) The group that owns the pool socket file.


The following values can be used to tune php-fpm for better performance on the frontend:

* `zabbix_web_php_fpm_mode`: Set the mode the php process management will work in. Available dynamic, static, ondemand - default: dynamic
* `zabbix_web_php_fpm_max_childs`: Set maximum number of process children php-fpm can spawn - default: 50
* `zabbix_web_php_fpm_start_servers`: The number of child process to be spawned on start. default: 5
* `zabbix_web_php_fpm_min_spare_servers`: The minimum number of idle child processes PHP-FPM will create. More are created if fewer than this number are available. - default: 5
* `zabbix_web_php_fpm_max_spare_servers`: The maximum number of idle child processes PHP-FPM will create. If there are more child processes available than this value, then some will be killed off. - default: 35
* `zabbix_web_php_fpm_max_requests`: The maximum number requests a single worker will process before being killed and respawn. - default: 200
* `zabbix_web_custom_php`:  Any customer php settings

##### Tunning recommendations
| Setting                              | Value                                                        |
|--------------------------------------|--------------------------------------------------------------|
| zabbix_web_php_fpm_max_childs        | (Total RAM – Memory used for Linux, DB, etc.) / process size |
| zabbix_web_php_fpm_start_servers     | Number of CPU cores x 4                                      |
| zabbix_web_php_fpm_min_spare_servers | Number of CPU cores x 2                                      |
| zabbix_web_php_fpm_max_spare_servers | Same as start_servers                                        |

### SElinux

Selinux changes will be installed based on the status of selinux running on the target system.

* `selinux_allow_httpd_can_connect_ldap`: Default: `False`. Set SELinux boolean to allow httpd to connect to LDAP.
* `selinux_allow_httpd_can_connect_zabbix`: Default: `True`. Set SELinux boolean to allow httpd to connect to zabbix.
* `selinux_allow_httpd_can_network_connect_db`: Default: `True` Set SELinux boolean to allow httpd to connect databases over the network.

### Zabbix Server

* `zabbix_server_name`: The name of the Zabbix Server.
* `zabbix_server_hostname`: The hostname on which the zabbix-server is running. Default set to: {{ inventory_hostname }}
* `zabbix_server_listenport`: On which port the Zabbix Server is available. Default: 10051

The database variables tell the frontend how to reach the Zabbix database. Each one falls back to the `zabbix_server_*` variable of the same name (for example `zabbix_web_dbuser` to `zabbix_server_dbuser`), so values set for the `zabbix_server` role also apply here. Set the `zabbix_web_*` variable to override it for the frontend only.

* `zabbix_web_database`: The type of database used. Can be: `mysql` or `pgsql`. Falls back to `zabbix_server_database`. Default: `pgsql`
* `zabbix_web_dbuser`: The database username. Falls back to `zabbix_server_dbuser`. Default: `zabbix-server`
* `zabbix_web_dbpassword`: The database user password. Falls back to `zabbix_server_dbpassword`. Default: `zabbix-server`
* `zabbix_web_dbhost`: The hostname on which the database is running. Falls back to `zabbix_server_dbhost`. Default: `localhost`
* `zabbix_web_dbport`: The database port. Falls back to `zabbix_server_dbport`. Default: `5432` for pgsql, `3306` for mysql
* `zabbix_web_dbname`: The database name. Falls back to `zabbix_server_dbname`. Default: `zabbix-server`
* `zabbix_web_dbschema`: The database schema. Falls back to `zabbix_server_dbschema`. Default: `public`
* `zabbix_web_dbencryption`: Use encryption with the database connection. Falls back to `zabbix_server_dbencryption`. Default: `false`
* `zabbix_web_dbverifyhost`: Verify the database host name against its certificate. Falls back to `zabbix_server_dbverifyhost`. Default: `false`

The following properties are related when using Elasticsearch for history storage:

* `zabbix_server_history_url`: String with url to the Elasticsearch server or a list  if the types are stored on different Elasticsearch URLs.
* `zabbix_server_history_types`: List of history types to store in Elasticsearch.

See the following links for more information regarding Zabbix and Elasticsearch
https://www.zabbix.com/documentation/3.4/manual/appendix/install/elastic_search_setup
https://www.zabbix.com/documentation/4.0/manual/appendix/install/elastic_search_setup

### Zabbix Frontend Encrypt
Supported as of Zabbix 7.4.

* `zabbix_server_tls_active`: 0 = unencrypted, 1 = active.
* `zabbix_server_tls_ca_file`: Path to the CA certificate file.
* `zabbix_server_tls_key_file`: Path to the key file.
* `zabbix_server_tls_cert_file`: Path to the certificate file.
* `zabbix_server_tls_certificate_issuer`: Allowed frontend certificate issuer. Optional.
* `zabbix_server_tls_certificate_subject`: Allowed frontend certificate subject. Optional.

https://www.zabbix.com/documentation/7.4/en/manual/introduction/whatsnew#tls-encryption-between-frontend-and-server
https://www.zabbix.com/documentation/7.4/en/manual/appendix/install/frontend_encrypt

### APM

For Zabbix 8.0 and later, `zabbix_web_telemetry_providers` configures `$TELEMETRY_PROVIDERS` in `zabbix.conf.php`. Define it as a list of dictionaries, which the role renders directly as a PHP array. Its default is an empty list, which leaves the frontend using the global data source configured in **Administration > Data source**.

This role configures the frontend connection only. ClickHouse, its databases and its users must already exist. Use the [server role](ZABBIX_SERVER_ROLE.md#apm) to initialize missing history and telemetry schemas, controlled by `zabbix_server_database_telemetry_sqlload`.

Configure one provider with `provider: clickhouse` and its HTTP or HTTPS `url`. Optional keys include `db`, `username`, `password`, `ssl_cert_file`, `ssl_key_file`, `ssl_key_password`, `ssl_verify_peer`, `ssl_verify_host`, `ssl_ca_location`, `ssl_ca_file` and `vault_path`. Use YAML booleans for `ssl_verify_peer` and `ssl_verify_host`. Vault authentication requires an existing frontend Vault configuration; do not combine `vault_path` with username/password authentication. See the [frontend configuration reference](https://www.zabbix.com/documentation/8.0/en/manual/web_interface/frontend_conf_params#telemetry_providers).

```yaml
- hosts: zabbix-web
  roles:
    - role: community.zabbix.zabbix_web
      zabbix_web_version: "8.0"
      zabbix_web_telemetry_providers:
        - provider: clickhouse
          url: http://clickhouse.example.com:8123
          db: zabbixapm
          username: zabbix
          password: "{{ clickhouse_password }}"
```

ClickHouse, its user and telemetry schema must already exist, and the PHP cURL extension must be installed. The role does not install or manage ClickHouse. Configure the server connection separately using `zabbix_server_telemetryprovider` in the [zabbix_server role](ZABBIX_SERVER_ROLE.md#apm), or configure a shared global data source. These connection settings do not enable telemetry ingestion.

## proxy

When the target host does not have access to the internet, but you do have a proxy available then the following properties needs to be set to download the packages via the proxy:

* `zabbix_http_proxy`
* `zabbix_https_proxy`

## Tags

The majority of tasks within this role are tagged as follows:

* `install`:  Tasks associated with the installation of software.
* `dependencies`:  Installation tasks related to dependencies that aren't part of the core zabbix installation.
* `database`: Tasks associated with the installation or configuration of the database.
* `api`:  Tasks associated with using the Zabbix API to connect and modify the Zabbix server.
* `config`:  Tasks associated with the configuration of Zabbix or a supporting service.
* `service`:  Tasks associated with managing a service.

# Example Playbook

There are two ways of using the zabbix-web:

* Single instance
* Multi host setup

## Single instance

When there is one host running both Zabbix Server and the Zabbix Web (Running MySQL as database):

```yaml
- hosts: zabbix-server
  become: yes
  roles:
    - role: geerlingguy.apache
    - role: geerlingguy.php
    - role: community.zabbix.zabbix_server
      zabbix_server_database: mysql
      zabbix_server_dbport: 3306
    - role: community.zabbix.zabbix_web
      zabbix_web_vhost_name: zabbix.mydomain.com
      zabbix_web_database: mysql
      zabbix_web_dbport: 3306
```

## Multi host setup

This is a two host setup. On one host (Named: "zabbix-server") the Zabbix Server is running, and the other host (Named: zabbix-web) runs Zabbix Web (with MySQL as database):

```yaml
- hosts: zabbix-server
  become: yes
  roles:
    - role: community.zabbix.zabbix_server
      zabbix_server_database: mysql
      zabbix_server_dbport: 3306

- hosts: zabbix-web
  become: yes
  roles:
    - role: geerlingguy.apache
    - role: geerlingguy.php
    - role: community.zabbix.zabbix_web
      zabbix_web_vhost_name: zabbix.mydomain.com
      zabbix_server_hostname: zabbix-server
      zabbix_web_database: mysql
      zabbix_web_dbport: 3306
```

## Adding Environment Variables for zabbix_web

Sometimes you need to add environment variables to your
zabbix.conf.php, for example to add LDAP CA certificates. To do this add a `zabbix_web_env` dictionary:

```yaml
- hosts: zabbix-web
  become: yes
  roles:
    - role: geerlingguy.apache
    - role: geerlingguy.php
      php_memory_limit: "128M"
      php_max_execution_time: "300"
      php_upload_max_filesize: "256M"
      php_packages:
        - php
        - php-fpm
        - php-apcu
    - role: geerlingguy.apache-php-fpm
    - role: community.zabbix.zabbix_web
      zabbix_web_vhost_name: zabbix.mydomain.com
      zabbix_server_hostname: zabbix-server
      zabbix_web_database: mysql
      zabbix_web_dbport: 3306
      zabbix_web_env:
        LDAPTLS_CACERT: /etc/ssl/certs/ourcert.pem
```

## Using Elasticsearch for history storage

To use Elasticsearch for history storage you need to configure the `zabbix_server_history_url` and `zabbix_server_history_types`. You will also need to configure Elasticsearch
in the zabbix_server role.

Zabbix can store the following history types
in Elasticsearch:
* Numeric (unsigned) - `uint`
* Numeric (float) - `dbl`
* Character - `str`
* Log - `log`
* Text - `text`

To store all history types in the same history URL the following variables should be set (make sure history url points to your Elasticsearch cluster):

```
zabbix_server_history_url: "http://localhost:9200"
zabbix_server_history_types:
  - 'str'
  - 'text'
  - 'log'
  - 'uint'
  - 'dbl'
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
