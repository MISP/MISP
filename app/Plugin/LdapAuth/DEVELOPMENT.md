# LdapAuth development environment

How to run MISP with this plugin against a local OpenLDAP directory, using
[misp-docker](https://github.com/MISP/misp-docker) and a
`docker-compose.override.yml`, including an Apache front-end that
authenticates users and passes their identity on in a header, for working on
header authentication (`ldapHeaderAuth`).

```
                     ┌──────────── authproxy network (fixed subnet) ─────────────┐
browser ─https :9443─► authproxy (Apache, fixed IP)                              │
                     │   basic auth against OpenLDAP, sets X-Remote-User ──┐     │
                     │                                                     ▼     │
browser ─https :443──────────────────────────────────────────────────► misp-nginx ─► misp-core (php-fpm)
                     │                                                           │      │
                     │  openldap ◄───────────────────────────────────────────────┼──────┘ ldap://openldap:1389
                     └───────────────────────────────────────────────────────────┘
```

* `https://localhost` is MISP as usual: form login, LDAP users and local accounts.
* `https://localhost:9443` goes through the proxy: the browser asks for LDAP
  credentials, and MISP logs the user in from the `X-Remote-User` header
  without showing its login form.
* The plugin is bind-mounted from your MISP checkout, so edits apply on the
  next request.

## Prerequisites

* Docker with the compose plugin.
* A misp-docker checkout for MISP 3.0 or later, configured as its README
  describes (`cp template.env .env`). The commands below run from that
  checkout; they assume it is named `misp-docker`, which makes the container
  names match the test suite's defaults.
* A MISP checkout with the branch you are working on.

The lab files go in a directory of their own inside the misp-docker checkout:

```
misp-docker/
├── .env                          (edited)
├── docker-compose.override.yml   (new)
├── ssl/cert.pem, ssl/key.pem     (new)
└── ldapauth-dev/
    ├── ldifs/00-lab.ldif
    └── authproxy/httpd.conf
```

## 1. TLS certificate

misp-nginx only serves HTTPS when `ssl/cert.pem` and `ssl/key.pem` exist. The
proxy reuses the same pair, both as its own certificate and to verify
misp-nginx.

```sh
mkdir -p ssl
openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -keyout ssl/key.pem -out ssl/cert.pem
chmod 644 ssl/cert.pem ssl/key.pem   # nginx runs unprivileged; fine for a dev key only
```

## 2. `.env`

Point MISP at HTTPS, tell compose where your MISP checkout is, and enable the
plugin. These are the settings `configure_misp.sh` writes into `LdapAuth` on
every start; all of them must be present.

```sh
BASE_URL=https://localhost

# Absolute path of the MISP checkout whose plugin you are working on
MISP_SRC=/path/to/MISP

LDAPAUTH_ENABLE=true
LDAPAUTH_LDAPSERVER="ldap://openldap:1389"
LDAPAUTH_LDAPDN="dc=example,dc=com"
LDAPAUTH_LDAPREADERUSER="cn=reader,dc=example,dc=com"
LDAPAUTH_LDAPREADERPASSWORD="readerpassword"
LDAPAUTH_LDAPSEARCHFILTER="(objectClass=inetOrgPerson)"
LDAPAUTH_LDAPSEARCHATTRIBUTE="mail"
LDAPAUTH_LDAPEMAILFIELD="mail"
LDAPAUTH_LDAPNETWORKTIMEOUT=-1
LDAPAUTH_LDAPPROTOCOL=3
LDAPAUTH_LDAPALLOWREFERRALS=false
LDAPAUTH_STARTTLS=false
LDAPAUTH_MIXEDAUTH=true
LDAPAUTH_LDAPDEFAULTORGID=1
LDAPAUTH_LDAPDEFAULTROLEID=3
LDAPAUTH_UPDATEUSER=true
LDAPAUTH_DEBUG=false
LDAPAUTH_LDAPTLSREQUIRECERT="LDAP_OPT_X_TLS_ALLOW"
LDAPAUTH_LDAPTLSCUSTOMCACERT=false
LDAPAUTH_LDAPTLSCRLCHECK="LDAP_OPT_X_TLS_CRL_NONE"
LDAPAUTH_LDAPTLSPROTOCOLMIN="LDAP_OPT_X_TLS_PROTOCOL_TLS1_2"
```

`LDAPAUTH_MIXEDAUTH=true` keeps the local admin account working alongside
LDAP users.

`LDAPAUTH_LDAPDN` is the directory root rather than `ou=users`, because group
memberships are searched under it too and the groups live in `ou=groups`.

## 3. Directory seed: `ldapauth-dev/ldifs/00-lab.ldif`

Loaded once, when the OpenLDAP data volume is empty. All user passwords are
`password`. Log in to MISP with the **mail** value (`ldapSearchAttribute=mail`).

```ldif
dn: dc=example,dc=com
objectClass: dcObject
objectClass: organization
dc: example
o: Example

# Service account the plugin searches with (ldapReaderUser)
dn: cn=reader,dc=example,dc=com
objectClass: simpleSecurityObject
objectClass: organizationalRole
cn: reader
userPassword: readerpassword

dn: ou=users,dc=example,dc=com
objectClass: organizationalUnit
ou: users

dn: ou=groups,dc=example,dc=com
objectClass: organizationalUnit
ou: groups

# In MispAdmin and Misp; o= matches the default admin organisation's name
dn: uid=jdoe,ou=users,dc=example,dc=com
objectClass: inetOrgPerson
uid: jdoe
cn: John Doe
sn: Doe
mail: jdoe@example.com
o: ORGNAME
employeeType: admin
userPassword: password

# In Misp only
dn: uid=asmith,ou=users,dc=example,dc=com
objectClass: inetOrgPerson
uid: asmith
cn: Alice Smith
sn: Smith
mail: asmith@example.com
o: ORGNAME
employeeType: User
userPassword: password

# In no group, organisation unknown to MISP: refused once a role or
# organisation mapping is configured
dn: uid=nogroup,ou=users,dc=example,dc=com
objectClass: inetOrgPerson
uid: nogroup
cn: No Group
sn: Group
mail: nogroup@example.com
o: UnknownOrg
userPassword: password

# Two mail values, for ldapEmailField and multi-valued attributes
dn: uid=multimail,ou=users,dc=example,dc=com
objectClass: inetOrgPerson
uid: multimail
cn: Multi Mail
sn: Mail
mail: multimail@example.com
mail: multimail.alias@example.com
userPassword: password

dn: cn=MispAdmin,ou=groups,dc=example,dc=com
objectClass: groupOfNames
cn: MispAdmin
member: uid=jdoe,ou=users,dc=example,dc=com

dn: cn=Misp,ou=groups,dc=example,dc=com
objectClass: groupOfNames
cn: Misp
member: uid=jdoe,ou=users,dc=example,dc=com
member: uid=asmith,ou=users,dc=example,dc=com
member: uid=multimail,ou=users,dc=example,dc=com
```

## 4. Authenticating proxy: `ldapauth-dev/authproxy/httpd.conf`

Stands in for the Apache that performs Kerberos or SSO in front of MISP in a
real deployment. It authenticates against the same OpenLDAP with HTTP basic
auth, drops any `X-Remote-User` the client sent, and sets its own from the
authenticated user's mail.

```apache
ServerRoot "/usr/local/apache2"
ServerName localhost
Listen 9443

LoadModule mpm_event_module modules/mod_mpm_event.so
LoadModule authn_core_module modules/mod_authn_core.so
LoadModule authz_core_module modules/mod_authz_core.so
LoadModule authz_user_module modules/mod_authz_user.so
LoadModule auth_basic_module modules/mod_auth_basic.so
LoadModule ldap_module modules/mod_ldap.so
LoadModule authnz_ldap_module modules/mod_authnz_ldap.so
LoadModule headers_module modules/mod_headers.so
LoadModule proxy_module modules/mod_proxy.so
LoadModule proxy_http_module modules/mod_proxy_http.so
LoadModule ssl_module modules/mod_ssl.so
LoadModule socache_shmcb_module modules/mod_socache_shmcb.so
LoadModule unixd_module modules/mod_unixd.so
LoadModule log_config_module modules/mod_log_config.so

User www-data
Group www-data

ErrorLog /proc/self/fd/2
LogLevel warn authnz_ldap:info
LogFormat "%a %u \"%r\" %>s" lab
CustomLog /proc/self/fd/1 lab

SSLSessionCache shmcb:/tmp/ssl_scache(512000)
# Short cache, so directory changes show up quickly
LDAPCacheTTL 5
LDAPOpCacheTTL 5

<VirtualHost *:9443>
    SSLEngine on
    SSLCertificateFile /usr/local/apache2/conf/cert.pem
    SSLCertificateKeyFile /usr/local/apache2/conf/key.pem

    <Location />
        AuthType Basic
        AuthName "MISP dev SSO (log in with your mail)"
        AuthBasicProvider ldap
        AuthLDAPURL "ldap://openldap:1389/ou=users,dc=example,dc=com?mail?sub?(objectClass=inetOrgPerson)"
        AuthLDAPBindDN "cn=reader,dc=example,dc=com"
        AuthLDAPBindPassword "readerpassword"
        Require valid-user
    </Location>

    # Never forward a client-supplied identity: drop it first, then set it
    # from what Apache itself authenticated.
    RequestHeader unset X-Remote-User early
    RequestHeader set X-Remote-User "expr=%{REMOTE_USER}"

    # misp-nginx's self-signed certificate is the only trust anchor, which
    # pins it. It is issued to "localhost", not to the "misp-nginx" used
    # below, hence no name check.
    SSLProxyEngine on
    SSLProxyVerify require
    SSLProxyVerifyDepth 1
    SSLProxyCACertificateFile /usr/local/apache2/conf/cert.pem
    SSLProxyCheckPeerName off

    ProxyPreserveHost On
    ProxyPass        / https://misp-nginx:8443/
    # MISP builds redirects from BASE_URL: keep the browser on the proxy.
    # The first URL must be BASE_URL with a trailing slash.
    ProxyPassReverse / https://localhost/
    ProxyPassReverse / https://misp-nginx:8443/
</VirtualHost>
```

## 5. `docker-compose.override.yml`

```yaml
services:
  misp-core:
    depends_on:
      openldap:
        condition: service_healthy
    volumes:
      # The plugin under development
      - "${MISP_SRC:?set MISP_SRC in .env}/app/Plugin/LdapAuth:/var/www/MISP/app/Plugin/LdapAuth:ro"

  misp-nginx:
    networks:
      - default
      - authproxy

  openldap:
    image: bitnamilegacy/openldap:2.6
    ports:
      - "127.0.0.1:1389:1389"
    networks:
      - default
      - authproxy   # the proxy authenticates against it too
    volumes:
      - ./ldapauth-dev/ldifs:/ldifs:ro
    environment:
      LDAP_ROOT: dc=example,dc=com
      LDAP_ADMIN_USERNAME: admin
      LDAP_ADMIN_PASSWORD: adminpassword
      LDAP_CUSTOM_LDIF_DIR: /ldifs
    healthcheck:
      test: ["CMD", "ldapsearch", "-x", "-H", "ldap://localhost:1389", "-b", "dc=example,dc=com", "-s", "base", "dn"]
      interval: 3s
      timeout: 3s
      retries: 20

  authproxy:
    image: httpd:2.4
    restart: always
    ports:
      - "127.0.0.1:9443:9443"
    networks:
      authproxy:
        ipv4_address: 172.31.99.10   # the address ldapHeaderAuthTrustedProxies trusts
    volumes:
      - ./ldapauth-dev/authproxy/httpd.conf:/usr/local/apache2/conf/httpd.conf:ro
      - ./ssl/cert.pem:/usr/local/apache2/conf/cert.pem:ro
      - ./ssl/key.pem:/usr/local/apache2/conf/key.pem:ro
    depends_on:
      openldap:
        condition: service_healthy
      misp-nginx:
        condition: service_started

networks:
  authproxy:
    ipam:
      config:
        - subnet: 172.31.99.0/24   # pick another if this one is in use on your host
```

Why it is laid out this way:

* **authproxy is only on the `authproxy` network.** Its address as seen by
  misp-nginx has to be the fixed `172.31.99.10`. If it were also on
  `default`, it could reach misp-nginx through that network instead, from an
  address nobody configured.
* **openldap is on both networks,** so the proxy can reach it without joining
  `default`.
* **misp-nginx passes the TCP peer to PHP as `REMOTE_ADDR`:** the proxy for
  requests through `:9443`, the network gateway for requests from your
  browser to `:443`. This is what the plugin checks.

## 6. Start

```sh
docker compose up -d
docker compose logs -f misp-core     # wait for "Starting PHP FPM"
```

Check the directory and the plugin configuration:

```sh
ldapsearch -x -H ldap://127.0.0.1:1389 -D cn=reader,dc=example,dc=com -w readerpassword \
  -b dc=example,dc=com '(member=uid=jdoe,ou=users,dc=example,dc=com)' cn
docker compose exec misp-core php -r 'require "/var/www/MISP/app/Config/config.php";
  echo json_encode(["auth" => $config["Security"]["auth"], "LdapAuth" => $config["LdapAuth"]], JSON_PRETTY_PRINT), "\n";'
```

`Security.auth` must be `["LdapAuth.Ldap"]`.

Form login: open `https://localhost`, accept the certificate warning, and log
in as `jdoe@example.com` / `password`. The first login creates the MISP user.

To return the directory to the seed (for example after `ldapmodify`
experiments), recreate openldap with a fresh data volume:

```sh
docker compose up -d --force-recreate --renew-anon-volumes openldap
```

## 7. Settings beyond the environment variables

Most of the plugin's settings (`ldapRoleGroupMapping`, `ldapOrgField`,
`ldapHeaderAuth`, ...) have no environment variable. Write them into
`config.php` with the helper the image already uses:

```sh
modify() { docker compose exec misp-core php /var/www/MISP/tests/modify_config.php modify "{\"LdapAuth\": $1}"; }
unset_keys() { docker compose exec misp-core php /var/www/MISP/tests/modify_config.php unset "$1"; }

modify '{"ldapRoleGroupMapping": {"MispAdmin": "admin", "Misp": "User"}}'
unset_keys '["LdapAuth.ldapRoleGroupMapping"]'
```

They apply on the next request and survive restarts: the entrypoint merges
its own settings into `config.php` rather than replacing it. `modify` merges
recursively too, so to change the keys of a mapping, or their order (which
decides the winner for users in several mapped groups), `unset` it first.

Scenarios the seed covers:

| Settings | Expected |
|---|---|
| defaults | everyone in the directory logs in, as role 3 in organisation 1 |
| `{"ldapRoleGroupMapping": {"MispAdmin": "admin", "Misp": "User"}}` | jdoe admin, asmith and multimail User, nogroup refused |
| `{"ldapRoleField": "employeeType", "ldapOrgField": "o"}` | jdoe admin, asmith User, nogroup refused (unknown organisation) |
| `{"ldapOrgGroupMapping": {"Misp": "ORGNAME"}}` | nogroup refused |
| `{"ldapEmailField": ["mail"]}` with multimail | first `mail` value used |

The `memberOf` and nested-group settings are Active Directory oriented. This
OpenLDAP has no memberOf overlay, so they exercise the "not available" paths
only.

The plugin logs to `app/tmp/logs/error.log` (and `debug.log` at debug level):

```sh
docker compose exec misp-core sh -c 'tail -f app/tmp/logs/error.log | grep LdapAuth'
```

Set `LDAPAUTH_DEBUG=true` in `.env` and run `docker compose up -d misp-core`
for libldap tracing.

## 8. Header authentication through the proxy

Enable it, trusting only the proxy's fixed address:

```sh
modify '{"ldapHeaderAuth": true, "ldapHeaderAuthHeader": "X-Remote-User", "ldapHeaderAuthTrustedProxies": ["172.31.99.10"]}'
```

Open `https://localhost:9443` in a private window and answer the browser's
prompt with `jdoe@example.com` / `password`: MISP shows no login form. Logging
out of MISP logs you straight back in, because the browser re-sends its basic
credentials; use a new private window to switch users.

The checks that matter, from the command line. Use HTML pages: `.json` URLs
are authenticated by API key only and answer 403 whatever the session, so they
tell you nothing here.

```sh
# 1. Through the proxy: logged in as jdoe
curl -sk -u jdoe@example.com:password https://localhost:9443/users/view/me | grep -o jdoe@example.com | head -1

# 2. Through the proxy with a forged header: still asmith, the proxy replaced it
curl -sk -u asmith@example.com:password -H 'X-Remote-User: jdoe@example.com' \
  https://localhost:9443/users/view/me | grep -oE '(jdoe|asmith)@example.com' | head -1

# 3. Straight to misp-nginx with a forged header: redirected to the login form
curl -sk -o /dev/null -w '%{http_code} %{redirect_url}\n' \
  -H 'X-Remote-User: jdoe@example.com' https://localhost/users/view/me
```

Request 3 is logged as `Ignoring the authentication header for 'jdoe@example.com':
the request came from '<gateway>' (per REMOTE_ADDR), which is not in
ldapHeaderAuthTrustedProxies`. The gateway address is the reason not to trust
the whole subnet: every request from the host comes from it, so trusting
`172.31.99.0/24` would let anyone log in as anyone. Try it, and request 3
logs in as jdoe.

### nginx real_ip and `ldapHeaderAuthProxyAddrVariable`

With `NGINX_X_FORWARDED_FOR=true`, misp-nginx replaces `REMOTE_ADDR` with the
client address from `X-Forwarded-For`. The proxy is no longer recognised and
header logins fail. nginx keeps the connecting address in
`$realip_remote_addr`; `ldapHeaderAuthProxyAddrVariable` tells the plugin
which server variable it is passed in.

misp-docker images that predate passing it need it added. Mount an edited
copy of nginx's stock `fastcgi_params`, which the PHP location includes:

```sh
docker compose exec misp-nginx cat /etc/nginx/fastcgi_params > ldapauth-dev/fastcgi_params
grep -q REALIP_REMOTE_ADDR ldapauth-dev/fastcgi_params || \
  echo 'fastcgi_param  REALIP_REMOTE_ADDR $realip_remote_addr;' >> ldapauth-dev/fastcgi_params
```

```yaml
  misp-nginx:
    volumes:
      - ./ldapauth-dev/fastcgi_params:/etc/nginx/fastcgi_params:ro
```

Reproduce the failure, then fix it:

```sh
NGINX_X_FORWARDED_FOR=true NGINX_SET_REAL_IP_FROM=172.31.99.10 docker compose up -d misp-nginx
# :9443 now refused: "came from '<gateway>' (per REMOTE_ADDR)"
modify '{"ldapHeaderAuthProxyAddrVariable": "REALIP_REMOTE_ADDR"}'
# :9443 works again; request 3 above, even with
# -H 'X-Forwarded-For: 172.31.99.10' added, is still refused

unset_keys '["LdapAuth.ldapHeaderAuthProxyAddrVariable"]'
docker compose up -d misp-nginx    # real_ip off again
```

misp-docker versions that map `LDAPAUTH_LDAPHEADERAUTHPROXYADDRVARIABLE` can
set it from `.env` instead of `modify`:

```sh
LDAPAUTH_LDAPHEADERAUTHPROXYADDRVARIABLE="REALIP_REMOTE_ADDR"
```

Then `docker compose up -d misp-core`. Mind the two ways this differs from
`modify` when switching scenarios:

* While the variable is set, every start of misp-core writes the key again,
  so `unset_keys` only lasts until the next restart.
* Removing the variable does not remove the key: an unset variable leaves
  `config.php` alone. Run `unset_keys` as well, or the key stays, and the
  test suite inherits it.

## 9. Running the test suite

`tests/ldapauth` drives this environment end to end; its README has the
details. Run it from the MISP checkout, with variables matching the setup
above:

```sh
python3 -m pip install ldap3 pytest requests

export MISP_URL=https://localhost
export MISP_CONTAINER=misp-docker-misp-core-1
export MISP_PHP_USER=               # misp-core runs as www-data already, without sudo
export LDAP_CONTAINER=misp-docker-openldap-1
export LDAP_ADMIN_PASSWORD=adminpassword
export LDAP_READER_DN=cn=reader,dc=example,dc=com
export LDAP_READER_PASSWORD=readerpassword
export MISP_LDAP_MIXED_AUTH=1
export LDAP_AUTO_MEMBEROF=0         # don't touch the directory's config
export AUTH=<admin auth key>        # optional: cleans up provisioned users

python3 -m pytest tests/ldapauth -v
```

The tests save the `LdapAuth` block before each test and restore it after.
Clear any settings you added by hand first: a test that doesn't set a key
inherits whatever is in `config.php`.

Without `AUTH`, the MISP users that successful logins create stay behind, and
the tests that need an admin key are skipped.

## Optional: Xdebug

misp-core runs as `www-data`, so the extension has to be baked into an image
of its own. Put these two files in `ldapauth-dev/xdebug/`:

`Dockerfile`:

```dockerfile
ARG BASE_IMAGE=ghcr.io/misp/misp-docker/misp-core:latest
FROM ${BASE_IMAGE}
ARG PHP_PACKAGE_VERSION=8.4
USER root
RUN apt-get update \
 && apt-get install -y --no-install-recommends php${PHP_PACKAGE_VERSION}-xdebug \
 && rm -rf /var/lib/apt/lists/*
COPY xdebug.ini /etc/php/${PHP_PACKAGE_VERSION}/mods-available/xdebug.ini
# FPM only: the background workers run on the CLI and would all connect too
RUN phpenmod -v ${PHP_PACKAGE_VERSION} -s fpm xdebug \
 && phpdismod -v ${PHP_PACKAGE_VERSION} -s cli xdebug
USER 33
```

`xdebug.ini`:

```ini
zend_extension=xdebug.so
xdebug.mode=debug
xdebug.start_with_request=yes
xdebug.client_host=host.docker.internal
xdebug.client_port=9003
xdebug.log=/tmp/xdebug.log
xdebug.log_level=3
```

And in the override:

```yaml
  misp-core:
    image: misp-core-xdebug:dev
    build:
      context: ./ldapauth-dev/xdebug
    extra_hosts:
      - "host.docker.internal:host-gateway"

  misp-nginx:
    environment:
      - "FASTCGI_READ_TIMEOUT=3600s"   # don't time out while paused on a breakpoint
```

Then `docker compose build misp-core && docker compose up -d`. Map
`/var/www/MISP/app` to your checkout's `app` directory in the IDE. Only the
bind-mounted plugin directory matches your sources; the rest of MISP comes
from the image. If the debugger never connects, check
`docker compose exec misp-core cat /tmp/xdebug.log`: a refused or timed-out
connection usually means a host firewall dropping port 9003 from the Docker
bridge.

The `build` in the override replaces the base image's, so build the base
images themselves with the override left out:
`docker compose -f docker-compose.yml build`.

## Troubleshooting

| Symptom | Look at |
|---|---|
| Login form ignores LDAP users | `Security.auth` must be `["LdapAuth.Ldap"]` (section 6) |
| `Invalid LDAP reader user credentials` | reader DN and password in `.env` against the LDIF |
| openldap has no users | the seed only loads into an empty volume: recreate with `--renew-anon-volumes` |
| `:9443` answers 500 | `docker compose logs authproxy`: "Can't contact LDAP server" means openldap is not on the `authproxy` network |
| `:9443` asks for credentials, then MISP shows its login form | plugin log: the address it reports must be in `ldapHeaderAuthTrustedProxies` |
| Redirects jump from `:9443` to `:443` | `ProxyPassReverse` must match `BASE_URL` |
| `compose up` fails with a pool overlap | the `authproxy` subnet is in use on your host: pick another and change the proxy's address to match |
