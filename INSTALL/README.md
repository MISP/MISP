# Install MISP 3.0

The installers below set up MISP 3.0 from the
[`3.0_wip` early-access branch](https://github.com/MISP/MISP/tree/3.0_wip).
For stable releases and other deployment options, see
[MISP downloads](https://www.misp-project.org/download/).

## Fresh installation

Choose the script for a fresh server and review its configuration variables
before running it. The [MISP Book](https://circl.lu/doc/misp/get-your-instance/index.html)
explains deployment options and walks through setup.

| Platform | Installer |
| --- | --- |
| Ubuntu 24.04 LTS | [INSTALL.ubuntu2404.sh](INSTALL.ubuntu2404.sh) |
| Debian 12 | [INSTALL.debian12.sh](INSTALL.debian12.sh) |
| Debian 13 | [INSTALL.debian13.sh](INSTALL.debian13.sh) |

See the MISP Book for step-by-step installation on
[Ubuntu 24.04](https://circl.lu/doc/misp/install-ubuntu/index.html) and
[Debian 13](https://circl.lu/doc/misp/install-debian/index.html).

### Database requirements

The native installers use MariaDB. For a manual installation, load the schema
that matches your database engine.

| Engine | Minimum version | Schema |
| --- | --- | --- |
| MariaDB | 10.11 | [MARIADB.sql](MARIADB.sql) |
| MySQL | 8.4 | [MYSQL.sql](MYSQL.sql) |
| PostgreSQL | 16 with `pg_trgm` | [POSTGRESQL.sql](POSTGRESQL.sql) |

See the [PostgreSQL installation guide](../docs/CONFIG.postgresql.md) for manual
setup and database-specific limitations.

## Upgrade an existing instance

| Starting version | Path |
| --- | --- |
| MISP 2.5 | Follow the [MISP 3.0 upgrade guide](../docs/UPGRADE.md) for the offline migration, backup and disk-space requirements, correlation rebuild, and changes to schema monitoring. |
| MISP 2.4 | Upgrade to 2.5 first. On Ubuntu 24.04, use [UPGRADE.ubuntu2404.sh](UPGRADE.ubuntu2404.sh) and rebuild `app/Config/database.php` from the 2.5 `database.default.php` template. Then follow the 3.0 upgrade guide. |

The [MISP Book upgrade walkthrough](https://circl.lu/doc/misp/upgrade-2-5-to-3-0/index.html)
covers preparation, deployment, and post-upgrade checks.

Use the [update guide](../docs/UPDATE.md) for routine maintenance on your
current release line.

## Additional configuration

- [TLS and certificates](../docs/SSL.md)
- [S/MIME notifications](../docs/CONFIG.SMIME.md)
- [S3 attachment storage](../docs/CONFIG.s3-attachments.md)
- [Elasticsearch logging](../docs/CONFIG.elasticsearch-logging.md)
- [Docker development environment](../docs/dev/docker-dev-environment.md)

Scripts and guides with an `xINSTALL` prefix are experimental. The
[published installation documentation](https://misp.github.io/MISP/) also
includes guides for older platforms.
