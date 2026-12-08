<p align="center">
  <img src="INSTALL/logos/misp-logo.png" alt="MISP logo" width="220">
</p>

<h1 align="center">MISP Threat Intelligence Sharing Platform</h1>

<p align="center">
  Open-source threat intelligence for incident responders, analysts, and sharing communities.
</p>

<p align="center">
  <a href="https://github.com/MISP/MISP/actions/workflows/main.yml?query=branch%3A3.0_wip"><img src="https://img.shields.io/github/actions/workflow/status/MISP/MISP/main.yml?branch=3.0_wip&amp;label=3.0%20CI" alt="MISP 3.0 CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue" alt="AGPL 3.0 license"></a>
</p>

<p align="center">
  <a href="#whats-new-in-30">What's new in 3.0</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#installation">Install or upgrade</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="#contributing">Contribute</a>
</p>

MISP helps teams turn indicators, observations, and incident reports into
structured intelligence. Analysts can investigate connections, collaborate
on findings, and share them with trusted partners. Security tools can consume
the same intelligence through the REST API, feeds, and standard export formats.

> [!NOTE]
> **MISP 3.0 is in early access on `3.0_wip`.** The
> [`2.5` branch](https://github.com/MISP/MISP/tree/2.5) is the current stable
> line. Read the [MISP Book upgrade walkthrough](https://circl.lu/doc/misp/upgrade-2-5-to-3-0/index.html)
> before moving an existing instance to 3.0.

## What's new in 3.0

| Feature | What you can do | MISP Book |
| --- | --- | --- |
| **Overmind interface** | Review event summaries, attributes, objects, and reports in a redesigned event view. Switch between light and dark mode and build dashboards from configurable widgets. | [General layout](https://circl.lu/doc/misp/general-layout/index.html) · [Dashboards](https://circl.lu/doc/misp/dashboards/index.html) |
| **Pivot Explorer, collections, and workspaces** | Follow connections between records, gather findings across events in a workspace, save graph layouts, and turn selected findings into an event. | [Pivot Explorer](https://circl.lu/doc/misp/using-the-system/index.html#pivot-explorer) · [Workspace investigation](https://circl.lu/doc/misp/collections/index.html#workspace-investigation) |
| **MispQL** | Use a read-only, SQL-like language to explore MISP data. The browser console can explain a query, run it, and display the results in a table. | [Querying with MispQL](https://circl.lu/doc/misp/mispql/index.html) |
| **Event templates** | Create consistent events for recurring incidents with forms that capture attributes, objects, and context. | [Event templates](https://circl.lu/doc/misp/event-templates/index.html) |
| **Attribute values and search** | Store each distinct value once, search with the `value_search` and `value_cidr` REST filters, and attach analyst notes, opinions, and relationships directly to values. | [Value intelligence](https://circl.lu/doc/misp/value-intelligence/index.html) · [Search filters](https://circl.lu/doc/misp/automation/index.html#api-search-filters) |
| **Database and migration tooling** | Track pending and failed schema changes in a migration ledger. New installations can use MariaDB, MySQL, or PostgreSQL. | [Upgrade verification](https://circl.lu/doc/misp/upgrade-2-5-to-3-0/index.html#upgrade-25-verify) · [Database requirements](https://circl.lu/doc/misp/requirements/index.html#database) |

## Screenshots

The screenshots were captured on MISP 3.0 with synthetic investigation data.

**Event overview.** Review an incident summary, sharing status, and indicator inventory.
[Event view guide](https://circl.lu/doc/misp/using-the-system/index.html#the-event-view)

![MISP event overview showing the incident summary, sharing status, and record counts](INSTALL/screenshots/3.0-event-overview.png)

**Pivot Explorer.** Explore how URLs, infrastructure, and other indicators connect in dark mode.

![Pivot Explorer in dark mode showing relationships between URLs, hosting infrastructure, and an email sender](INSTALL/screenshots/3.0-pivot-explorer.png)

**MispQL console.** Run a query against event attributes and inspect the resulting rows.

![MispQL console with a query editor, an attribute results table, and a schema sidebar](INSTALL/screenshots/3.0-mispql-console.png)

## Core functions

- **Structure intelligence.** Combine events, attributes, linked
  [objects](https://www.misp-project.org/objects.html), and Markdown reports.
  Add context with [taxonomies](https://github.com/MISP/misp-taxonomies) and
  [galaxies](https://www.misp-project.org/galaxy.html), including MITRE ATT&CK.
  [Data model](https://circl.lu/doc/misp/data-model/index.html) ·
  [Event reports](https://circl.lu/doc/misp/event-reports/index.html)
- **Investigate and enrich.** Correlate indicators across events, review
  sightings and [warning lists](https://github.com/MISP/misp-warninglists),
  and enrich findings with [MISP modules](https://github.com/MISP/misp-modules).
  [Correlation](https://circl.lu/doc/misp/correlation/index.html) ·
  [Curation and enrichment](https://circl.lu/doc/misp/curation-enrichment/index.html)
- **Collaborate and share.** Propose changes and add notes, opinions, and
  relationships. Use distribution levels and sharing groups to control what
  partners receive through instance synchronization.
  [Analyst data](https://circl.lu/doc/misp/analyst-data/index.html) ·
  [Synchronization and sharing](https://circl.lu/doc/misp/sharing/index.html)
- **Automate and integrate.** Build workflows for enrichment and publication,
  integrate through the [REST API](https://www.misp-project.org/openapi/) or
  [PyMISP](https://github.com/MISP/PyMISP), and subscribe to changes with ZeroMQ
  or Kafka. [Workflows and blueprints](https://circl.lu/doc/misp/workflows/index.html) ·
  [Automation and the API](https://circl.lu/doc/misp/automation/index.html)
- **Import and export.** Exchange intelligence in the
  [MISP Standard Format](https://www.misp-standard.org/), use
  [STIX](https://github.com/MISP/misp-stix), ingest free text, or export data
  for systems such as Suricata, Snort, and Zeek.
  [Populating events](https://circl.lu/doc/misp/using-the-system/index.html#populating-an-event-with-data) ·
  [Exporting data](https://circl.lu/doc/misp/using-the-system/index.html#exporting-data)

## Installation

- **New 3.0 instance.** Start with the [installation guide](INSTALL/README.md)
  for native installers and database requirements.
- **Upgrading from 2.5.** Follow the [3.0 upgrade guide](docs/UPGRADE.md) to
  plan the offline schema migration and update monitoring.
- **Stable releases and other deployment options.** See the
  [MISP downloads page](https://www.misp-project.org/download/).

## Documentation

- **User guide and FAQ.** [MISP Book](https://circl.lu/doc/misp/) ·
  [Quick start](https://circl.lu/doc/misp/quick-start/index.html) ·
  [FAQ](https://circl.lu/doc/misp/faq/index.html)
- **API and integrations.** [OpenAPI reference](https://www.misp-project.org/openapi/) ·
  [Complex restSearch queries](docs/restsearch-complex-query.md) ·
  [PyMISP](https://circl.lu/doc/misp/pymisp/index.html)
- **3.0 reference guides.** [Workspace and saved graphs](docs/workspace-and-saved-graphs.md) ·
  [MispQL language reference](docs/mispql.md) ·
  [Event templates quickstart](docs/event-templates-quickstart.md)
- **Project news and community.** [MISP Project](https://www.misp-project.org/) ·
  [News](https://www.misp-project.org/news/) ·
  [Mastodon](https://misp-community.org/@misp)

## Contributing

Read the [contribution guide](CONTRIBUTING.md) and
[Code of Conduct](code_of_conduct.md). Use
[GitHub Issues](https://github.com/MISP/MISP/issues) for bug reports and feature
requests, and [Crowdin](https://crowdin.com/project/misp) to help translate MISP.
See [SECURITY.md](SECURITY.md) for private vulnerability reporting.

| Branch | Purpose |
| --- | --- |
| [`3.0_wip`](https://github.com/MISP/MISP/tree/3.0_wip) | MISP 3.0 early access |
| [`2.5`](https://github.com/MISP/MISP/tree/2.5) | Current stable line |
| [`develop`](https://github.com/MISP/MISP/tree/develop) | Ongoing development |

MISP participates in the [CLA-free initiative](https://ossbase.org/initiatives/cla-free/).

## Privacy

Organisations operate their own MISP instances. Privacy and data protection
responsibilities depend on the operator, the processing activity, and the
applicable jurisdiction or sector. See the [MISP privacy statement](PRIVACY.md)
for details and GDPR guidance.

## License

MISP is licensed under the [GNU Affero General Public License version 3](LICENSE).

* Copyright (C) 2012-2026 Christophe Vandeplas
* Copyright (C) 2012 Belgian Defence
* Copyright (C) 2012 NATO / NCIRC
* Copyright (C) 2013-2026 Andras Iklody
* Copyright (C) 2015-2026 CIRCL - Computer Incident Response Center Luxembourg
* Copyright (C) 2016 Andreas Ziegler
* Copyright (C) 2018-2026 Sami Mokaddem
* Copyright (C) 2018-2026 Christian Studer
* Copyright (C) 2015-2026 Alexandre Dulaunoy
* Copyright (C) 2018-2022 Steve Clement
* Copyright (C) 2020-2026 Jakub Onderka

For more information, [the list of authors and contributors](AUTHORS) is available.
