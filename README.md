# MISP - Threat Intelligence Sharing Platform

<img align="right" width="128" alt="MISP logo" src="./INSTALL/logos/misp-2-verti.png"/>

MISP is an open source platform for collecting, analysing and sharing threat intelligence. Incident responders, security analysts and researchers use it to connect observations across investigations and share findings with trusted partners.

A MISP **event** brings a report and its evidence together. For example, an analyst can record a suspicious email, link it to a URL and a file, and check where other teams have seen the same URL. Readers can follow the evidence in the report, and security tools can consume the structured data through the API.

[Quick start](https://circl.lu/doc/misp/quick-start/) · [MISP book](https://circl.lu/doc/misp/) · [Installation](#installation) · [Contributing](#contributing)

[![Latest release](https://badge.fury.io/gh/MISP%2FMISP.svg)](https://badge.fury.io/gh/MISP%2FMISP)
[![MISP 3.0 CI](https://img.shields.io/github/actions/workflow/status/MISP/MISP/main.yml?branch=3.0&label=3.0%20CI)](https://github.com/MISP/MISP/actions/workflows/main.yml?query=branch%3A3.0)
[![Contributors](https://img.shields.io/github/contributors/MISP/MISP.svg)](AUTHORS)
[![License](https://img.shields.io/github/license/MISP/MISP.svg)](LICENSE)
[![Localisation](https://badges.crowdin.net/misp/localized.svg)](https://crowdin.com/project/misp)

## MISP 3.0

### Follow connections with Pivot Explorer

How can you tell when three reports describe the same threat actor under different names? In this example, **Pivot Explorer** connects a domain from ThreatFox to a CIRCL report. That report and two others share the same **Callisto** galaxy cluster.

![Pivot Explorer graph linking a ThreatFox domain to a report and the Callisto cluster shared by three reports](INSTALL/screenshots/pivot-explorer.png)

You can also start from the cluster itself. Choose **Events with this tag** to list the three reports in the **Review** table, then select which ones to add to the graph.

![Callisto cluster graph with three events from CIRCL and CUDESO in the Review table](INSTALL/screenshots/pivot-explorer-callisto.png)

*Pivot Explorer screenshots from [Follow the lead: investigating across all your sources with the Pivot Explorer](https://www.misp-project.org/2026/12/15/pivot-explorer.html/) by the MISP Project team ([CC BY-SA 3.0](https://creativecommons.org/licenses/by-sa/3.0/)).*

### Review events and values

The **Overmind** interface puts the event report, distribution, sightings and publication status on the General tab. Switch tabs to inspect objects and attributes, follow correlations or review the timeline.

![MISP 3.0 event overview showing a training report, its distribution, sightings and indicator inventory](INSTALL/screenshots/event-view.png)

[Value Intelligence](https://circl.lu/doc/misp/value-intelligence/) shows where a URL, IP address or file hash appears across events you can access. In this example, three events mention the same URL. Two record it as a URL and one quotes it in a comment. You can compare the original reports, check sightings and review the evidence behind the assessment.

![Value Intelligence showing the same URL in three events, including one where it appears only in a comment](INSTALL/screenshots/value-intelligence.png)

*These two screenshots use fictional training data from the MISP book’s [event](https://circl.lu/doc/misp/using-the-system/) and [Value Intelligence](https://circl.lu/doc/misp/value-intelligence/) walkthroughs.*

### Tools for analysts

- **Assess the evidence.** [Analyst Profiles](https://circl.lu/doc/misp/analyst-profiles/) let you choose how much weight to give each signal and see how it contributes to an assessment.
- **Work across events.** Use a [collection as your workspace](docs/workspace-and-saved-graphs.md) to gather records and values as you browse. Trace relationships in **Pivot Explorer**, save a graph for a colleague or turn selected findings into a new event.
- **Search with [MispQL](docs/mispql.md).** Run read-only, SQL-like queries in the console, from the command line or through the API. Queries use the same access controls as [complex searches in `restSearch`](docs/restsearch-complex-query.md).
- **Standardise recurring reports.** [Event templates](docs/event-templates-quickstart.md) turn a form into an event with predefined attributes, objects, relationships and tags.

## Core functions

### Collect and describe intelligence

- Import MISP JSON or STIX, subscribe to feeds or extract attributes from free text. An attribute records a typed value, such as a filename. [Objects](https://www.misp-project.org/objects.html) group related attributes, such as a file’s name, size and hashes.
- Link attributes and objects directly from Markdown event reports. Classify them with [taxonomies](https://github.com/MISP/misp-taxonomies) and add context such as threat actors, malware or MITRE ATT&CK techniques with [MISP galaxies](https://www.misp-project.org/galaxy.html).
- Correlate matching attributes across events, including IP addresses within CIDR ranges. Check [warning lists](https://github.com/MISP/misp-warninglists) for potential false positives and record [sightings](https://circl.lu/doc/misp/sightings/) to tell partners what you observed.

### Collaborate and control distribution

- Share notes, opinions and relationships with other analysts. Propose corrections to another organisation’s attributes or extend its event with your own findings.
- Set the audience for an event with distribution settings and sharing groups. Restrict individual objects and attributes further when needed. Use tags to communicate handling guidance.
- Synchronise with other MISP instances. Preview how many events match your push or pull rules before saving them. Delegate publication to another organisation or sign events so recipients can verify them.

### Automate and integrate

- Use [workflows](https://circl.lu/doc/misp/workflows/) to check data, apply tags and control publication. Connect [misp-modules](https://github.com/MISP/misp-modules) for enrichment, import and export.
- Search and update records through the [REST API](https://www.misp-project.org/openapi/) or [PyMISP](https://github.com/MISP/PyMISP). Subscribe to changes through ZeroMQ or Kafka.
- Exchange data in the [MISP standard format](https://www.misp-standard.org/) or STIX. Export selected indicators as CSV, plain text, Suricata or Snort rules, or DNS response policy zones (RPZ).
- Configure roles and permissions for each community, review activity in audit logs and track trends with custom dashboards.

## Installation

- **New instance** — Choose a [deployment option](https://www.misp-project.org/download/) or follow the [3.0 installation notes](INSTALL/README.md). The installers use MariaDB. Manual installations can also use MySQL or [PostgreSQL](docs/CONFIG.postgresql.md).
- **Upgrading from 2.5** — Read the [3.0 upgrade guide](docs/UPGRADE.md) before updating the code. Plan downtime and disk space for the offline database migration.
- **Already on 3.0** — Follow the [point release update instructions](docs/UPDATE.md).

## Documentation

The [MISP book](https://circl.lu/doc/misp/) is the user guide for MISP 3.0. Start with the [first event walkthrough](https://circl.lu/doc/misp/quick-start/), explore the [API guide](https://circl.lu/doc/misp/automation/) or consult the [FAQ](https://circl.lu/doc/misp/faq/).

Download the book as a [PDF](https://circl.lu/doc/misp/book.pdf) or [EPUB](https://circl.lu/doc/misp/book.epub), or [contribute to the guide](https://github.com/MISP/misp-book).

## Website / Support

Visit the [MISP project website](https://www.misp-project.org/) for community resources and [project news](https://www.misp-project.org/news/). Ask questions on [Gitter](https://gitter.im/MISP/MISP) or follow MISP on [Mastodon](https://misp-community.org/@misp) and [X](https://twitter.com/MISPProject).

## Privacy

MISP is software that organisations operate in their own environments. Privacy
and data-protection responsibilities therefore depend on the relevant instance,
operator, processing activity, and applicable jurisdiction or sector. The GDPR
guidance is relevant only where the GDPR applies; other legal or regulatory
frameworks may apply instead of, or in addition to, it. See the
[MISP privacy statement](PRIVACY.md) for details and a reference to the
project's GDPR guidance.

## Contributing

Read the [contribution guide](CONTRIBUTING.md) and [code of conduct](code_of_conduct.md). Use [GitHub issues](https://github.com/MISP/MISP/issues) to report bugs or suggest features. For security reports, follow the [security policy](SECURITY.md).

[3.0](https://github.com/MISP/MISP/tree/3.0) is the default branch and the one used by the installers. Ongoing development takes place on [develop](https://github.com/MISP/MISP/tree/develop). The [2.5 branch](https://github.com/MISP/MISP/tree/2.5) remains available for that release series.

[![CLA FREE initiative](https://raw.githubusercontent.com/ossbase-org/ossbase.org/main/logos/cla-free-small.png)](https://ossbase.org/initiatives/cla-free/)

## License

This software is licensed under [GNU Affero General Public License version 3](https://www.gnu.org/licenses/agpl-3.0.html)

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

[![Archived by Software Heritage](https://archive.softwareheritage.org/badge/origin/https://github.com/MISP/MISP/)](https://archive.softwareheritage.org/browse/origin/?origin_url=https://github.com/MISP/MISP)
