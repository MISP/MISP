# Asynchronous bulk IOC lookup

`POST /attributes/asyncLookup` checks a long list of values, up to a million
by default, against the attributes visible to the requesting user. A
background worker does the work, so each call returns quickly.

## Enabling it

- `MISP.attribute_async_lookup_enable`: off by default.
- `MISP.background_jobs` must be on. Without it every endpoint answers 503;
  there is no inline mode.
- Limits: `MISP.attribute_async_lookup_max_values` (1000000),
  `_max_bytes` (64 MiB request body; PHP `post_max_size` and `memory_limit`
  must allow it), `_max_active_jobs` (3 queued or running jobs per user),
  `_max_jobs_per_org` (10 per organisation), `_max_jobs_total` (20 on the
  instance),
  `_ttl` (86400 seconds of retention after submission), `_chunk_size` (1000
  values per worker commit), `_min_prefix_ipv4` (8, never below 8) and
  `_min_prefix_ipv6` (32, never below 16) for submitted CIDRs,
  `_max_cidr_scans` (1000 distinct submitted networks per job looked up
  inside; host-bit variants of one network count once).

Jobs live in the MISP Redis under `misp:async_lookup:`. Every key expires.
No database schema is added.

## API

All four endpoints need an API key of a role with `perm_auth`, the same as
the other REST search APIs, and a JSON request.

| Call | Purpose |
|---|---|
| `POST /attributes/asyncLookup` `{"value": [...], "types": [...]}` | Queue a job: 202 with `id`, `status_url`, `results_url` |
| `GET /attributes/asyncLookupStatus/<id>` | Status, progress, counters |
| `GET /attributes/asyncLookupResults/<id>?offset=0&limit=10000` | NDJSON lines from `offset` (`X-Next-Offset` gives the next one) |
| `POST` or `DELETE /attributes/asyncLookupCancel/<id>` | Cancel an active job, or discard a finished job's results |

A job belongs to the user who submitted it. Any other user, site
administrators included, gets the same 404 as for a missing job. A site
administrator may still cancel any job (its id is in the jobs list), and
gets back only its id and new status.

Queued and running jobs count against the caps until they end. A job with
neither a live worker nor progress for 20 minutes once a worker started it,
or for 2 hours while still waiting in the queue, is failed
(`worker_unavailable`) when the next job is submitted, freeing its slot. Submission
errors: 400 (malformed body, unknown or excluded type), 413 (too many values,
body too large), 429 (too many active jobs for the user, the
organisation or the instance).

## Results

Each submitted value gets exactly one line, in submission order:

```
{"index":0,"value":"www.evil.com","status":"match","matches":[{"via":"domain","attribute_uuid":"...","type":"domain","category":"Network activity","to_ids":true,"event_id":"12","event_uuid":"...","stored":"evil.com"}],"domains":["evil.com"]}
{"index":1,"value":"evil.com","status":"duplicate","of":0}
{"index":2,"value":"192.0.2.300","status":"invalid","reason":"malformed_ip"}
{"index":3,"value":"x.example","status":"no_match"}
{"end":true,"status":"done","total":4,"counts":{"match":1,"no_match":1,"invalid":1,"duplicate":0,"error":0,"partial_chunks":0},"partial_reasons":[],"failed_ranges":[],"lines":4}
```

- `match`: at most 100 matches per value, lowest attribute IDs first, with
  `truncated: true` when more exist. `via` and the value in `stored`:
  - `exact`;
  - `ip_range`: an IP inside a stored CIDR, listed in `ip_ranges`;
  - `cidr_overlap`: a submitted CIDR overlapping a stored one (equal,
    containing or contained), listed in `ip_ranges`;
  - `cidr_contains`: a stored address inside a submitted CIDR, listed in
    `addresses`;
  - `domain`: a parent domain, listed in `domains`.
- `invalid` reasons: `non_string`, `empty`, `too_long` (over 4096 bytes),
  `invalid_utf8`, `control_characters`, `malformed_ip`, `malformed_cidr`,
  `cidr_too_broad` (a prefix shorter than the minimum, not looked up at
  all); a prefix with a leading zero (`/032`) is `malformed_cidr`. The value is echoed back unless it is not a string, too long or not
  UTF-8.
- `duplicate`: the same string as an earlier position. It is looked up once,
  and `of` points at the first position.
- `error` (`lookup_failed`, `aborted`): the database failed for this value
  even after a retry.
- An IP or CIDR line carries `incomplete: ["ip_ranges"]` when the stored
  CIDRs were skipped, and a CIDR line `incomplete: ["cidr_contains"]` when
  its network came after the first `_max_cidr_scans` distinct networks of
  the job: the stored addresses and the smaller stored networks inside it
  were not looked up.

The end marker follows the last line once the job is finished.

Job states: `queued`, `running`, `done`, `partial`, `failed` (with an
`error` code: `user_unavailable`, `input_expired`, `database_unavailable`,
`worker_unavailable`), `cancelled` and `expired` (past the TTL, or discarded).

A job ends `partial` when some values got `error` lines, when the owner sees
more than 100000 CIDR attributes (`ip_ranges`: containment skipped), when
CIDRs past `_max_cidr_scans` were not looked up inside (`cidr_contains`),
or when more than 2000000 matches were stored (`match_limit`). Failed chunk
ranges are listed in `failed_ranges`.

## Matching

Types:

- Every attribute type is looked up except the binary types (`attachment`,
  `malware-sample`) and the free-text, rule or key bodies (`comment`,
  `text`, `other`, `hex`, `email-body`, `email-header`, `snort`,
  `suricata`, `bro`, `zeek`, `yara`, `sigma`, `stix2-pattern`,
  `kusto-query`, `pattern-in-*`, `pgp-*-key`, `cortex`).
- `types` narrows the lookup to the listed types.

Exact matches:

- A value matches when `value1` or `value2` equals it under the database
  collation. The value is tried as given (trimmed) and in the spellings
  MISP would have stored it in for each type family. This applies the same
  refanging and normalisation as saving an attribute: lowercase hashes,
  compressed IPv6, a domain without a trailing dot and with IDN as
  punycode, `AS` prefix and asdot stripped, MAC and phone formats, and
  so on.
- Structural rules (digits only, stripped separators) apply only to values
  already shaped like that type.
- `a|b` values also match composite attributes on both components.
- The port half of `ip-src|port`, `ip-dst|port` and `hostname|port` is never
  matched on its own.

Containment:

- IP addresses also match the `ip-src`, `ip-dst`, `ip-*|port` and
  `domain|ip` CIDR attributes that contain them, IPv4 and IPv6, host bits
  ignored. These CIDR attributes are read once per job, under the owner's
  visibility, for a site administrator through the `type` index.
- CIDRs also match the stored CIDRs of those types that overlap them, and
  the stored addresses of those types inside them (the address part of the
  composite types), host bits ignored. A `/32` or `/128` is an address, as
  MISP stores it. IPv4 and IPv6 never match each other: an IPv4-mapped
  address or network (`::ffff:10.0.0.0/104`) is IPv6.
- Stored addresses are found through prefix ranges of the value indexes
  (`LIKE '10.1.%'`, the whole address for /27 to /31, the leading IPv6 groups
  in compressed form; on MySQL and MariaDB with an index hint, dropped for
  the run, like the `type` hint, when an index is missing) and checked
  numerically, so they must be stored in
  MISP's spelling (dotted IPv4, compressed IPv6). A submitted CIDR reads at
  most 10000 visible stored values, and 10000 stored networks, inside its
  prefix ranges; past that the line is `truncated` (even with no match),
  its matches the lowest IDs among those read. The ranges of up to 256
  patterns share one statement, and are read one network at a time when
  that statement would read more, so the result of a CIDR never depends on
  the rest of the job. A truncated network is read once per job.
- Domains, hostnames and URL hosts also match `domain` and `domain|ip`
  attributes of their parent domains, at label boundaries.

## Visibility

The worker loads the owner again with `User::getAuthUser()` when it starts,
or resumes, a job. A disabled or deleted user, or one whose role lost
`perm_auth`, fails the job closed. Role, organisation and sharing group
changes made after submission apply. A job submitted with a read-only API
key runs with the role that key grants, as restSearch would.

Every query, including the CIDR load and the address scans, is scoped
before it matches, so invisible attributes never count against a cap. It uses
the conditions `/attributes/restSearch` applies for that user:

- `MispAttribute::buildConditions()`: event, attribute and object
  distribution, sharing groups, own organisation, site administrator,
  `MISP.unpublishedprivate`;
- deleted attributes excluded;
- object attributes included.

As with a JSON restSearch, unpublished events are not filtered out and
`to_ids` is not required (it is reported per match). Warninglists and
proposals are not applied.

## Resilience

- Chunks commit atomically under a worker lease, so a rerun resumes after
  the last committed chunk without duplicate lines.
- After three failed chunks in a row, chunks get `aborted` lines without a
  query, except every tenth, which waits 10 seconds, reconnects and tries
  the database again; the lookup carries on once it answers.
- A status poll restarts a worker that stopped making progress, at most
  three times.
- Error details go to the MISP error log, never to the API.
