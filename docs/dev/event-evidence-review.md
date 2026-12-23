# Reviewing an event

`MISP.event_evidence_review` (off by default) adds a **Review** tab to events: a queue of the event's records and, next to it, the one that is open with its Analyst Data.

## Review state

A record is reviewed when a user marks it so. The `reviews` table holds one row per record and organisation:

| Column | |
|---|---|
| `uuid`, `org_id` | the record and the organisation that reviewed it, unique together |
| `user_id` | who reviewed it last |
| `created` | when, as a unix timestamp |

* The uuid alone identifies the record, so the state of anything with a uuid is one indexed lookup.
* The state is local to the instance. It is not synchronised or exported.
* Notes, opinions and relationships do not change it. Add them when there is something to say.
* Reviewing an object covers its attributes. This is worked out when reading: an attribute is reviewed if it or its object is. Objects stand for their attributes in the queue, and an attribute can still be opened and marked on its own.
* A record edited after its review shows as **Changed** and counts as pending. The review's `created` is compared with the record's `timestamp`. Notes have no such timestamp, so editing one drops its reviews. An event's own row is not tracked, as any change inside the event moves its timestamp.
* An edit pulled from another instance keeps the timestamp it was made with. If that is older than the local review, the record stays reviewed.
* Hard deleting a record drops its reviews.

`POST /reviews/add/<type>/<uuid>` and `POST /reviews/delete/<type>/<uuid>` change the state. The type is `Event`, `EventReport`, `Object`, `Attribute` or `Note`. Both need `perm_add` and a record the user can see; a hidden record and a missing one get the same 404.

## The tab

`EventReviewQueue` lists the event, its reports, objects, attributes outside objects, and the notes directly on any of them, in that order. It counts and pages in SQL, joined to `reviews`: an event can hold a million attributes, so never load it whole here. `/events/viewEvidence/<id>` renders the tab, or with `part=queue` or `part=record` one half of it.

A note's explicit links are grouped as supporting, contrary and cited material and as earlier and later versions, by the verb and its direction (`supported-by`, `contradicts`, `supersedes`, …). Links to records the reader cannot see are left out.

With **View as**, a site admin sees the tab, and the review state, of that user's organisation, read-only.
