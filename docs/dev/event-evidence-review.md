# Review evidence with Analyst Data

Enable `MISP.event_evidence_review` in Server Settings. It defaults to off. Open an event and select the **Review** tab. MISP loads the queue on demand for that event only, even in an extended view. It opens the first pending record. If everything has been reviewed, it opens the event under **Reviewed**.

## Work through a queue

* Select a count under **Pending**, **Reviewed** or **All**. Use **All records** for the whole queue or choose a row such as **Object** to narrow the results. Only record types present in the queue appear.
* Search the shortened labels or filter by Attribute type and Object type. The counts update across the entire queue as you filter. For example, choose `intelligence-judgment` and then select the Attribute type `text` to see its text fields. **Clear filters** restores the whole queue.
* Browse eight matches per page. Select a row to inspect its full label and discussion, or press Enter in the search field to open the first match. **Next pending** moves through pending matches and wraps to the first. On small screens, use **Back to queue** to return to the filters.
* The selected record stays open even when a filter or a new entry removes it from the list. Saving refreshes the tab and its counts. Filters stay in memory while switching event tabs and reset on a full page load. Search terms stay out of the URL.

### What counts as reviewed?

A row is **Reviewed** when you can see a Note or Opinion directly on it, or an outgoing Analyst Data Relationship to another visible queue record. A direct Note is also a row in its own right. A reply reviews that Note. An incoming citation, Object Reference or review of a sibling field leaves the row's status unchanged. Links outside the queue never change its totals, even when displayed in the thread.

This is a view of activity by any visible contributor. It conveys no approval, assignment, or guarantee that someone reviewed the latest version. Two readers can see different statuses. Viewing a record writes nothing. If the only qualifying entry is deleted or becomes unavailable, the row returns to **Pending**.

## Example

1. On an existing event, use **Add note** to record a claim and its limits. For example, two publications may quote a single capture.
2. Select **Review this note**. Use **Add relationship** to link the Note to the source records. Follow either end of a visible relationship on the page. The direction is the one the analyst recorded.
3. Use **Add opinion** on the Note to express agreement or disagreement and explain why. Add a reply to record an alternative interpretation. Check distribution on each entry.
4. To revise the claim while preserving its history, write a second Note on the event. Link it to the earlier Note with a Relationship such as `supersedes`. Explain the reason in the new Note. Review any affected briefings and notify recipients separately.

These are ordinary Analyst Data entries. The three buttons open the standard forms with the selected target already set. Clicking outside a form or pressing Escape leaves the draft open. Submit it to save, or choose **Discard** to return to the same queue without saving. No template, tag, schema, API or synchronization change is required. The queue makes no inference about confidence, independence or approval.

## Review the Lydora exercise

Use the [MISP book's disinformation chapter](https://github.com/MISP/misp-book/blob/main/disinformation/index.qmd) and its two unpublished training events. Keep the examples separate.

* In [the Analyst Data example](https://github.com/MISP/misp-book/blob/main/disinformation/examples/lydora-analyst-data.json), open the 10:15 correction. **Supporting material** leads to C1 and R3. R3 confirms that both publications used C1, so there is one documented acquisition. Follow **Earlier versions** to the 09:35 Note. The Opinion of 15 disputes the inference of independence. **Later versions** returns to the correction. These links come from two `supported-by` Relationships and one `supersedes` Relationship.
* In [the structured example](https://github.com/MISP/misp-book/blob/main/disinformation/examples/lydora-handover.json), select an `intelligence-judgment` Object. Expand **Attributes in this object** and select `judgment` to read the full text and its tags. Follow the Object link to inspect sibling fields. Use the event's Objects view for Object References. They do not create Analyst Data Relationships.

The queue shortens labels. Selecting an Attribute or Event Report shows the full value or report title and the visible tags attached to that record. Local tags are marked. The queue never copies these tags to a Note, sibling field or parent Object.

### Keep the questions separate

The book's source evaluation exercise asks a different question at 14:00. Check the publisher's URL and the Admiralty Scale tags on the `narrative-summary` Attribute. The issuer clarification and city log change the shutdown claim's credibility from 6 to 5. The publisher's reliability remains F. Record the reason and the next check in a Note on the Event Report. Review likelihood and confidence on that report separately from any Opinion on the Note.

When using `fimi-evidence`, attach scope and claim type to the judgment Attribute. For example, `scope="incident"` and `claim-type="appearance"` describe the observation of the notice. Assess authenticity separately. Republication alone establishes neither attribution nor effect. The queue assigns no FIMI classification.

## Visibility and checks

The review queue uses one visible event, excluding deleted records, and Notes attached directly to its visible records. Replies and Opinions appear in the standard thread. By default both ends of a Relationship must be in the queue. Choose **Include other visible relationship targets** to resolve directly linked events, attributes, objects, reports, Collections, Galaxy clusters and Analyst Data for your account. These links open the normal record views. They do not add records to the event or the queue. Choose **Show only this event** to return to local links. **View as** always stays local because a normal record view would open under the administrator's session.

A selected Note groups explicit supporting, contrary, cited and revision links by direction. For example, an outgoing `supersedes` points to an earlier version and the same incoming link identifies a later version. Other verbs remain in the thread. A correlation creates no summary entry. Two supporting links may refer to a single acquisition. A missing link alone establishes nothing about the evidence.

Check the same event with two organisations and a restricted sharing group. A site administrator using the event's **View as** option should see the selected reader's records and Analyst Data throughout navigation, with no authoring controls. Compare with that reader's own session. Verify that a restricted endpoint, link or Note disappears when access is removed. Preview cannot simulate remote sync filters or redact text in a visible Note.

## Verify a handover on private instances

**Check the recipient's Relationships even if both Notes arrived.** In a MISP 3.0.1 test, importing the original Analyst Data example with `POST /events/add` stored all six entries. A subsequent `POST /events/restSearch` with `includeAnalystData` enabled returned the two source links under `RelationshipInbound` on the Attributes and omitted `supersedes`. Importing that exported Event on a clean instance retained the Notes and Opinion but stored none of the three Relationships. A separate native Analyst Data push preserved all six entries on a shareable copy with the event and Attributes already present. The queue displays the records available locally.

Use synthetic material and a restricted training group. Record the UUIDs, authors, timestamps, distribution and both typed endpoints of each link before testing. Include a dissent on the first Note, a correction linked to that Note and two source links, one restricted.

1. Export an event with Analyst Data enabled. Import on the second instance and check the Opinion still addresses the first Note. Verify each permitted Relationship from the correction, including direction.
2. Repeat on a clean copy using separate Analyst Data synchronisation. Check the recipient's stored records independently of the event export. A successful transfer alone cannot establish that both paths carried the same records.
3. Repeat with the restricted source withheld. Inspect the recipient's session and export for identifying labels, counts, UUIDs, prose, filenames and attachments. Inspect the review with other targets both off and on. Review the report and correction separately for inadvertent disclosure.
