# Review evidence with Analyst Data

Enable `MISP.event_evidence_review` in Server Settings. It defaults to off. Open an event and select **Review evidence** in the event actions menu. The modal starts with the event's Analyst Data. Search for a report, object, attribute or direct Note to inspect its thread.

## Example

1. On an existing event, use **Analyst data → Add note** to record a claim and its limits. For example, two publications may quote a single capture.
2. Select **Review this note**. Use **Add relationship** to link the Note to the source records. Follow either end of a visible relationship in the modal. The direction is the one the analyst recorded.
3. Add an Opinion on the Note to express agreement or disagreement and explain why. Add a reply to record an alternative interpretation. Check distribution on each entry.
4. To revise the claim while preserving its history, write a second Note on the event. Link it to the earlier Note with a Relationship such as `supersedes`. Explain the reason in the new Note. Review any affected briefings and notify recipients separately.

These are ordinary Analyst Data entries. Reading the overlay does not change anything. The standard forms save only when submitted. No template, tag, schema, API or synchronization change is required. The overlay makes no inference about confidence, independence or approval.

## Visibility and checks

The record picker uses one visible event, excluding deleted records, and Notes attached directly to its visible records. Replies and Opinions appear in the standard thread. By default both ends of a Relationship must be in the picker. Choose **Include other visible relationship targets** to resolve directly linked events, attributes, objects, reports, Collections, Galaxy clusters and Analyst Data for your account. These links open the normal record views. They do not add records to the event or the picker. Choose **Show only this event** to return to local links. **View as** always stays local because a normal record view would open under the administrator's session.

A selected Note groups explicit supporting, contrary, cited and revision links by direction. For example, an outgoing `supersedes` points to an earlier version and the same incoming link identifies a later version. Other verbs remain in the thread. A correlation creates no summary entry. Two supporting links may refer to a single acquisition. A missing link alone establishes nothing about the evidence.

Check the same event with two organisations and a restricted sharing group. A site administrator using the event's **View as** option should see the selected reader's records and Analyst Data throughout navigation, with no authoring controls. Compare with that reader's own session. Verify that a restricted endpoint, link or Note disappears when access is removed. Preview cannot simulate remote sync filters or redact text in a visible Note.


## Verify a handover on private instances

Use synthetic material and a restricted training group. Record the UUIDs, authors, timestamps, distribution and both typed endpoints of each link before testing. Include a dissent on the first Note, a correction linked to that Note and two source links, one restricted.

1. Export an event with Analyst Data enabled. Import on the second instance and check the Opinion still addresses the first Note. Verify each permitted Relationship from the correction, including direction.
2. Repeat on a clean copy using separate Analyst Data synchronisation. Check the recipient's stored records independently of the event export. A successful transfer alone cannot establish that both paths carried the same records.
3. Repeat with the restricted source withheld. Inspect the recipient's session and export for identifying labels, counts, UUIDs, prose, filenames and attachments. Inspect the review with other targets both off and on. Review the report and correction separately for inadvertent disclosure.
