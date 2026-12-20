# Event evidence review

Enable `MISP.event_evidence_review` in Server Settings to expose **Review evidence** in the event actions menu. The setting defaults to off. This is an on-demand HTML view of a single event. It reads a full event without attachment payloads or correlations only when opened.

## Review a correction

1. Open a training event with two `intelligence-judgment` objects. Link the newer one to the earlier one with `supersedes` and put the reason for the revision in the link comment. Mark supporting, contrary and contextual material with `supported-by`, `contradicted-by` and `cites`.
2. Cite the earlier judgment in an Event Report with `@[object](UUID)`, replacing UUID with its identifier. Open **Review evidence** and select the new judgment. Check the original reasoning and the report marked **Check earlier citation**. A flag requests review even if the earlier citation was deliberate. References embedded in prose without native object markup are outside this check.
3. Site administrators can preview for another local user with `/events/viewEvidence/EVENT_ID/viewAs:USER_ID`. Judgment navigation keeps that user's visibility context. Direct links to reports and objects and the note action are omitted in the preview. Check the user's actual export separately. The preview does not model a remote server's sync filters.
4. Review the report text, links and attachments for the intended audience. Document a correction using the existing report and Analyst Note tools. Review the note's distribution before saving. Keep recipient details and acknowledgments in an authorized private record. The review does not publish, send notices or record delivery.

## Optional detail

For each source passage, an `evidence-use` object can link to the judgment with `describes`, the cited report with `references` and underlying material with `based-on`. Two uses pointing to one capture show one distinct visible origin. Counts reflect explicit links in this event. They cannot establish independence or measure confidence. A `collection-scope` object linked with `describes` adds search conditions.

Only endpoints in the filtered event contribute labels. The view omits unresolved targets, deleted rows and external references. It cannot redact names repeated in otherwise visible text. Cross-event Analyst Relationships are outside the review. Disable the setting to remove the view without changing stored data.
