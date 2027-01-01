# Event Tag Before Save

Use the blocking `event-tag-before-save` trigger to check a proposed event tag association before it is written. For example, an administrator can require an existing local approval tag before an analyst marks an event complete.

Enable workflows and the trigger, connect **IF :: Generic** to the trigger and connect the branch to reject to **Stop execution**. Save and enable the workflow. A rejection cancels the association save and logs the workflow errors. The existing **Tag Attached After Save** trigger still handles notifications after successful writes.

## Data available to conditions

| Hash path | Meaning |
| --- | --- |
| `EventTag.tag_id` | ID of the proposed tag |
| `EventTag.name` | Stored tag name |
| `EventTag.name_lower` | Lowercase name for case-insensitive comparisons |
| `EventTag.locality` | `local` or `global`, after local-only enforcement |
| `Event.id` | Target event ID |
| `Event.initiator` | `creator` if the initiating account matches the stored event user, `different` if both IDs are known and distinct, otherwise `unknown` |
| `Event.local_tags.{n}` | Lowercase names of existing local event tags, excluding the association being updated |

Use **Equals** for a scalar field and **In** for membership in the local tag list. For decisions requiring another account, allow only `different`. The comparison uses `CurrentUserId` and `Event.user_id`. On imported events those accounts can represent automation. The comparison says nothing about the last editor or the revision reviewed.

## Scope and cost

The trigger runs synchronously on each `EventTag` save with callbacks enabled, including partial updates, imports and synchronisation. It reads the tag name, event creator and local tags only when an enabled workflow listens. Keep the blocking path short and avoid actions that save event tags recursively.

Tag removal, attribute tagging, changes to event analysis and publication are separate operations. A rule on tag attachment does not invalidate existing approvals after edits. Use the **Event Publish** trigger to check current tags again at publication.
