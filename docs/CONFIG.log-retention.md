# Audit log retention

`MISP.audit_log_retention_days` accepts an integer from 0 (default, disabled) to 1825. Records older than local midnight minus the configured number of calendar days are deleted. Other logs are unaffected. Keep web, scheduler and worker PHP timezones consistent.

**Warning:** Deletion is permanent and may remove historical event changes from view. Back up or export any audit records that must be preserved before enabling retention. The first run may delete a large backlog; schedule it during a suitable maintenance window.

Saving a positive value through the server settings UI/API or `app/Console/cake Admin setSetting MISP.audit_log_retention_days 30` creates and enables a task, initially scheduled for the next 03:00 (server time), with a 24-hour interval. Existing retention tasks keep their timing and are enabled. Saving zero deletes all scheduled retention tasks. Adjust the timing under **Administration → Scheduled Tasks**. If the setting is saved but the task update fails, resolve the reported error and save the setting again.

Changes made directly to configuration files, database rows or environment variables do not execute the settings-change hook; manage the schedule explicitly in those cases. Retention jobs inherit `MISP_SETTING_*` overrides from the default worker. Configure both scheduler and worker services. A job already running when retention is disabled may finish; a queued job that starts after disabling performs no deletion.

To run manually: `app/Console/cake Admin enforceLogRetention`.

Successful enabled runs and failed runs that commit deletions attempt to record an event in the active audit trail with the outcome, retention period, cutoff, committed deletion count and job ID (if scheduled). Events written to `audit_logs` are subject to the same retention policy; legacy logging honours the existing database logging settings. Freed database space can be reused but may not be returned to the filesystem. To reclaim disk space where supported, run `OPTIMIZE TABLE audit_logs;` on MariaDB/MySQL or `VACUUM FULL audit_logs;` on PostgreSQL in the MISP database during a maintenance window. These operations may require additional disk space and disrupt database access. Changes to the policy take effect on the next run. Failures are logged and administrator notification is attempted; previously committed batches remain deleted.

**Upgrade note:** MISP 3.0 fresh installations already have the required `audit_logs.created` index. On an older layout without this index, complete the optional `app/Console/cake LogTables upgrade --tables audit_logs` and `app/Console/cake LogTables finish --tables audit_logs` operations before enabling retention. Retention uses the same database advisory lock as the log-table upgrade and refuses to delete while `audit_logs_legacy` exists, while the lock is held by another session, or while the timestamp index is missing. It never automatically upgrades a table or removes the legacy copy.
