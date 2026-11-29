# Audit log retention

`MISP.audit_log_retention_days` accepts an integer from 0 (default, disabled) to 1825. Records older than local midnight minus the configured number of calendar days are deleted. Other logs are unaffected. Keep web, scheduler and worker PHP timezones consistent.

When enabled, the native scheduler automatically creates a daily retention task starting at the next 03:00 (server time), provided an enabled site administrator exists. Adjust or disable it under **Administration → Scheduled Tasks**. Existing tasks are preserved; deleted tasks are recreated while retention is enabled. Automatic provisioning assumes a single scheduler. Retention jobs inherit `MISP_SETTING_*` overrides from the default worker. Configure both scheduler and worker services and restart them.

To run manually: `app/Console/cake Admin enforceLogRetention`.

When a run commits at least 100,000 deletions, MISP logs a maintenance advisory. Successful-run advisory emails to enabled site administrators are limited to one attempt per seven days using Redis; if Redis is unavailable, only the warning is logged. Failure notifications are not rate-limited. Deletion is permanent. Freed database space can be reused but may not be returned to the filesystem. To reclaim disk space where supported, run `OPTIMIZE TABLE audit_logs;` on MariaDB/MySQL or `VACUUM FULL audit_logs;` on PostgreSQL in the MISP database during a maintenance window. These operations may require additional disk space and disrupt database access. Changes to the policy take effect on the next run. Failures are logged and administrator notification is attempted; previously committed batches remain deleted.

**Upgrade note:** The migration adds an index on `audit_logs.created`. On large tables, allow sufficient time and disk space. Do not remove the index if schema diagnostics report it before the schema snapshot is regenerated.
