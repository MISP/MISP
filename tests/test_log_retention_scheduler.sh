#!/usr/bin/env bash
# Full application CI only: the disposable MariaDB instance and workers are already running.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true

sql() {
    mysql -h 127.0.0.1 --port 3306 -u misp -pblah -N -B misp -e "$1"
}
set_retention() {
    app/Console/cake Admin setSetting MISP.audit_log_retention_days "$1"
}
condition="type = 'Admin' AND action = 'enforceLogRetention'"
test "$(sql 'SELECT DATABASE()')" = misp
cleanup() {
    set_retention 0
    app/Console/cake Admin setSetting MISP.system_setting_db false
    set_retention 0
    sql "DELETE FROM audit_logs WHERE model = 'RetentionCI'"
}
trap cleanup EXIT
set_retention 0
test "$(sql "SELECT COUNT(*) FROM scheduled_tasks WHERE $condition")" = 0
test "$(sql "SELECT COUNT(*) FROM audit_logs WHERE created < DATE_SUB(CURDATE(), INTERVAL 30 DAY)")" = 0

# Exercise the same settings hook using database-backed configuration.
app/Console/cake Admin setSetting MISP.system_setting_db true
set_retention 30
test "$(sql "SELECT COUNT(*) FROM scheduled_tasks WHERE $condition AND enabled = 1 AND timer = 86400")" = 1
set_retention 0
test "$(sql "SELECT COUNT(*) FROM scheduled_tasks WHERE $condition")" = 0
app/Console/cake Admin setSetting MISP.system_setting_db false
echo "Database-backed enable and disable: passed."

set_retention 30
test "$(sql "SELECT COUNT(*) FROM scheduled_tasks WHERE $condition AND enabled = 1 AND timer = 86400 AND TIME(FROM_UNIXTIME(next_execution_time)) = '03:00:00' AND next_execution_time > UNIX_TIMESTAMP()")" = 1
task=$(sql "SELECT id FROM scheduled_tasks WHERE $condition")
if set_retention 1e2; then
    echo "Invalid retention setting was accepted."
    exit 1
fi
test "$(sql "SELECT COUNT(*) FROM scheduled_tasks WHERE $condition AND id = $task AND enabled = 1")" = 1
# Changing a positive period must not duplicate the task or discard a customised timer.
sql "UPDATE scheduled_tasks SET timer = 43200, enabled = 0 WHERE id = $task"
set_retention 31
test "$(sql "SELECT COUNT(*) FROM scheduled_tasks WHERE $condition AND id = $task AND enabled = 1 AND timer = 43200")" = 1
set_retention 0
test "$(sql "SELECT COUNT(*) FROM scheduled_tasks WHERE $condition")" = 0
set_retention 30
test "$(sql "SELECT COUNT(*) FROM scheduled_tasks WHERE $condition AND id <> $task AND enabled = 1 AND timer = 86400")" = 1
echo "Enable, positive change, disable, re-enable: passed."

# The real scheduler must enqueue the job, and the real worker must enforce the policy.
sql "INSERT INTO audit_logs (created, user_id, org_id, request_type, action, model, model_id) VALUES (DATE_SUB(CURDATE(), INTERVAL 31 DAY), 0, 0, 2, 'add', 'RetentionCI', 1), (DATE_SUB(CURDATE(), INTERVAL 30 DAY), 0, 0, 2, 'add', 'RetentionCI', 2), (NOW(), 0, 0, 2, 'add', 'RetentionCI', 3)"
sql "UPDATE scheduled_tasks SET next_execution_time = UNIX_TIMESTAMP() - 1 WHERE $condition"
job=""
for i in $(seq 1 60); do
    job=$(sql "SELECT j.id FROM scheduled_tasks t JOIN jobs j ON j.id = t.last_job_id WHERE t.type = 'Admin' AND t.action = 'enforceLogRetention' AND j.status = 4")
    if [[ -n "$job" ]]; then break; fi
    test "$(sql "SELECT COUNT(*) FROM scheduled_tasks t JOIN jobs j ON j.id = t.last_job_id WHERE t.type = 'Admin' AND t.action = 'enforceLogRetention' AND j.status = 3")" = 0
    sleep 2
done
test -n "$job"
test "$(sql "SELECT GROUP_CONCAT(model_id ORDER BY model_id) FROM audit_logs WHERE model = 'RetentionCI'")" = 2,3
echo "Scheduler and worker completed retention job $job; boundary and recent rows preserved."
set_retention 0
test "$(sql "SELECT COUNT(*) FROM scheduled_tasks WHERE $condition")" = 0
sql "INSERT INTO audit_logs (created, user_id, org_id, request_type, action, model, model_id) VALUES (DATE_SUB(CURDATE(), INTERVAL 31 DAY), 0, 0, 2, 'add', 'RetentionCI', 4)"
app/Console/cake Admin enforceLogRetention
test "$(sql "SELECT GROUP_CONCAT(model_id ORDER BY model_id) FROM audit_logs WHERE model = 'RetentionCI'")" = 2,3,4
echo "Disabled retention leaves expired rows untouched."
