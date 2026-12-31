<?php
App::uses('AppModel', 'Model');
require_once __DIR__ . '/../Lib/Tools/AuditLogRetentionPolicy.php';
App::uses('EnvSetting', 'Tools');
App::uses('SystemSetting', 'Model');

class Task extends AppModel
{
    public $recursive = -1;

    public $useTable = 'scheduled_tasks';

    public $actsAs = array(
        'Containable',
    );

    public $belongsTo = [
        'User',
        'Job' => [
            'className' => 'Job',
            'foreignKey' => 'last_job_id',
        ]
    ];

    /**
     * Provision the initial retention schedule from current configuration.
     * Only the native scheduler calls this method. Existing tasks (including
     * disabled or customised tasks) are never modified.
     */
    public function ensureAuditLogRetentionTask(): void
    {
        $conditions = ['Task.type' => 'Admin', 'Task.action' => 'enforceLogRetention'];
        if ($this->hasAny($conditions)) {
            return;
        }

        if ($this->currentAuditLogRetentionDays() === 0) {
            return;
        }

        $admins = $this->User->getSiteAdmins();
        if (!$admins) {
            throw new RuntimeException('No enabled site administrator is available for the audit log retention task.');
        }
        $now = new DateTimeImmutable();
        $next = $now->setTime(3, 0);
        if ($next <= $now) {
            $next = $now->modify('tomorrow')->setTime(3, 0);
        }
        $this->create();
        if (!$this->save([
            'type' => 'Admin',
            'action' => 'enforceLogRetention',
            'user_id' => min(array_keys($admins)),
            'timer' => 86400,
            'next_execution_time' => $next->getTimestamp(),
            'description' => 'Automated audit log retention',
            'message' => '',
            'enabled' => true,
        ], ['atomic' => false])) {
            throw new RuntimeException('Could not create audit log retention task.');
        }
    }

    /**
     * Read only the current retention setting. The scheduler is long-lived;
     * do not rely on the configuration snapshot loaded at worker startup.
     * Match ConfigLoadTask's precedence without changing global configuration.
     */
    private function currentAuditLogRetentionDays(): int
    {
        $key = AuditLogRetentionPolicy::SETTING;
        $env = EnvSetting::readSettings();
        if (array_key_exists($key, $env)) {
            return AuditLogRetentionPolicy::parseDays($env[$key]);
        }

        $path = APP . 'Config' . DS . 'config.php';
        if (function_exists('opcache_invalidate')) {
            opcache_invalidate($path, true);
        }
        require $path;
        $settings = $config['MISP'] ?? [];
        if (!empty($settings['system_setting_db'])) {
            $missing = new stdClass();
            $stored = ClassRegistry::init('SystemSetting')->getSetting($key, $missing);
            if ($stored !== $missing) {
                return AuditLogRetentionPolicy::parseDays($stored);
            }
        }
        return AuditLogRetentionPolicy::parseDays(array_key_exists('audit_log_retention_days', $settings) ? $settings['audit_log_retention_days'] : 0);
    }
}
