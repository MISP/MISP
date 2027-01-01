<?php
App::uses('AppModel', 'Model');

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
     * Apply the retention setting to its native scheduled task.
     * Existing schedules keep their timing when the retention period changes.
     */
    public function setAuditLogRetentionEnabled(bool $enabled): void
    {
        $conditions = ['Task.type' => 'Admin', 'Task.action' => 'enforceLogRetention'];
        if (!$enabled) {
            if (!$this->deleteAll($conditions, false, false)) {
                throw new RuntimeException('Could not delete audit log retention task.');
            }
            return;
        }

        if ($this->hasAny($conditions)) {
            if (!$this->updateAll(['Task.enabled' => $this->getDataSource()->value(true, 'boolean')], $conditions)) {
                throw new RuntimeException('Could not enable audit log retention task.');
            }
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
}
