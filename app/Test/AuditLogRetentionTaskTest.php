<?php

use PHPUnit\Framework\TestCase;

/**
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class AuditLogRetentionTaskTest extends TestCase
{
    protected function setUp(): void
    {
        class_alias(RetentionTaskApp::class, 'App');
        class_alias(RetentionTaskModel::class, 'AppModel');
        require_once __DIR__ . '/../Model/AuditLog.php';
        require_once __DIR__ . '/../Model/Task.php';
    }

    public function testTaskLifecycle(): void
    {
        $task = new Task();
        $task->User = new class {
            public function getSiteAdmins() { return [5 => 'a', 2 => 'b']; }
        };

        $task->setAuditLogRetentionEnabled(false);
        $this->assertNull($task->saved);
        $before = time();
        $task->setAuditLogRetentionEnabled(true);
        $this->assertSame(['Task.type' => 'Admin', 'Task.action' => 'enforceLogRetention'], $task->conditions);
        $this->assertSame('Admin', $task->saved['type']);
        $this->assertSame('enforceLogRetention', $task->saved['action']);
        $this->assertSame(2, $task->saved['user_id']);
        $this->assertSame(86400, $task->saved['timer']);
        $this->assertTrue($task->saved['enabled']);
        $next = $task->saved['next_execution_time'];
        $this->assertGreaterThan($before, $next);
        $this->assertSame('03:00:00', date('H:i:s', $next));

        $task->setAuditLogRetentionEnabled(true);
        $this->assertSame(['Task.enabled' => '1'], $task->updated);
        $this->assertSame($next, $task->saved['next_execution_time']);
        $task->setAuditLogRetentionEnabled(false);
        $this->assertFalse($task->exists);
        $this->assertNull($task->saved);
    }

    /** @dataProvider failures */
    public function testTaskErrors(bool $enabled, bool $exists, array $admins, string $message): void
    {
        $task = new Task();
        $task->exists = $exists;
        $task->saveFails = true;
        $task->User = new class($admins) {
            private $admins;
            public function __construct($admins) { $this->admins = $admins; }
            public function getSiteAdmins() { return $this->admins; }
        };
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage($message);
        $task->setAuditLogRetentionEnabled($enabled);
    }

    public function failures(): array
    {
        return [
            [true, false, [], 'No enabled site administrator'],
            [true, false, [2 => 'b'], 'Could not create'],
            [true, true, [], 'Could not enable'],
            [false, true, [], 'Could not delete'],
        ];
    }

    public function testSchedulerUsesSystemIdentity(): void
    {
        class_alias(RetentionSchedulerBase::class, 'AppShell');
        class_alias(RetentionSchedulerJob::class, 'Job');
        class_alias(RetentionSchedulerQueue::class, 'BackgroundJobsTool');
        class_alias(RetentionSchedulerLog::class, 'CakeLog');
        if (!function_exists('__')) {
            function __($message, ...$args) { return vsprintf($message, $args); }
        }
        require_once __DIR__ . '/../Console/Command/SchedulerWorkerShell.php';
        $shell = new SchedulerWorkerShell();
        $worker = new ReflectionProperty(SchedulerWorkerShell::class, 'worker');
        $worker->setAccessible(true);
        $worker->setValue($shell, new class {
            public function pid() { return 42; }
            public function queue() { return 'scheduler'; }
        });
        $shell->User = new class {
            public function getAuthUser($id) { throw new LogicException('Retention must not look up its owner'); }
        };
        $shell->Job = new Job();
        $shell->Task = new Task();
        $shell->runAdminTask(['id' => 7, 'action' => 'enforceLogRetention', 'user_id' => 999]);
        $this->assertSame('SYSTEM', $shell->Job->identity);
        $this->assertSame(['enforceLogRetention', 42], $shell->queue->args);
        $this->assertSame(42, $shell->Task->saved['last_job_id']);
    }

}

class RetentionTaskApp
{
    public static function uses($class, $package) {}
}

class RetentionTaskModel
{
    public $id;
    public $exists = false;
    public $saveFails = false;
    public $saved;
    public $updated;
    public $User;
    public $conditions;
    public function getDataSource() { return $this; }
    public function value($value, $type) { return '1'; }
    public function hasAny($conditions) { $this->conditions = $conditions; return $this->exists; }
    public function create() {}
    public function save($data, $options = []) {
        $this->saved = $data;
        $this->exists = !$this->saveFails;
        return $this->exists;
    }
    public function updateAll($fields, $conditions) {
        $this->updated = $fields;
        $this->conditions = $conditions;
        return !$this->saveFails;
    }
    public function deleteAll($conditions, $cascade, $callbacks) {
        $this->conditions = $conditions;
        if ($this->saveFails) {
            return false;
        }
        $this->exists = false;
        $this->saved = null;
        return true;
    }
}

class RetentionSchedulerBase
{
    public $User;
    public $Job;
    public $Task;
    public $queue;
    public function getBackgroundJobsTool() { return $this->queue = new BackgroundJobsTool(); }
}
class RetentionSchedulerJob
{
    const WORKER_DEFAULT = 'default';
    public $identity;
    public function createJob($user, ...$args) { $this->identity = $user; return 42; }
}
class RetentionSchedulerQueue
{
    const DEFAULT_QUEUE = 'default';
    const CMD_ADMIN = 'admin';
    public $args;
    public function enqueue($queue, $command, $args, ...$rest) { $this->args = $args; }
}
class RetentionSchedulerLog
{
    public static function info($message) {}
}
