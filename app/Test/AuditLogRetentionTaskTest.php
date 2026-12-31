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
        class_alias(RetentionTaskEnv::class, 'EnvSetting');
        class_alias(RetentionTaskRegistry::class, 'ClassRegistry');
        require_once __DIR__ . '/../Model/AuditLog.php';
        require_once __DIR__ . '/../Model/Task.php';
    }

    /** @dataProvider policies */
    public function testProvisioning($days, bool $exists, array $admins, bool $saved, ?string $failure = null): void
    {
        EnvSetting::$days = $days;
        $task = new Task();
        $task->exists = $exists;
        $task->User = new class($admins) {
            private $admins;
            public function __construct($admins) { $this->admins = $admins; }
            public function getSiteAdmins() { return $this->admins; }
        };
        $task->saveFails = $failure === 'Could not create';
        if ($failure !== null) {
            $this->expectException(RuntimeException::class);
            $this->expectExceptionMessage($failure);
        }
        $before = time();
        $task->ensureAuditLogRetentionTask();
        $this->assertSame(['Task.type' => 'Admin', 'Task.action' => 'enforceLogRetention'], $task->conditions);
        if (!$saved) {
            $this->assertNull($task->saved);
            return;
        }
        $this->assertSame('Admin', $task->saved['type']);
        $this->assertSame('enforceLogRetention', $task->saved['action']);
        $this->assertSame(2, $task->saved['user_id']);
        $this->assertSame(86400, $task->saved['timer']);
        $this->assertTrue($task->saved['enabled']);
        $next = $task->saved['next_execution_time'];
        $this->assertGreaterThan($before, $next);
        $this->assertSame('03:00:00', date('H:i:s', $next));
        $task->exists = true;
        $task->saved = null;
        $task->ensureAuditLogRetentionTask();
        $this->assertNull($task->saved);
    }

    /** @dataProvider configurationCases */
    public function testConfiguration($env, $stored, array $file, int $expected): void
    {
        $dir = sys_get_temp_dir() . '/retention-' . bin2hex(random_bytes(6));
        mkdir($dir . '/Config', 0700, true);
        define('APP', $dir . '/');
        if (!defined('DS')) { define('DS', DIRECTORY_SEPARATOR); }
        $path = $dir . '/Config/config.php';
        try {
            file_put_contents($path, '<?php $config = ' . var_export(['MISP' => $file], true) . ';');
            EnvSetting::$days = $env;
            ClassRegistry::$stored = $stored;
            $method = new ReflectionMethod(Task::class, 'currentAuditLogRetentionDays');
            $method->setAccessible(true);
            $this->assertSame($expected, $method->invoke(new Task()));
        } finally {
            unlink($path);
            rmdir($dir . '/Config');
            rmdir($dir);
        }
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

    public function configurationCases(): array
    {
        $file = ['system_setting_db' => true, 'audit_log_retention_days' => 30];
        return [
            [0, '30', $file, 0],
            [60, '45', $file, 60],
            [null, '0', $file, 0],
            [null, '45', $file, 45],
            [null, false, $file, 30],
            [null, false, ['audit_log_retention_days' => 30], 30],
            [null, '45', ['system_setting_db' => false], 0],
            [null, false, [], 0],
        ];
    }

    public function policies(): array
    {
        return [[0, false, [], false], [30, true, [], false], [30, false, [5 => 'a', 2 => 'b'], true], [30, false, [], false, 'No enabled site administrator'], [30, false, [2 => 'b'], false, 'Could not create']];
    }
}

class RetentionTaskApp
{
    public static function uses($class, $package) {}
}

class RetentionTaskEnv
{
    public static $days;
    public static function readSettings() { return self::$days === null ? [] : ['MISP.audit_log_retention_days' => self::$days]; }
}

class RetentionTaskModel
{
    public $id;
    public $exists;
    public $saveFails = false;
    public $saved;
    public $User;
    public $conditions;
    public function hasAny($conditions) { $this->conditions = $conditions; return $this->exists; }
    public function create() {}
    public function save($data, $options = []) { $this->saved = $data; return !$this->saveFails; }
}

class RetentionTaskRegistry
{
    public static $stored;
    public static function init($name) { return new self(); }
    public function getSetting($setting, $default) { return self::$stored === false ? $default : json_decode(self::$stored, true, 512, JSON_THROW_ON_ERROR); }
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
