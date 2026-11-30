<?php

use PHPUnit\Framework\TestCase;

/**
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class AuditLogRetentionShellTest extends TestCase
{
    protected function setUp(): void
    {
        class_alias(AuditRetentionShellApp::class, 'App');
        class_alias(AuditRetentionShellModel::class, 'AppModel');
        class_alias(AuditRetentionShellBase::class, 'AppShell');
        class_alias(AuditRetentionShellConfig::class, 'Configure');
        class_alias(AuditRetentionShellLog::class, 'CakeLog');
        class_alias(AuditRetentionShellRegistry::class, 'ClassRegistry');
        class_alias(AuditRetentionShellRedis::class, 'RedisTool');
        if (!function_exists('__')) {
            function __($message, ...$args) { return vsprintf($message, $args); }
        }
        require_once __DIR__ . '/../Model/AuditLog.php';
        require_once __DIR__ . '/../Console/Command/AdminShell.php';
    }

    private function notificationUser()
    {
        return new class {
            public $attempts = [];
            public $messages = [];
            public function getSiteAdmins() { return [1 => 'first@example.test', 2 => 'second@example.test', 3 => 'third@example.test']; }
            public function find($type, $options) { return ['User' => ['id' => $options['conditions']['User.id']]]; }
            public function sendEmail($user, ...$args) {
                $id = $user['User']['id'];
                $this->attempts[] = $id;
                $this->messages[] = $args;
                if ($id === 1) {
                    throw new RuntimeException('injected mail failure');
                }
                return $id !== 2;
            }
        };
    }

    /** @dataProvider successCases */
    public function testSuccess(int $days, int $deleted = 7, bool $emailDisabled = false, bool $cooldown = false, bool $redisFails = false, bool $scheduled = true, bool $auditFails = false, bool $newAudit = true): void
    {
        Configure::$days = $days;
        Configure::$emailDisabled = $emailDisabled;
        ClassRegistry::$deleted = $deleted;
        RedisTool::$claimed = $cooldown;
        RedisTool::$fails = $redisFails;
        ClassRegistry::$auditFails = $auditFails;
        Configure::$newAudit = $newAudit;
        $shell = new AdminShell();
        $shell->args = $scheduled ? ['42'] : [];
        $shell->Job = new class {
            public $saved;
            public function saveProgress(...$args) {}
            public function saveStatus(...$args) { $this->saved = $args; return true; }
        };
        $shell->User = $this->notificationUser();
        $shell->enforceLogRetention();
        $this->assertNull($shell->exitCode);
        $this->assertSame($scheduled ? 42 : null, $shell->Job->saved[0]);
        $this->assertTrue($shell->Job->saved[1]);
        $this->assertSame($days ? [$days] : [], ClassRegistry::$calls);
        $this->assertStringContainsString($days ? "$deleted records deleted" : 'disabled', $shell->Job->saved[2]);
        $this->assertAuditOutcome($days > 0, $newAudit, $deleted, $scheduled, true);
        $this->assertSame($auditFails, strpos(implode("\n", CakeLog::$messages), 'Could not record audit log retention outcome') !== false);
        $advisory = $days !== 0 && $deleted >= 100000;
        $this->assertSame($advisory, strpos(implode("\n", CakeLog::$messages), 'OPTIMIZE TABLE audit_logs;') !== false);
        $this->assertSame($advisory && !$emailDisabled && !$cooldown && !$redisFails ? [1, 2, 3] : [], $shell->User->attempts);
        if ($advisory && !$emailDisabled && !$cooldown && !$redisFails) {
            $this->assertStringContainsString('VACUUM FULL audit_logs;', $shell->User->messages[0][0]);
        }
    }

    private function assertAuditOutcome(bool $expected, bool $newAudit, int $deleted, bool $scheduled, bool $success): void
    {
        $this->assertCount($expected && $newAudit ? 1 : 0, ClassRegistry::$auditEntries);
        $this->assertCount($expected && !$newAudit ? 1 : 0, ClassRegistry::$legacyEntries);
        if (!$expected) {
            return;
        }
        $outcome = $success ? 'completed' : 'failed';
        if ($newAudit) {
            $entry = ClassRegistry::$auditEntries[0];
            $this->assertSame(AuditLog::ACTION_DELETE, $entry['action']);
            $this->assertSame('AuditLog', $entry['model']);
            $this->assertSame(0, $entry['user_id']);
            $this->assertSame(0, $entry['org_id']);
            $this->assertSame(AuditLog::REQUEST_TYPE_CLI, $entry['request_type']);
            $this->assertSame([
                'retention_days' => 30,
                'cutoff' => '2026-10-31 00:00:00',
                'deleted' => $deleted,
                'job_id' => $scheduled ? 42 : null,
                'outcome' => $outcome,
            ], $entry['change']);
            $title = $entry['model_title'];
        } else {
            $entry = ClassRegistry::$legacyEntries[0];
            $this->assertSame(['SYSTEM', 'delete', 'AuditLog', 0], array_slice($entry, 0, 4));
            $title = $entry[4];
        }
        $this->assertStringContainsString($outcome, $title);
        $this->assertStringContainsString((string)$deleted, $title);
        $this->assertStringContainsString('retention: 30 days, cutoff: 2026-10-31 00:00:00', $title);
        $this->assertStringContainsString('job: ' . ($scheduled ? '42' : 'manual'), $title);
    }

    public function successCases(): array
    {
        return [[0], [30], [30, 99999], [30, 100000], [30, 100001], [30, 100000, true], [30, 100000, false, true], [30, 100000, false, false, true], [30, 0, false, false, false, false], [30, 7, false, false, false, true, true], [30, 7, false, false, false, true, false, false], [30, 0, false, false, false, false, false, false], [30, 7, false, false, false, true, true, false], [0, 0, false, false, false, true, false, false]];
    }

    /** @dataProvider notificationCases */
    public function testFailureReporting(bool $emailDisabled, bool $jobThrows, bool $scheduled, bool $enforcementFails = false, int $committed = 0, bool $newAudit = true, bool $auditFails = false): void
    {
        Configure::$emailDisabled = $emailDisabled;
        Configure::$days = $enforcementFails ? 30 : 'invalid';
        Configure::$newAudit = $newAudit;
        ClassRegistry::$auditFails = $auditFails;
        RedisTool::$claimed = true;
        ClassRegistry::$fails = $enforcementFails;
        ClassRegistry::$deleted = $committed;
        $reason = $enforcementFails ? 'injected deletion failure' : 'Retention must be an integer';
        $shell = new AdminShell();
        $shell->args = $scheduled ? ['42'] : [];
        $shell->Job = new class($jobThrows) {
            public $saved = [];
            private $throws;
            public function __construct($throws) { $this->throws = $throws; }
            public function saveProgress(...$args) {}
            public function saveStatus(...$args) {
                $this->saved = $args;
                if ($this->throws) {
                    throw new RuntimeException('injected Job failure');
                }
                return true;
            }
        };
        $shell->User = $this->notificationUser();
        $shell->enforceLogRetention();
        $this->assertSame(1, $shell->exitCode);
        $this->assertAuditOutcome($committed > 0, $newAudit, $committed, $scheduled, false);
        $this->assertSame($auditFails && $committed > 0, strpos(implode("\n", CakeLog::$messages), 'Could not record audit log retention outcome') !== false);
        $this->assertSame($scheduled ? 42 : null, $shell->Job->saved[0]);
        $this->assertFalse($shell->Job->saved[1]);
        $this->assertSame($enforcementFails ? [30] : [], ClassRegistry::$calls);
        $this->assertStringContainsString($reason, $shell->Job->saved[2]);
        $this->assertStringContainsString($reason, implode("\n", $shell->errors));
        $logs = implode("\n", CakeLog::$messages);
        $this->assertStringContainsString('Audit log retention failed', $logs);
        $this->assertSame($committed >= 100000, strpos($logs, 'OPTIMIZE TABLE audit_logs;') !== false);
        if ($jobThrows) {
            $this->assertStringContainsString('injected Job failure', $logs);
        }
        if ($emailDisabled) {
            $this->assertSame([], $shell->User->attempts);
            $this->assertStringContainsString('emailing is disabled', $logs);
        } else {
            $this->assertSame([1, 2, 3], $shell->User->attempts);
            $mail = $shell->User->messages[0][0];
            $this->assertStringContainsString('https://misp.example.test', $mail);
            $this->assertStringNotContainsString($reason, $mail);
            $this->assertSame($committed >= 100000, strpos($mail, 'VACUUM FULL audit_logs;') !== false);
            $this->assertSame($scheduled, strpos($mail, 'Background Job ID:') !== false);
            if ($scheduled) {
                $this->assertStringContainsString('Background Job ID: 42', $mail);
            }
            $this->assertStringContainsString('injected mail failure', $logs);
            $this->assertStringContainsString('administrator 2 failed', $logs);
        }
    }

    public function testCliPreservesRetentionToken(): void
    {
        $shell = new AdminShell();
        $shell->args = ['MISP.audit_log_retention_days', '1e2'];
        $shell->params = ['null' => false, 'force' => true];
        $shell->Server = new class {
            public $value;
            public function getSettingData($name) { return ['name' => $name, 'type' => 'numeric']; }
            public function serverSettingsEditValue($user, $setting, $value, $force, $cli) { $this->value = $value; return 'Rejected'; }
        };
        try {
            $shell->setSetting();
            $this->fail('Expected rejected setting');
        } catch (RuntimeException $e) {
            $this->assertSame('Rejected', $e->getMessage());
        }
        $this->assertSame('1e2', $shell->Server->value);
    }

    public function notificationCases(): array
    {
        return [[false, false, true], [false, true, true], [true, false, true], [false, false, false], [false, false, true, true], [false, false, true, true, 100000], [false, false, false, true, 10000, false], [false, false, true, true, 10000, true, true], [false, false, true, true, 10000, false, true], [false, false, true, true, 0, false]];
    }
}

class AuditRetentionShellApp
{
    public static function uses($class, $package) {}
}
class AuditRetentionShellModel {}
class AuditRetentionShellBase
{
    public $args;
    public $params;
    public $Server;
    public $Job;
    public $User;
    public $exitCode;
    public $errors = [];
    public function out($message) {}
    public function error($title, $message = '') { throw new RuntimeException($message); }
    public function err($message) { $this->errors[] = $message; }
    public function _stop($code) { $this->exitCode = $code; }
}
class AuditRetentionShellConfig
{
    public static $emailDisabled;
    public static $newAudit = true;
    public static $days = 'invalid';
    public static function read($key)
    {
        if ($key === 'MISP') {
            return ['audit_log_retention_days' => self::$days];
        }
        if ($key === 'MISP.log_new_audit') {
            return self::$newAudit;
        }
        if ($key === 'MISP.baseurl') {
            return 'https://misp.example.test';
        }
        return self::$emailDisabled;
    }
}
class AuditRetentionShellLog
{
    public static $messages = [];
    public static function write($type, $message) { self::$messages[] = $message; }
}

class AuditRetentionShellRegistry
{
    public static $calls = [];
    public static $fails = false;
    public static $deleted = 7;
    public static $auditEntries = [];
    public static $legacyEntries = [];
    public static $auditFails = false;
    public function insert(array $entry)
    {
        self::$auditEntries[] = $entry;
        if (self::$auditFails) {
            throw new RuntimeException('injected audit failure');
        }
    }
    public static function init($name) { return new self(); }
    public function createLogEntry(...$args)
    {
        self::$legacyEntries[] = $args;
        if (self::$auditFails) {
            throw new RuntimeException('injected legacy audit failure');
        }
    }
    public function enforceRetention($days, &$deleted = null, &$cutoff = null)
    {
        $cutoff = '2026-10-31 00:00:00';
        self::$calls[] = $days;
        $deleted = self::$deleted;
        if (self::$fails) {
            throw new RuntimeException('injected deletion failure');
        }
        return $deleted;
    }
}

class AuditRetentionShellRedis
{
    public static $claimed = false;
    public static $fails = false;
    public static function init() { return new self(); }
    public function set($key, $value, $options)
    {
        if (self::$fails) {
            throw new RuntimeException('Redis unavailable');
        }
        if ($key !== 'misp:audit_retention:maintenance_advisory' || $options !== ['nx', 'ex' => 604800]) {
            throw new LogicException('Unexpected cooldown');
        }
        if (self::$claimed) {
            return false;
        }
        self::$claimed = true;
        return true;
    }
}
