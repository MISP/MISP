<?php

use PHPUnit\Framework\TestCase;

/**
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class AuditLogRetentionGuardsTest extends TestCase
{
    protected function setUp(): void
    {
        if (!class_exists('App', false)) {
            class_alias(RetentionGuardApp::class, 'App');
        }
        if (!class_exists('AppModel', false)) {
            class_alias(RetentionGuardModel::class, 'AppModel');
        }
        if (!function_exists('__')) {
            function __($message, ...$args) { return vsprintf($message, $args); }
        }
        foreach (['Model/Server', 'Model/SystemSetting', 'Lib/Tools/EnvSetting', 'Lib/Tools/BackgroundJobs/BackgroundJob'] as $file) {
            require_once __DIR__ . '/../' . $file . '.php';
        }
    }

    public function testForcedEditRejectsRawToken(): void
    {
        $server = (new ReflectionClass(Server::class))->newInstanceWithoutConstructor();
        $setting = ['name' => AuditLogRetentionPolicy::SETTING, 'type' => 'numeric'];
        $this->assertStringContainsString('Retention must be an integer', $server->serverSettingsEditValue('SYSTEM', $setting, '1e2', true, true));
    }

    /** @dataProvider directWrites */
    public function testDirectWriteRejectsRawToken(string $class, string $method): void
    {
        $model = (new ReflectionClass($class))->newInstanceWithoutConstructor();
        $this->expectException(InvalidArgumentException::class);
        $model->$method(AuditLogRetentionPolicy::SETTING, '1.5');
    }

    public function directWrites(): array
    {
        return [[Server::class, 'serverSettingsSaveValue'], [SystemSetting::class, 'setSetting']];
    }

    public function testEnvironmentPreservesRawTokenAndScopesForwarding(): void
    {
        $this->assertFalse(class_exists('AuditLog', false));
        $key = 'MISP_SETTING_MISP__audit_log_retention_days';
        putenv($key . '=1e2');
        putenv('RETENTION_UNRELATED_TEST=secret');
        try {
            $this->assertSame('1e2', EnvSetting::readSettings()[AuditLogRetentionPolicy::SETTING]);
            $method = new ReflectionMethod(BackgroundJob::class, 'processEnvironment');
            $method->setAccessible(true);
            $retention = new BackgroundJob(['id' => '42', 'command' => 'admin', 'args' => ['enforceLogRetention']]);
            $other = new BackgroundJob(['id' => '42', 'command' => 'admin', 'args' => ['updateGalaxies']]);
            $environment = $method->invoke($retention);
            $this->assertSame('1e2', $environment[$key]);
            $this->assertSame('42', $environment['BACKGROUND_JOB_ID']);
            $this->assertArrayNotHasKey('RETENTION_UNRELATED_TEST', $environment);
            $this->assertSame(['BACKGROUND_JOB_ID' => '42'], $method->invoke($other));
        } finally {
            putenv($key);
            putenv('RETENTION_UNRELATED_TEST');
        }
    }
}

class RetentionGuardApp
{
    public static function uses($class, $package) {}
}
class RetentionGuardModel {}
