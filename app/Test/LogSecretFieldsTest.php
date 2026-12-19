<?php
/** Run with app/Vendor/bin/phpunit app/Test/LogSecretFieldsTest.php. No DB needed. */
require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

/**
 * Every log writer masks the same secrets: the external auth key, the TOTP seed,
 * and internal user settings such as the stored OIDC refresh token.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class LogSecretFieldsTest extends TestCase
{
    protected function setUp(): void
    {
        require_once __DIR__ . '/PersonalModuleApiKeysStubs.php';
        require_once __DIR__ . '/../Model/Log.php';
        require_once __DIR__ . '/../Model/SystemSetting.php';
        Configure::reset();
    }

    private static function userModel(array $data)
    {
        $model = new class extends Model {
            public $alias = 'User';
            public $name = 'User';
            public $primaryKey = 'id';
            public $displayField = 'email';
            public $id = 7;
            public $data;
            public function schema($field = false)
            {
                return [
                    'id' => ['type' => 'integer'],
                    'email' => ['type' => 'string'],
                    'external_auth_key' => ['type' => 'text'],
                    'totp' => ['type' => 'string'],
                ];
            }
        };
        $model->data = ['User' => $data];
        return $model;
    }

    private static function settingModel(array $data)
    {
        $model = (new ReflectionClass(PersonalKeysLogModel::class))->newInstanceWithoutConstructor();
        $model->data = ['UserSetting' => $data];
        return $model;
    }

    private static function auditChanges($model, $old)
    {
        $audit = (new ReflectionClass(AuditLogBehavior::class))->newInstanceWithoutConstructor();
        $method = new ReflectionMethod(AuditLogBehavior::class, 'changedFields');
        $method->setAccessible(true);
        return $method->invoke($audit, $model, $old);
    }

    private static function legacyChange($model, array $old)
    {
        $legacy = new class extends SysLogLogableBehavior {
            public $captured;
            public function __construct() {}
            public function _saveLog(&$Model, $logData, $title = null) { $this->captured = $logData; }
        };
        $legacy->settings[$model->alias] = ['enabled' => true, 'ignore' => ['password'], 'change' => 'full', 'foreignKey' => 'model_id', 'description_ids' => false];
        $legacy->schema = ['change' => true];
        $legacy->old = $old;
        $legacy->afterSave($model, false);
        return $legacy->captured['Log']['change'];
    }

    public static function secrets(): array
    {
        return [
            'external auth key' => ['User', 'external_auth_key', null],
            'TOTP seed' => ['User', 'totp', null],
            'password' => ['User', 'password', null],
            'module credentials' => ['UserSetting', 'value', 'module_api_keys'],
            'OIDC metadata' => ['UserSetting', 'value', 'oidc'],
            'encryption key setting' => ['SystemSetting', 'value', 'Security.encryption_key'],
        ];
    }

    /**
     * @dataProvider secrets
     */
    public function testSecretsAreRecognised($model, $field, $setting)
    {
        $this->assertTrue(LogRedactionTool::isSecret($model, $field, $setting));
    }

    public static function notSecrets(): array
    {
        return [
            'e-mail' => ['User', 'email', null],
            'TOTP field name on another key' => ['User', 'totp_enabled', null],
            'ordinary user setting' => ['UserSetting', 'value', 'homepage'],
            'value without a setting' => ['UserSetting', 'value', null],
            'attribute value' => ['Attribute', 'value', null],
            'ordinary system setting' => ['SystemSetting', 'value', 'MISP.baseurl'],
        ];
    }

    /**
     * @dataProvider notSecrets
     */
    public function testOrdinaryFieldsAreNot($model, $field, $setting)
    {
        $this->assertFalse(LogRedactionTool::isSecret($model, $field, $setting));
    }

    public function testAuditLogMasksTheExternalAuthKey()
    {
        $model = self::userModel(['id' => 7, 'email' => 'new@example.org', 'external_auth_key' => 'sso-new']);
        $old = ['User' => ['id' => 7, 'email' => 'old@example.org', 'external_auth_key' => 'sso-old']];
        $changes = self::auditChanges($model, $old);
        $this->assertSame(['*****', '*****'], $changes['external_auth_key']);
        $this->assertSame(['old@example.org', 'new@example.org'], $changes['email']);
        $this->assertSame('*****', self::auditChanges($model, null)['external_auth_key']);
    }

    public function testAuditLogMasksTheOidcSettingInTheDeleteSnapshot()
    {
        $model = self::settingModel(['id' => 1, 'setting' => 'oidc', 'value' => '{"refresh_token":"rt-secret"}']);
        $this->assertSame('*****', self::auditChanges($model, null)['value']);
        $model = self::settingModel(['id' => 1, 'setting' => 'homepage', 'value' => '{"path":"/events"}']);
        $this->assertSame('{"path":"/events"}', self::auditChanges($model, null)['value']);
    }

    public function testLegacyLogMasksTheExternalAuthKeyAndTotpSeed()
    {
        $model = self::userModel(['id' => 7, 'email' => 'new@example.org', 'external_auth_key' => 'sso-new', 'totp' => 'SEEDSEEDSEED']);
        $old = ['User' => ['id' => 7, 'email' => 'old@example.org', 'external_auth_key' => 'sso-old', 'totp' => '']];
        $change = self::legacyChange($model, $old);
        $this->assertStringNotContainsString('sso-', $change);
        $this->assertStringNotContainsString('SEEDSEEDSEED', $change);
        $this->assertStringContainsString('external_auth_key (*****) => (*****)', $change);
        $this->assertStringContainsString('totp (*****) => (*****)', $change);
        $this->assertStringContainsString('email (old@example.org) => (new@example.org)', $change);
    }

    public function testLegacyLogMasksTheOidcRefreshToken()
    {
        $model = self::settingModel(['id' => 1, 'setting' => 'oidc', 'value' => '{"refresh_token":"rt-new"}']);
        $change = self::legacyChange($model, ['UserSetting' => ['id' => 1, 'setting' => 'oidc', 'value' => '{"refresh_token":"rt-old"}']]);
        $this->assertStringNotContainsString('rt-', $change);
        $this->assertStringContainsString('value (*****) => (*****)', $change);
    }

    public function testCreateLogEntryMasksTheExternalAuthKeyAndTotpSeed()
    {
        $log = new class extends Log {
            public $saved;
            public function __construct() {}
            public function create($data = [], $filterKey = false) {}
            public function save($data = null, $validate = true, $fieldList = []) { return $this->saved = $data; }
        };
        $user = ['id' => 1, 'email' => 'admin@example.org', 'Organisation' => ['name' => 'ORG']];
        $log->createLogEntry($user, 'admin_email', 'User', 7, 'User edited', [
            'external_auth_key' => ['sso-old', 'sso-new'],
            'totp' => ['', 'SEEDSEEDSEED'],
            'email' => ['old@example.org', 'new@example.org'],
        ]);
        $change = $log->saved['Log']['change'];
        $this->assertStringNotContainsString('sso-', $change);
        $this->assertStringNotContainsString('SEEDSEEDSEED', $change);
        $this->assertStringContainsString('email (old@example.org) => (new@example.org)', $change);
    }

    public function testLogValidationMasksTheExternalAuthKey()
    {
        $log = (new ReflectionClass(Log::class))->newInstanceWithoutConstructor();
        $log->data = ['Log' => ['model' => 'User', 'change' => [
            'external_auth_key' => ['sso-old', 'sso-new'],
            'email' => ['old@example.org', 'new@example.org'],
        ]]];
        $log->beforeValidate();
        $this->assertSame('external_auth_key (*****) => (*****), email (old@example.org) => (new@example.org)', $log->data['Log']['change']);
    }
}
