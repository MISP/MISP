<?php

use PHPUnit\Framework\TestCase;

/**
 * AuthKey::beforeValidate(): the validity cap never blocks revoking a key.
 * One process per test, the model loaded under minimal stubs.
 */
class AuthKeyRevocationCapTest extends TestCase
{
    private function stubs(): void
    {
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($c, $p = null) {} }');
        }
        if (!class_exists('Configure', false)) {
            eval('class Configure {
                public static $values = [];
                public static function read($key = null, $default = null) { return self::$values[$key] ?? $default; }
            }');
        }
        if (!class_exists('AppModel', false)) {
            eval('#[\AllowDynamicProperties] class AppModel {
                public $data = [];
                public $id;
                public $errors = [];
                public function invalidate($field, $message = true) { $this->errors[$field] = $message; }
            }');
        }
        if (!function_exists('__')) {
            eval('function __($s, ...$args) { return vsprintf($s, $args); }');
        }
        require_once __DIR__ . '/../Model/AuthKey.php';
    }

    private function errors(int $createdOffset, int $expirationOffset): array
    {
        $this->stubs();
        Configure::$values = ['Security.advanced_authkeys_validity' => 30];
        $now = time();
        $model = (new ReflectionClass('AuthKey'))->newInstanceWithoutConstructor();
        $model->id = 5;
        $model->data = ['AuthKey' => [
            'id' => 5,
            'created' => $now + $createdOffset,
            'expiration' => $now + $expirationOffset,
        ]];
        $model->beforeValidate();
        return $model->errors;
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testRevokingAnOldKeyNowIsNotRefused(): void
    {
        $this->assertArrayNotHasKey('expiration', $this->errors(-100 * 86400, 0));
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testExpiringAnOldKeyInThePastIsNotRefused(): void
    {
        $this->assertArrayNotHasKey('expiration', $this->errors(-100 * 86400, -60));
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testExtendingBeyondTheCapIsStillRefused(): void
    {
        $this->assertArrayHasKey('expiration', $this->errors(-10 * 86400, 25 * 86400));
    }
}
