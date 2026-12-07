<?php

use PHPUnit\Framework\TestCase;

/**
 * external_auth_key reaches site admins and its own user in a session only:
 * org admins and API keys, the user's own read-only key included, get it masked.
 *
 * Loads the real UsersController under minimal stubs, one process per test.
 */
class UserExternalAuthKeyMaskTest extends TestCase
{
    private const KEY = 'sso-name-of-user-7';

    private function controller(array $me, array $role = [], $rest = false)
    {
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($c, $p = null) {} }');
        }
        if (!class_exists('Controller', false)) {
            eval('#[\AllowDynamicProperties] class Controller {}');
        }
        if (!class_exists('Configure', false)) {
            eval('class Configure {
                public static function read($key = null) { return null; }
            }');
        }
        require_once __DIR__ . '/../Controller/AppController.php';
        require_once __DIR__ . '/../Controller/UsersController.php';

        $controller = (new ReflectionClass('UsersController'))->newInstanceWithoutConstructor();
        $controller->userRole = $role + ['perm_site_admin' => false];
        $controller->Auth = new class($me) {
            private $user;
            public function __construct($user) { $this->user = $user; }
            public function user($key = null)
            {
                return $key === null ? $this->user : ($this->user[$key] ?? null);
            }
        };
        $controller->IndexFilter = new class($rest) {
            private $rest;
            public function __construct($rest) { $this->rest = $rest; }
            public function isRest() { return $this->rest; }
        };
        return $controller;
    }

    private function call($controller, $method, ...$args)
    {
        $reflection = new ReflectionMethod($controller, $method);
        $reflection->setAccessible(true);
        return $reflection->invoke($controller, ...$args);
    }

    private static function target(): array
    {
        return ['User' => ['id' => 7, 'org_id' => 1, 'external_auth_key' => self::KEY, 'password' => 'hash', 'totp' => 'seed']];
    }

    public static function maskedViewers(): array
    {
        return [
            'org admin in a session' => [['id' => 3, 'org_id' => 1], ['perm_admin' => true]],
            'org admin with a key' => [['id' => 3, 'org_id' => 1, 'logged_by_authkey' => true], ['perm_admin' => true]],
            'the user with a read-only key' => [['id' => 7, 'logged_by_authkey' => true, 'authkey_read_only' => true], []],
            'the user with a full key' => [['id' => 7, 'logged_by_authkey' => true], []],
            'another user with a matching id string' => [['id' => '8'], []],
        ];
    }

    /**
     * @dataProvider maskedViewers
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testKeyMaskedForOthersAndForKeys(array $me, array $role): void
    {
        $controller = $this->controller($me, $role);
        $payload = $this->call($controller, '__massageUserObject', self::target());
        $this->assertSame('*****', $payload['User']['external_auth_key']);
        $this->assertSame('*****', $payload['User']['password']);
        $this->assertSame('*****', $payload['User']['totp']);
        $masked = $this->call($controller, '__maskExternalAuthKey', self::target());
        $this->assertSame('*****', $masked['User']['external_auth_key']);
    }

    public static function readingViewers(): array
    {
        return [
            'site admin in a session' => [['id' => 1, 'org_id' => 1], ['perm_site_admin' => true]],
            'site admin with a key' => [['id' => 1, 'logged_by_authkey' => true], ['perm_site_admin' => true]],
            'the user in a session' => [['id' => 7], []],
            'the user in a session, id as a string' => [['id' => '7'], []],
        ];
    }

    /**
     * @dataProvider readingViewers
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testKeyShownToSiteAdminsAndToItsUserInASession(array $me, array $role): void
    {
        $controller = $this->controller($me, $role);
        $this->assertSame(self::KEY, $this->call($controller, '__maskExternalAuthKey', self::target())['User']['external_auth_key']);
        $this->assertSame(self::KEY, $this->call($controller, '__massageUserObject', self::target())['User']['external_auth_key']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testUnsetKeyStaysEmpty(): void
    {
        $controller = $this->controller(['id' => 3], ['perm_admin' => true]);
        $user = ['User' => ['id' => 7, 'external_auth_key' => '']];
        $this->assertSame('', $this->call($controller, '__maskExternalAuthKey', $user)['User']['external_auth_key']);
        $user = ['User' => ['id' => 7, 'external_auth_key' => null]];
        $this->assertNull($this->call($controller, '__maskExternalAuthKey', $user)['User']['external_auth_key']);
    }

    public static function submittedKeys(): array
    {
        return [
            // value, may read, REST, kept as submitted
            'masked value posted back by an org admin' => ['*****', false, true, false],
            'masked value posted back by a site admin' => ['*****', true, false, false],
            'empty form field over a masked key' => ['', false, false, false],
            'empty value by REST clears the key' => ['', false, true, true],
            'empty form field by a site admin clears the key' => ['', true, false, true],
            'new key from an org admin' => ['new-sso-name', false, false, true],
        ];
    }

    /**
     * @dataProvider submittedKeys
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testAdminEditKeepsTheStoredKeyUnlessReplaced($value, $mayRead, $rest, $kept): void
    {
        $controller = $this->controller(['id' => 3], ['perm_admin' => true], $rest);
        $data = ['User' => ['id' => 7, 'email' => 'u@example.org', 'external_auth_key' => $value]];
        $result = $this->call($controller, '__keepUnchangedExternalAuthKey', $data, $mayRead);
        $this->assertSame($kept, array_key_exists('external_auth_key', $result['User']));
        $this->assertSame('u@example.org', $result['User']['email']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testAdminEditWithoutTheFieldLeavesItAlone(): void
    {
        $controller = $this->controller(['id' => 3], ['perm_admin' => true]);
        $data = ['User' => ['id' => 7, 'email' => 'u@example.org']];
        $this->assertSame($data, $this->call($controller, '__keepUnchangedExternalAuthKey', $data, false));
    }
}
