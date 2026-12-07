<?php

use PHPUnit\Framework\TestCase;

/**
 * A browser session opened by the CustomAuth header or the Apache login passes
 * MISP's OTP first when the user owes one (TOTP enrolled, or e-mail OTP on). API
 * requests that carry only the header stay with the front end's authentication.
 *
 * Loads the real AppController under minimal stubs, one process per test.
 */
class CustomAuthOtpGateTest extends TestCase
{
    private const HEADER = 'HTTP_X_SSO_USER';

    private function controller(array $users, array $session = [], array $options = [])
    {
        eval('class App { public static function uses($c, $p = null) {} }');
        eval('#[\AllowDynamicProperties] class Controller {
            public $redirected = null;
            public $viewVars = [];
            public function redirect($url, $status = null, $exit = true) { $this->redirected = $url; }
            public function set($key, $value = null) { $this->viewVars[$key] = $value; }
        }');
        eval('class Configure {
            public static $values = [];
            public static function read($key = null) { return self::$values[$key] ?? null; }
            public static function check($key) { return array_key_exists($key, self::$values); }
        }');
        eval('class AuthComponent { public static $sessionKey = "Auth.User"; }');
        if (!class_exists('\OTPHP\TOTP')) {
            eval('namespace OTPHP; class TOTP {}');
        }
        require_once __DIR__ . '/../Controller/AppController.php';
        Configure::$values = ($options['settings'] ?? []) + [
            'Plugin.CustomAuth_enable' => true,
            'Plugin.CustomAuth_header' => 'X_SSO_USER',
        ];

        $controller = (new ReflectionClass('AppController'))->newInstanceWithoutConstructor();
        $controller->Session = new class($session) {
            public $data;
            public $renewed = 0;
            public function __construct($data) { $this->data = $data; }
            public function read($key) { return $this->data[$key] ?? null; }
            public function write($key, $value) { $this->data[$key] = $value; }
            public function delete($key) { unset($this->data[$key]); }
            public function renew() { $this->renewed++; }
        };
        $controller->User = new class($users) {
            private $users;
            public function __construct($users) { $this->users = $users; }
            public function getAuthUserByExternalAuth($key) { return $this->users[$key] ?? null; }
            public function updateLoginTimes(array &$user) { $user['last_login'] = 1; }
            public function _remoteIp() { return '192.0.2.1'; }
        };
        $controller->request = new class($options) {
            public $params;
            public function __construct($options)
            {
                $this->params = ['controller' => 'events', 'action' => $options['action'] ?? 'index'];
            }
        };
        $controller->IndexFilter = new class($options) {
            private $rest;
            public function __construct($options) { $this->rest = $options['rest'] ?? false; }
            public function isRest() { return $this->rest; }
            public function isApiFunction($controller, $action) { return false; }
        };
        return $controller;
    }

    private function authenticate($controller, $value)
    {
        $method = new ReflectionMethod($controller, '__customAuthentication');
        $method->setAccessible(true);
        return $method->invoke($controller, [self::HEADER => $value]);
    }

    private static function users(): array
    {
        return [
            'enrolled' => ['id' => 8, 'email' => 'enrolled@example.org', 'totp' => 'SEED', 'disabled' => false],
            'plain' => ['id' => 7, 'email' => 'plain@example.org', 'totp' => null, 'disabled' => false],
        ];
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testEnrolledUserIsHeldForTotp(): void
    {
        $controller = $this->controller(self::users());
        $this->assertFalse($this->authenticate($controller, 'enrolled'));
        $this->assertArrayNotHasKey('Auth.User', $controller->Session->data);
        $this->assertSame(8, $controller->Session->data['otp_user']['id']);
        $this->assertSame(['controller' => 'users', 'action' => 'otp'], $controller->redirected);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testHeldUserIsNotRedirectedAgainOnTheOtpPage(): void
    {
        $controller = $this->controller(self::users(), [], ['action' => 'otp']);
        $this->assertFalse($this->authenticate($controller, 'enrolled'));
        $this->assertNull($controller->redirected);
        $this->assertArrayNotHasKey('Auth.User', $controller->Session->data);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testSessionThatPassedOtpIsNotAskedAgain(): void
    {
        $controller = $this->controller(self::users(), ['Auth.User' => ['id' => 8]]);
        $this->assertTrue($this->authenticate($controller, 'enrolled'));
        $this->assertSame(8, $controller->Session->data['Auth.User']['id']);
        $this->assertSame(0, $controller->Session->renewed);
        $this->assertNull($controller->redirected);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testHeaderSwitchingToAnEnrolledUserDropsTheOldSession(): void
    {
        $controller = $this->controller(self::users(), ['Auth.User' => ['id' => 7]]);
        $this->assertFalse($this->authenticate($controller, 'enrolled'));
        $this->assertArrayNotHasKey('Auth.User', $controller->Session->data);
        $this->assertSame(8, $controller->Session->data['otp_user']['id']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testEmailOtpHoldsEveryBrowserSession(): void
    {
        $controller = $this->controller(self::users(), [], ['settings' => ['Security.email_otp_enabled' => true]]);
        $this->assertFalse($this->authenticate($controller, 'plain'));
        $this->assertSame(7, $controller->Session->data['email_otp_user']['id']);
        $this->assertSame(['controller' => 'users', 'action' => 'email_otp'], $controller->redirected);
    }

    private function apacheLogin(array $identified)
    {
        $controller = $this->controller([]);
        require_once __DIR__ . '/../Controller/UsersController.php';
        $users = (new ReflectionClass('UsersController'))->newInstanceWithoutConstructor();
        foreach (['Session', 'IndexFilter'] as $property) {
            $users->$property = $controller->$property;
        }
        $users->request = new class {
            public $params = ['controller' => 'users', 'action' => 'login'];
            public $data = [];
            public function is($type) { return in_array('get', (array)$type, true); }
        };
        $users->Auth = new class($identified) {
            public $authenticate = ['Apache' => []];
            public $authError = 'denied';
            public $loggedIn = false;
            private $identified;
            public function __construct($identified) { $this->identified = $identified; }
            public function user($key = null) { return null; }
            public function identify($request, $response) { return $this->identified; }
            public function login($user = null) { $this->loggedIn = true; return false; }
        };
        $users->response = null;
        $users->webroot = '/';
        $users->User = new class {
            public function init() {}
        };
        $users->login();
        return $users;
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testApacheLoginHoldsAnEnrolledUser(): void
    {
        $users = $this->apacheLogin(self::users()['enrolled']);
        $this->assertFalse($users->Auth->loggedIn);
        $this->assertSame(8, $users->Session->data['otp_user']['id']);
        $this->assertSame(['controller' => 'users', 'action' => 'otp'], $users->redirected);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testApacheLoginOfAPlainUserGoesAhead(): void
    {
        $users = $this->apacheLogin(self::users()['plain']);
        $this->assertTrue($users->Auth->loggedIn);
        $this->assertArrayNotHasKey('otp_user', $users->Session->data);
    }

    public static function unchanged(): array
    {
        return [
            'user not enrolled' => ['plain', [], []],
            'OTP disabled instance-wide' => ['enrolled', ['Security.otp_disabled' => true], []],
            'API request with only the header' => ['enrolled', [], ['rest' => true]],
            'API request with e-mail OTP on' => ['plain', ['Security.email_otp_enabled' => true], ['rest' => true]],
        ];
    }

    /**
     * @dataProvider unchanged
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testLoggedInDirectlyOtherwise($who, array $settings, array $options): void
    {
        $controller = $this->controller(self::users(), [], ['settings' => $settings] + $options);
        $this->assertTrue($this->authenticate($controller, $who));
        $this->assertSame(self::users()[$who]['id'], $controller->Session->data['Auth.User']['id']);
        $this->assertSame(1, $controller->Session->renewed);
        $this->assertNull($controller->redirected);
    }
}
