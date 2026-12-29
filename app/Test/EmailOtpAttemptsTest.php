<?php

use PHPUnit\Framework\TestCase;

/**
 * UsersController::email_otp(): the guess budget is per account, whatever
 * address the guesses come from.
 *
 * Loads the real UsersController under minimal stubs, one process per test.
 */
class EmailOtpAttemptsTest extends TestCase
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
                public static function check($key) { return array_key_exists($key, self::$values); }
            }');
        }
        if (!class_exists('ClassRegistry', false)) {
            eval('class ClassRegistry {
                public static $objects = [];
                public static function init($name) { return self::$objects[$name] ?? null; }
            }');
        }
        if (!class_exists('RedisTool', false)) {
            eval('class RedisTool {
                public static $instance;
                public static function init() { return self::$instance; }
            }');
        }
        if (!class_exists('LoginReached', false)) {
            eval('class LoginReached extends Exception {}');
        }
        foreach (['ForbiddenException'] as $class) {
            if (!class_exists($class, false)) {
                eval("class $class extends Exception {}");
            }
        }
        if (!function_exists('__')) {
            eval('function __($s, ...$args) { return vsprintf($s, $args); }');
        }
        if (!class_exists('AppController', false)) {
            eval('#[\AllowDynamicProperties] class AppController {
                public $Session;
                public $Auth;
                public $Flash;
                public $User;
                public $request;
                public function set($k, $v = null) {}
                public function redirect($url) { throw new RuntimeException("redirect"); }
            }');
        }
        require_once __DIR__ . '/../Controller/UsersController.php';
    }

    private function setup_(string $code = '123456'): UsersController
    {
        $this->stubs();
        Configure::$values = [];
        $redis = new class {
            public $values = [];
            public function get($key) { return $this->values[$key] ?? false; }
            public function set($key, $value) { $this->values[$key] = $value; return true; }
            public function del($key)
            {
                $had = isset($this->values[$key]);
                unset($this->values[$key]);
                return $had ? 1 : 0;
            }
        };
        $redis->values['misp:otp:7'] = $code;
        RedisTool::$instance = $redis;

        // Real per-account counter; per-address bookkeeping never blocks (fresh address each guess).
        $bruteforce = new class($redis) {
            public $redis;
            public $inserts = 0;
            public $cleared = 0;
            public $counts = [];
            public function __construct($redis) { $this->redis = $redis; }
            public function isBlocklisted($username) { return false; }
            public function insert($username) { $this->inserts++; }
            public function claimOtpAttempt($userId)
            {
                $amount = Configure::check('SecureAuth.amount') ? Configure::read('SecureAuth.amount') : 5;
                $this->counts[$userId] = ($this->counts[$userId] ?? 0) + 1;
                return $this->counts[$userId] <= $amount;
            }
            public function clearOtpAttempts($userId) { $this->cleared++; unset($this->counts[$userId]); }
        };
        ClassRegistry::$objects['Bruteforce'] = $bruteforce;

        $controller = new UsersController();
        $controller->Session = new class {
            public $data = ['email_otp_user' => ['id' => 7, 'email' => 'u@example.com']];
            public function read($key) { return $this->data[$key] ?? null; }
            public function delete($key) { unset($this->data[$key]); }
        };
        $controller->Auth = new class {
            public $logins = 0;
            // Private _postlogin() is not stubbable: stop the flow once login is reached.
            public function login($user) { $this->logins++; throw new LoginReached(); }
        };
        $controller->Flash = new class {
            public $errors = 0;
            public function error($message) { $this->errors++; }
        };
        $controller->User = new class {
            public $logged = 0;
            public function extralog(...$args) { $this->logged++; }
        };
        return $controller;
    }

    private function guess(UsersController $controller, string $code): void
    {
        $controller->request = new class($code) {
            public $data;
            public function __construct($code) { $this->data = ['User' => ['otp' => $code]]; }
            public function is($type) { return $type === 'post'; }
        };
        $controller->email_otp();
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testSixthWrongGuessIsRefusedAndBurnsTheCode()
    {
        $controller = $this->setup_();
        for ($i = 1; $i <= 5; $i++) {
            $this->guess($controller, '000000');
            $this->assertSame($i, $controller->Flash->errors, "guess $i is checked and fails");
        }
        try {
            $this->guess($controller, '000000');
            $this->fail('the sixth guess must be refused');
        } catch (ForbiddenException $e) {
            $this->assertSame(5, $controller->Flash->errors, 'the sixth guess is not checked');
        }
        $this->assertArrayNotHasKey('misp:otp:7', RedisTool::$instance->values);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testRightCodeAfterBudgetSpentIsRefused()
    {
        $controller = $this->setup_();
        for ($i = 1; $i <= 5; $i++) {
            $this->guess($controller, '000000');
        }
        try {
            $this->guess($controller, '123456');
            $this->fail('the right code must be refused once the budget is spent');
        } catch (ForbiddenException $e) {
            $this->assertSame(0, $controller->Auth->logins);
        } catch (LoginReached $e) {
            $this->fail('the right code logged in after the budget was spent');
        }
        $this->assertArrayNotHasKey('misp:otp:7', RedisTool::$instance->values);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testRightCodeWithinBudgetLogsInAndClearsTheCounter()
    {
        $controller = $this->setup_();
        for ($i = 1; $i <= 3; $i++) {
            $this->guess($controller, '000000');
        }
        try {
            $this->guess($controller, '123456');
            $this->fail('the right code must log in');
        } catch (LoginReached $e) {
        }
        $this->assertSame(1, $controller->Auth->logins);
        $this->assertNull($controller->Session->read('email_otp_user'));
        $bruteforce = ClassRegistry::$objects['Bruteforce'];
        $this->assertSame(1, $bruteforce->cleared, 'per-account counter is cleared');
        $this->assertArrayNotHasKey(7, $bruteforce->counts);
    }
}
