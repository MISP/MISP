<?php

use PHPUnit\Framework\TestCase;

/**
 * Authentication plugins (LinOTP, LDAP) run during beforeFilter, before
 * UsersController::login() applies the brute-force lockout. A login form
 * submission must therefore be refused up front for a blocklisted username,
 * and a failure thrown by a plugin must still be recorded.
 *
 * Loads the real AppController under minimal stubs, one process per test.
 */
class PluginLoginLockoutTest extends TestCase
{
    private function stubs(): void
    {
        if (!defined('APP')) {
            define('APP', __DIR__ . '/../');
        }
        if (!class_exists('App', false)) {
            eval('class App {
                public static function uses($c, $p = null) {}
                public static function import($t = null, $n = null, $p = true) {}
            }');
        }
        if (!class_exists('Controller', false)) {
            eval('#[\AllowDynamicProperties] class Controller {
                public $viewVars = [];
                public function set($key, $value = null) { $this->viewVars[$key] = $value; }
            }');
        }
        if (!class_exists('Configure', false)) {
            eval('class Configure {
                public static $values = [];
                public static function read($key = null, $default = null) {
                    return self::$values[$key] ?? $default;
                }
                public static function check($key) { return isset(self::$values[$key]); }
            }');
        }
        if (!class_exists('Inflector', false)) {
            eval('class Inflector {
                public static function variable($s) { return lcfirst(str_replace(" ", "", ucwords(str_replace("_", " ", $s)))); }
                public static function camelize($s) { return str_replace(" ", "", ucwords(str_replace("_", " ", $s))); }
                public static function tableize($s) { return strtolower($s) . "s"; }
            }');
        }
        if (!class_exists('ClassRegistry', false)) {
            eval('class ClassRegistry {
                public static $objects = [];
                public static function init($name) { return self::$objects[$name] ?? null; }
            }');
        }
        foreach (['MethodNotAllowedException', 'NotFoundException', 'ForbiddenException', 'HttpException'] as $class) {
            if (!class_exists($class, false)) {
                eval("class $class extends Exception {}");
            }
        }
        if (!class_exists('UnauthorizedException', false)) {
            eval('class UnauthorizedException extends Exception {}');
        }
        if (!class_exists('JsonTool', false)) {
            eval('class JsonTool {
                public static function decode($v) { return json_decode($v, true, 512, JSON_THROW_ON_ERROR); }
            }');
        }
        if (!class_exists('CakeResponse', false)) {
            eval('class CakeResponse {
                public $options;
                public function __construct(array $options = []) { $this->options = $options; }
            }');
        }
        if (!function_exists('__')) {
            eval('function __($s, ...$args) { return vsprintf($s, $args); }');
        }
        require_once __DIR__ . '/../Lib/Tools/RequestRearrangeTool.php';
        require_once __DIR__ . '/../Controller/AppController.php';
    }

    private function run_(string $method, string $action, ?string $email, string $startup, bool $blocklisted = false): array
    {
        $this->stubs();
        Configure::$values = ['Security.auth' => ['LinOTP' => ['fields' => []]], 'SecureAuth.expire' => 300];

        $bruteforce = new class {
            public $blocklisted = false;
            public $checked = [];
            public $inserted = [];

            public function isBlocklisted($username)
            {
                $this->checked[] = $username;
                return $this->blocklisted;
            }

            public function insert($username)
            {
                $this->inserted[] = $username;
            }
        };
        $bruteforce->blocklisted = $blocklisted;
        ClassRegistry::$objects['Bruteforce'] = $bruteforce;

        $auth = new class {
            public $authenticate = ['Form' => []];
            public $startupCalls = 0;
            public $mode = 'return';

            public function startup($controller)
            {
                $this->startupCalls++;
                if ($this->mode === 'throw') {
                    throw new UnauthorizedException('bad token');
                }
                return false;
            }

            public function user()
            {
                return null;
            }
        };
        $auth->mode = $startup;

        $request = new class {
            public $params = [];
            public $data = [];
            public $method = 'GET';

            public function is($type)
            {
                return strtoupper($type) === $this->method;
            }
        };
        $request->method = $method;
        $request->params = ['controller' => 'users', 'action' => $action];
        $request->data = $email === null ? [] : ['User' => ['email' => $email]];

        $controller = (new ReflectionClass('AppController'))->newInstanceWithoutConstructor();
        $controller->Auth = $auth;
        $controller->request = $request;

        $thrown = null;
        try {
            $m = new ReflectionMethod('AppController', '_loadAuthenticationPlugins');
            $m->setAccessible(true);
            $m->invoke($controller);
        } catch (Throwable $e) {
            $thrown = $e;
        }
        return [$thrown, $auth, $bruteforce];
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testPluginFailureOnLoginPostIsRecorded(): void
    {
        [$thrown, $auth, $bruteforce] = $this->run_('POST', 'login', 'victim@example.com', 'throw');
        $this->assertInstanceOf(UnauthorizedException::class, $thrown);
        $this->assertSame(['victim@example.com'], $bruteforce->inserted);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testBlocklistedUsernameRefusedBeforePlugin(): void
    {
        [$thrown, $auth, $bruteforce] = $this->run_('POST', 'login', 'victim@example.com', 'return', true);
        $this->assertInstanceOf(ForbiddenException::class, $thrown);
        $this->assertSame(0, $auth->startupCalls);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testGetOfLoginTouchesNoBruteforce(): void
    {
        [$thrown, $auth, $bruteforce] = $this->run_('GET', 'login', null, 'return');
        $this->assertNull($thrown);
        $this->assertSame(1, $auth->startupCalls);
        $this->assertSame([], $bruteforce->checked);
        $this->assertSame([], $bruteforce->inserted);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testPostToOtherActionTouchesNoBruteforce(): void
    {
        [$thrown, $auth, $bruteforce] = $this->run_('POST', 'edit', 'victim@example.com', 'throw');
        $this->assertInstanceOf(UnauthorizedException::class, $thrown);
        $this->assertSame(1, $auth->startupCalls);
        $this->assertSame([], $bruteforce->checked);
        $this->assertSame([], $bruteforce->inserted);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testLoginPostWithoutPluginExceptionIsNotInserted(): void
    {
        [$thrown, $auth, $bruteforce] = $this->run_('POST', 'login', 'victim@example.com', 'return');
        $this->assertNull($thrown);
        $this->assertSame(1, $auth->startupCalls);
        $this->assertSame([], $bruteforce->inserted);
    }
}
