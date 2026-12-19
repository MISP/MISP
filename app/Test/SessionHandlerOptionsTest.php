<?php
/**
 * The database session handler is no longer offered as a choice, while an
 * instance already on it keeps it, valid and shown; pure PHPUnit.
 */

use PHPUnit\Framework\TestCase;

class SessionHandlerOptionsTest extends TestCase
{
    private function server(?string $handler)
    {
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($c, $p = null) {} }');
        }
        if (!class_exists('AppModel', false)) {
            eval('class AppModel {}');
        }
        if (!class_exists('Configure', false)) {
            eval('class Configure {
                public static $values = [];
                public static function read($key = null)
                {
                    return self::$values[$key] ?? null;
                }
            }');
        }
        if (!function_exists('__')) {
            eval('function __($text, ...$args) {
                return $args ? vsprintf($text, $args) : $text;
            }');
        }
        if (!defined('ROOT')) {
            define('ROOT', dirname(__DIR__, 2));
        }
        if (!defined('APP')) {
            define('APP', ROOT . '/app/');
        }
        Configure::$values = ['Session.defaults' => $handler];
        require_once __DIR__ . '/../Model/Server.php';
        return (new ReflectionClass(new class extends Server {
            public function __construct()
            {
            }

            public function __get($name)
            {
                return '';
            }
        }))->newInstanceWithoutConstructor();
    }

    private function sessionHandlerOptions($server)
    {
        $method = new ReflectionMethod('Server', 'generateServerSettings');
        $method->setAccessible(true);
        $setting = $method->invoke($server)['Session']['defaults'];
        return $setting['optionsSource']();
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testDatabaseIsNotOffered()
    {
        $options = $this->sessionHandlerOptions($this->server('php'));
        $this->assertSame(['php', 'cake', 'cache'], array_keys($options));
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testInstanceOnDatabaseKeepsIt()
    {
        $options = $this->sessionHandlerOptions($this->server('database'));
        $this->assertArrayHasKey('database', $options);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testDatabaseStillValidates()
    {
        $server = $this->server('database');
        $this->assertTrue($server->testForSessionDefaults('database'));
        $this->assertTrue($server->testForSessionDefaults('php'));
        $this->assertIsString($server->testForSessionDefaults('files'));
    }
}
