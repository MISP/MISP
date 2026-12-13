<?php

use PHPUnit\Framework\TestCase;

/**
 * MISP.log_client_ip_header warns while MISP.trusted_proxies is empty: the
 * header is then believed from any client that reaches MISP directly.
 *
 * Loads the real Server model under minimal stubs, one process per test.
 */
class ClientIpHeaderSettingTest extends TestCase
{
    private function check($header, $trustedProxies)
    {
        require_once __DIR__ . '/../Vendor/autoload.php';
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($c, $p = null) {} }');
        }
        if (!class_exists('AppModel', false)) {
            eval('class AppModel {}');
        }
        if (!class_exists('Configure', false)) {
            eval('class Configure {
                public static $values = [];
                public static function read($key = null) { return self::$values[$key] ?? null; }
            }');
        }
        if (!function_exists('__')) {
            eval('function __($text, ...$args) { return $args ? vsprintf($text, $args) : $text; }');
        }
        require_once __DIR__ . '/../Lib/Tools/CidrTool.php';
        require_once __DIR__ . '/../Lib/Tools/ClientIpTool.php';
        require_once __DIR__ . '/../Model/Server.php';
        Configure::$values['MISP.trusted_proxies'] = $trustedProxies;
        $server = (new ReflectionClass('Server'))->newInstanceWithoutConstructor();
        return $server->testClientIpHeader($header);
    }

    public static function unsafe(): array
    {
        return [
            'no proxies' => ['HTTP_X_FORWARDED_FOR', null],
            'empty string' => ['HTTP_X_FORWARDED_FOR', ''],
            'separators only' => ['HTTP_X_REAL_IP', ' , '],
            'empty array' => ['HTTP_X_FORWARDED_FOR', []],
        ];
    }

    /**
     * @dataProvider unsafe
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testForwardedHeaderWithoutProxiesWarns($header, $proxies): void
    {
        $result = $this->check($header, $proxies);
        $this->assertIsString($result);
        $this->assertStringContainsString('MISP.trusted_proxies', $result);
    }

    public static function safe(): array
    {
        return [
            'default header' => ['REMOTE_ADDR', null],
            'header with a proxy' => ['HTTP_X_FORWARDED_FOR', '192.0.2.10'],
            'header with ranges' => ['HTTP_X_FORWARDED_FOR', '10.0.0.0/8, 192.0.2.10'],
            'header with a list' => ['HTTP_X_FORWARDED_FOR', ['192.0.2.10']],
        ];
    }

    /**
     * @dataProvider safe
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testDefaultOrListedProxiesPass($header, $proxies): void
    {
        $this->assertTrue($this->check($header, $proxies));
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testEmptyHeaderIsStillReported(): void
    {
        $this->assertSame('Value not set.', $this->check('', '192.0.2.10'));
    }
}
