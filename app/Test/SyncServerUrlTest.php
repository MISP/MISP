<?php

use PHPUnit\Framework\TestCase;

/**
 * A sync server URL is a base that remote paths are appended to: anything
 * that would move the appended path out of the request's path is refused,
 * both when the server is saved and when a stored one is used.
 */
class SyncServerUrlTest extends TestCase
{
    private function load(): SyncTool
    {
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($c, $p = null) {} }');
        }
        if (!class_exists('Configure', false)) {
            eval('class Configure {
                public static function read($k) { return null; }
                public static function check($k) { return false; }
            }');
        }
        if (!class_exists('HttpSocketExtended', false)) {
            eval('class HttpSocketExtended { public function __construct($p = []) {} public function configProxy($host, $port = 3128, $method = null, $user = null, $pass = null) {} }');
        }
        if (!function_exists('__')) {
            eval('function __($s, ...$a) { return vsprintf($s, $a); }');
        }
        require_once __DIR__ . '/../Lib/Tools/CurlClient.php';
        require_once __DIR__ . '/../Lib/Tools/SyncTool.php';
        return new SyncTool();
    }

    public static function acceptedUrls(): array
    {
        return [
            ['https://misp.example.invalid'],
            ['https://misp.example.invalid/misp'],
            ['http://192.0.2.10:8443/misp/sync'],
        ];
    }

    public static function refusedUrls(): array
    {
        return [
            'query' => ['https://misp.example.invalid/misp?x=1'],
            'empty query' => ['https://misp.example.invalid/misp?'],
            'fragment' => ['https://misp.example.invalid/misp#x'],
            'space' => ['https://misp.example.invalid/mi sp'],
            'tab' => ["https://misp.example.invalid/\tmisp"],
            'line break' => ["https://misp.example.invalid/misp\r\nX: y"],
            'nul' => ["https://misp.example.invalid/misp\0"],
            'del' => ["https://misp.example.invalid/misp\x7f"],
        ];
    }

    /**
     * @dataProvider acceptedUrls
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testBaseUrlIsAccepted(string $url): void
    {
        $tool = $this->load();
        $this->assertNull(SyncTool::syncUrlError($url));
        $this->assertNotNull($tool->setupHttpSocket(['Server' => ['url' => $url]]));
    }

    /**
     * @dataProvider refusedUrls
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testUrlMovingThePathIsRefused(string $url): void
    {
        $tool = $this->load();
        $this->assertIsString(SyncTool::syncUrlError($url));
        $this->expectException(InvalidArgumentException::class);
        $tool->setupHttpSocket(['Server' => ['url' => $url]]);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testNonStringUrlIsRefused(): void
    {
        $this->load();
        $this->assertIsString(SyncTool::syncUrlError(['https://misp.example.invalid']));
        $this->assertIsString(SyncTool::syncUrlError(null));
    }

    /**
     * Workflow modules pass TLS options only, and other models keep their own
     * URL rules: neither is a sync server URL.
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testOnlyServerRowsAreChecked(): void
    {
        $tool = $this->load();
        $this->assertNotNull($tool->setupHttpSocket(['Server' => ['self_signed' => true]], 5));
        $this->assertNotNull($tool->setupHttpSocket(
            ['Cerebrate' => ['url' => 'https://cerebrate.example.invalid/?x=1']], false, 'Cerebrate'));
        $this->assertNotNull($tool->setupHttpSocket());
    }
}
