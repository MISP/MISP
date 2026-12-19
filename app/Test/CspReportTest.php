<?php

use PHPUnit\Framework\TestCase;

/**
 * servers/cspReport is anonymous: its body is size-checked before anything
 * decodes it, and the report is logged compact, so nesting cannot multiply
 * the encoded size before the 1 kB cut.
 */
class CspReportTest extends TestCase
{
    private const LIMIT = 65536;

    private function load(string $action, string $body): ServersController
    {
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($c, $p = null) {} }');
        }
        if (!class_exists('HttpException', false)) {
            eval('class HttpException extends RuntimeException {}');
        }
        if (!class_exists('MethodNotAllowedException', false)) {
            eval('class MethodNotAllowedException extends RuntimeException {}');
        }
        if (!class_exists('CakeResponse', false)) {
            eval('class CakeResponse {
                public $options;
                public function __construct($options = []) { $this->options = $options; }
            }');
        }
        if (!class_exists('AppController', false)) {
            eval('class AppController {
                public $logged = [];
                public function beforeFilter() {}
                protected function _csrfTokenHeaderOnly(array $actions) {}
                protected function _remoteIp() { return null; }
                public function log($msg, $type = LOG_ERR, $scope = null) {
                    $this->logged[] = $msg;
                    return true;
                }
            }');
        }
        require_once __DIR__ . '/../Lib/Tools/JsonTool.php';
        require_once __DIR__ . '/../Controller/ServersController.php';

        $controller = new ServersController();
        $controller->Auth = new class {
            public function allow($actions) {}
        };
        $controller->Security = new class {
            public $unlockedActions = [];
            public $csrfUseOnce = true;
        };
        $controller->request = new class($action, $body) {
            public $params;
            private $body;
            public function __construct($action, $body)
            {
                $this->params = ['action' => $action];
                $this->body = $body;
            }
            public function is($type) { return $type === 'post'; }
            public function input() { return $this->body; }
        };
        return $controller;
    }

    private static function reportOfSize(int $size): string
    {
        $head = '{"csp-report":{"document-uri":"https://misp.example.invalid/","script-sample":"';
        $tail = '"}}';
        return $head . str_repeat('a', $size - strlen($head) - strlen($tail)) . $tail;
    }

    public static function actionSpellings(): array
    {
        return [['cspReport'], ['cspreport'], ['CSPREPORT']];
    }

    /**
     * @dataProvider actionSpellings
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testOversizedReportIsRefused(string $action): void
    {
        $controller = $this->load($action, self::reportOfSize(self::LIMIT + 1));
        $this->expectException(HttpException::class);
        $this->expectExceptionCode(413);
        $controller->beforeFilter();
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testReportAtTheLimitIsLogged(): void
    {
        $body = self::reportOfSize(self::LIMIT);
        $this->assertSame(self::LIMIT, strlen($body));
        $controller = $this->load('cspReport', $body);
        $controller->beforeFilter();
        $response = $controller->cspReport();
        $this->assertSame(['status' => 204], $response->options);
        $this->assertCount(1, $controller->logged);
        $this->assertStringEndsWith('...', $controller->logged[0]);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testOtherActionsAreNotLimited(): void
    {
        $controller = $this->load('index', self::reportOfSize(self::LIMIT + 1));
        $controller->beforeFilter();
        $this->assertSame(['cspReport'], $controller->Security->unlockedActions);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testReportIsLoggedInFullAndCompact(): void
    {
        $report = [
            'document-uri' => 'https://misp.example.invalid/events/view/1',
            'violated-directive' => 'script-src-elem',
            'blocked-uri' => 'inline',
            'line-number' => 12,
        ];
        $controller = $this->load('cspReport', json_encode(['csp-report' => $report]));
        $controller->beforeFilter();
        $controller->cspReport();
        $this->assertSame(
            ['CSP reported violation: ' . json_encode($report, JSON_UNESCAPED_SLASHES)],
            $controller->logged
        );
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testNestingDoesNotMultiplyTheEncodedReport(): void
    {
        $body = '{"csp-report":' . str_repeat('[', 20) . '1,2,3' . str_repeat(']', 20) . '}';
        $controller = $this->load('cspReport', $body);
        $controller->beforeFilter();
        $controller->cspReport();
        $this->assertSame(
            ['CSP reported violation: ' . substr($body, strlen('{"csp-report":'), -1)],
            $controller->logged
        );
    }
}
