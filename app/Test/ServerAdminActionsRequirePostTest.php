<?php

use PHPUnit\Framework\TestCase;

/**
 * The site-admin server actions that change state, and feeds/getEvent, answer
 * 405 with `Allow: POST` to anything but a POST, before they reach the model;
 * the views and scripts calling them send a POST.
 *
 * Loads the real controllers under minimal stubs, one process per test. The
 * model probes record the calls that would run git, ZeroMQ or a download.
 */
class ServerAdminActionsRequirePostTest extends TestCase
{
    private const GIT_OUTPUT = "Your branch is up to date with 'origin/2.5'.";
    private const UUID = 'c2a1e0a4-6f4b-4b8e-9d1b-1f0f3c3e5a77';

    private function stubs(): void
    {
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($c, $p = null) {} }');
        }
        if (!class_exists('MethodNotAllowedException', false)) {
            eval('class MethodNotAllowedException extends RuntimeException {
                public $headers = [];
                public function responseHeader($header, $value = null) {
                    $this->headers[$header] = $value;
                }
            }');
        }
        $exceptions = ['HttpException', 'NotFoundException', 'BadRequestException'];
        foreach ($exceptions as $class) {
            if (!class_exists($class, false)) {
                eval("class $class extends RuntimeException {}");
            }
        }
        if (!class_exists('CakeResponse', false)) {
            eval('class CakeResponse {
                public $options;
                public function __construct($options = []) {
                    $this->options = $options;
                }
            }');
        }
        if (!function_exists('__')) {
            eval('function __($s, ...$args) { return vsprintf($s, $args); }');
        }
        if (!class_exists('AppController', false)) {
            eval('#[\AllowDynamicProperties] class AppController {
                public $headerTokenOnly = [];
                public $redirects = [];
                public $rest = false;
                public function beforeFilter() {}
                protected function _csrfTokenHeaderOnly(array $actions) {
                    $this->headerTokenOnly = array_merge(
                        $this->headerTokenOnly,
                        $actions
                    );
                }
                protected function _isRest() { return $this->rest; }
                public function redirect($url, $status = null, $exit = true) {
                    $this->redirects[] = $url;
                }
            }');
        }
    }

    private function request(string $method, string $action)
    {
        return new class($method, $action) {
            public $params;
            private $method;

            public function __construct($method, $action)
            {
                $this->method = $method;
                $this->params = ['action' => $action, 'named' => []];
            }

            public function is($type)
            {
                if (is_array($type)) {
                    foreach ($type as $t) {
                        if ($this->is($t)) {
                            return true;
                        }
                    }
                    return false;
                }
                return strtolower($type) === $this->method;
            }

            // CakeRequest::allowMethod()
            public function allowMethod($methods)
            {
                if (!is_array($methods)) {
                    $methods = func_get_args();
                }
                foreach ($methods as $method) {
                    if ($this->is($method)) {
                        return true;
                    }
                }
                $e = new MethodNotAllowedException();
                $allowed = strtoupper(implode(', ', $methods));
                $e->responseHeader('Allow', $allowed);
                throw $e;
            }

            public function input()
            {
                return '';
            }
        };
    }

    private function wire($controller, string $method, string $action): void
    {
        $controller->request = $this->request($method, $action);
        $controller->response = new class {
            public function type()
            {
                return 'json';
            }
        };
        $controller->Auth = new class {
            public function allow($actions) {}
            public function user($key = null)
            {
                return ['id' => 1, 'Role' => ['perm_site_admin' => true]];
            }
        };
        $controller->Security = new class {
            public $unlockedActions = [];
            public $csrfUseOnce = true;
        };
        $controller->Flash = new class {
            public function __call($name, $args) {}
        };
        $controller->RestResponse = new class {
            public $calls = [];
            public function __call($name, $args)
            {
                $this->calls[] = [$name, $args];
                return $name;
            }
        };
    }

    private function servers(string $method, string $action): ServersController
    {
        $this->stubs();
        require_once __DIR__ . '/../Controller/ServersController.php';
        $controller = new ServersController();
        $this->wire($controller, $method, $action);
        $controller->Server = new class(self::GIT_OUTPUT) {
            public $id;
            public $calls = [];
            private $gitOutput;

            public function __construct($gitOutput)
            {
                $this->gitOutput = $gitOutput;
            }

            public function exists()
            {
                return true;
            }

            public function reprioritise($id, $direction)
            {
                $this->calls[] = ['reprioritise', $id, $direction];
                return true;
            }

            public function updateDatabase($command)
            {
                $this->calls[] = ['updateDatabase', $command];
                return true;
            }

            public function checkoutMain()
            {
                $this->calls[] = ['checkoutMain'];
                return $this->gitOutput;
            }

            public function getPubSubTool()
            {
                $server = $this;
                return new class($server) {
                    private $server;

                    public function __construct($server)
                    {
                        $this->server = $server;
                    }

                    public function restartServer()
                    {
                        $this->server->calls[] = ['restartServer'];
                        return true;
                    }

                    public function killService()
                    {
                        $this->server->calls[] = ['killService'];
                        return true;
                    }
                };
            }
        };
        return $controller;
    }

    private function feeds(string $method): FeedsController
    {
        $this->stubs();
        require_once __DIR__ . '/../Controller/FeedsController.php';
        $controller = new FeedsController();
        $this->wire($controller, $method, 'getEvent');
        $controller->Feed = new class {
            public $id;
            public $data;
            public $calls = [];

            public function exists()
            {
                return true;
            }

            public function read()
            {
                $this->data = ['Feed' => ['id' => $this->id]];
                return $this->data;
            }

            public function downloadAndSaveEventFromFeed($feed, $uuid, $user)
            {
                $this->calls[] = ['downloadAndSaveEventFromFeed', $uuid];
                return ['action' => 'add', 'result' => true];
            }
        };
        return $controller;
    }

    public static function serverActions(): array
    {
        return [
            'startZeroMQServer' => [
                'startZeroMQServer', [], [['restartServer']],
            ],
            'stopZeroMQServer' => ['stopZeroMQServer', [], [['killService']]],
            'purgeSessions' => [
                'purgeSessions', [], [['updateDatabase', 'cleanSessionTable']],
            ],
            'checkout' => ['checkout', [], [['checkoutMain']]],
            'changePriority' => [
                'changePriority', [5, 'down'], [['reprioritise', 5, 'down']],
            ],
        ];
    }

    /**
     * @dataProvider serverActions
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testGetIsRefusedBeforeTheModel(
        string $action,
        array $args
    ): void
    {
        $controller = $this->servers('get', $action);
        $thrown = null;
        try {
            $controller->$action(...$args);
        } catch (MethodNotAllowedException $e) {
            $thrown = $e;
        }
        $calls = $controller->Server->calls;
        $this->assertSame([], $calls, 'A GET reached the model');
        $this->assertSame([], $controller->redirects);
        $this->assertNotNull($thrown, 'A GET was not refused');
        $this->assertSame(['Allow' => 'POST'], $thrown->headers);
    }

    /**
     * @dataProvider serverActions
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testPostReachesOnlyItsOwnSink(
        string $action,
        array $args,
        array $sink
    ): void
    {
        $controller = $this->servers('post', $action);
        $controller->$action(...$args);
        $this->assertSame($sink, $controller->Server->calls);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testCheckoutAnswersWithTheGitOutput(): void
    {
        $controller = $this->servers('post', 'checkout');
        $response = $controller->checkout();
        $this->assertInstanceOf(CakeResponse::class, $response);
        $this->assertSame(self::GIT_OUTPUT, $response->options['body']);

        $controller = $this->servers('post', 'checkout');
        $controller->rest = true;
        $this->assertSame('viewData', $controller->checkout());
        $this->assertSame(
            [['viewData', [['results' => self::GIT_OUTPUT], 'json']]],
            $controller->RestResponse->calls
        );
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testAjaxCalledActionsTakeTheHeaderToken(): void
    {
        $controller = $this->servers('post', 'index');
        $controller->beforeFilter();
        $list = $controller->headerTokenOnly;
        $ajax = ['startZeroMQServer', 'stopZeroMQServer', 'changePriority'];
        foreach ($ajax as $action) {
            $this->assertContains($action, $list);
        }
        // Reached through a rendered form or the API: the field hash stays.
        foreach (['purgeSessions', 'checkout'] as $action) {
            $this->assertNotContains($action, $list);
        }
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testFeedGetEventRefusesGet(): void
    {
        $controller = $this->feeds('get');
        $thrown = null;
        try {
            $controller->getEvent(3, self::UUID);
        } catch (MethodNotAllowedException $e) {
            $thrown = $e;
        }
        $calls = $controller->Feed->calls;
        $this->assertSame([], $calls, 'A GET reached the feed download');
        $this->assertNotNull($thrown, 'A GET was not refused');
        $this->assertSame(['Allow' => 'POST'], $thrown->headers);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testFeedGetEventDownloadsOnPost(): void
    {
        $controller = $this->feeds('post');
        $controller->getEvent(3, self::UUID);
        $this->assertSame(
            [['downloadAndSaveEventFromFeed', self::UUID]],
            $controller->Feed->calls
        );
    }

    public function testNoViewLinksToPurgeSessions(): void
    {
        $views = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(
            __DIR__ . '/../View',
            FilesystemIterator::SKIP_DOTS
        ));
        $links = [];
        foreach ($views as $file) {
            if ($file->getExtension() !== 'ctp') {
                continue;
            }
            foreach (file($file->getPathname()) as $number => $line) {
                if (strpos($line, 'purgeSessions') !== false &&
                    stripos($line, 'href') !== false
                ) {
                    $links[] = $file->getPathname() . ':' . ($number + 1);
                }
            }
        }
        $this->assertSame([], $links);
    }

    public function testScriptsPostTheServerActions(): void
    {
        $misp = file_get_contents(__DIR__ . '/../webroot/js/misp.js');
        foreach (['zeroMQServerAction', 'moveIndexRow'] as $function) {
            $start = strpos($misp, "\nfunction $function(");
            $this->assertNotFalse($start, "misp.js: no $function()");
            $end = strpos($misp, "\n}\n", $start);
            $body = substr($misp, $start, $end - $start);
            $fixedGet = '/type:\s*["\']get["\']/i';
            $this->assertNotRegExp($fixedGet, $body, $function);
            $this->assertRegExp('/["\']post["\']/i', $body, $function);
            $this->assertStringContainsString("'X-CSRF-Token'", $body);
        }

        $js = file_get_contents(__DIR__ . '/../webroot/js/server-settings.js');
        $start = strpos($js, "'ZeroMQServer/'");
        $this->assertNotFalse($start, 'server-settings.js: no ZeroMQ call');
        $call = substr($js, $start, strpos($js, '.then(', $start) - $start);
        $this->assertRegExp('/method:\s*\'POST\'/', $call);
        $this->assertStringContainsString("'X-CSRF-Token'", $call);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testChangePriorityRefusesAnUnknownServer(): void
    {
        $controller = $this->servers('post', 'changePriority');
        $controller->Server = new class {
            public $id;
            public function exists()
            {
                return false;
            }
        };
        $this->expectException(NotFoundException::class);
        $controller->changePriority(99, 'down');
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testChangePriorityNamesTheValidDirections(): void
    {
        $controller = $this->servers('post', 'changePriority');
        try {
            $controller->changePriority(5, 'sideways');
            $this->fail('An invalid direction was accepted');
        } catch (BadRequestException $e) {
            $this->assertStringContainsString('up, down', $e->getMessage());
        }
        $this->assertSame([], $controller->Server->calls);
    }
}
