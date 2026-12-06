<?php

namespace MispProxyConfigDefaultsTest;

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../Vendor/autoload.php';

class Configure
{
    public static $proxy = [];

    public static function read($key)
    {
        return $key === 'Proxy' ? self::$proxy : null;
    }
}

class HttpSocket
{
    public $config = [];
    public $proxyCalls = [];

    public function configProxy($host, $port, $method, $user, $password)
    {
        $this->proxyCalls[] = [$host, $port, $method, $user, $password];
    }
}

class ProxyConfigDefaultsTest extends TestCase
{
    private static $runners = [];

    public static function proxyProvider()
    {
        return [
            'host and port only' => [
                ['host' => 'proxy.example', 'port' => 8080],
                [['proxy.example', 8080, null, null, null]],
            ],
            'host only' => [
                ['host' => 'proxy.example'],
                [['proxy.example', 3128, null, null, null]],
            ],
            'fully configured' => [
                [
                    'host' => 'proxy.example',
                    'port' => 8443,
                    'method' => 'Basic',
                    'user' => 'proxy-user',
                    'password' => 'proxy-password',
                ],
                [['proxy.example', 8443, 'Basic', 'proxy-user', 'proxy-password']],
            ],
            'empty host' => [
                ['host' => '', 'port' => 8080],
                [],
            ],
        ];
    }

    /**
     * @dataProvider proxyProvider
     */
    public function testProxyConfiguration($proxy, $expectedCalls)
    {
        Configure::$proxy = $proxy;

        foreach ($this->runners() as $runnerName => $runner) {
            $warnings = [];
            set_error_handler(function ($errno, $errstr) use (&$warnings) {
                $warnings[] = $errstr;
                return true;
            });
            try {
                $socket = $runner();
            } finally {
                restore_error_handler();
            }

            $this->assertSame([], $warnings, $runnerName);
            $this->assertSame($expectedCalls, $socket->proxyCalls, $runnerName);
        }
    }

    private function runners()
    {
        if (!isset(self::$runners['AadAuthenticateAuthenticate::_createHttpSocket'])) {
            self::$runners['AadAuthenticateAuthenticate::_createHttpSocket'] = $this->buildRunner(
                __DIR__ . '/../Plugin/AadAuth/Controller/Component/Auth/AadAuthenticateAuthenticate.php',
                'private function _createHttpSocket()',
                '$httpSocket = new HttpSocket();',
                'return $httpSocket;',
                'AadProxyRunner',
                'return $httpSocket;'
            );
        }
        if (!isset(self::$runners['TaxiiServer::queryInstance'])) {
            self::$runners['TaxiiServer::queryInstance'] = $this->buildRunner(
                __DIR__ . '/../Model/TaxiiServer.php',
                'public function queryInstance($options)',
                '$HttpSocket = new HttpSocket();',
                '$request = [',
                'TaxiiServerProxyRunner',
                'return $HttpSocket;',
                '$options = ["TaxiiServer" => ["skip_proxy" => false]];'
            );
        }
        if (!isset(self::$runners['TaxiiServersController::getRoot'])) {
            self::$runners['TaxiiServersController::getRoot'] = $this->buildRunner(
                __DIR__ . '/../Controller/TaxiiServersController.php',
                'public function getRoot()',
                '$HttpSocket = new HttpSocket();',
                '$request = [',
                'TaxiiServersControllerProxyRunner',
                'return $HttpSocket;',
                '$this->request = (object) ["data" => ["skip_proxy" => false]];'
            );
        }

        return self::$runners;
    }

    private function buildRunner($file, $methodMarker, $startMarker, $endMarker, $className, $return, $setup = '')
    {
        $source = file_get_contents($file);
        $this->assertIsString($source, 'Could not read source file ' . $file);

        $methodStart = strpos($source, $methodMarker);
        $this->assertNotFalse($methodStart, 'Could not find method ' . $methodMarker);
        $method = $this->extractMethod($source, $methodStart, $methodMarker);

        $blockStart = strpos($method, $startMarker);
        $this->assertNotFalse($blockStart, 'Could not find proxy block start in ' . $methodMarker);
        $blockEnd = strpos($method, $endMarker, $blockStart);
        $this->assertNotFalse($blockEnd, 'Could not find proxy block end in ' . $methodMarker);
        $block = substr($method, $blockStart, $blockEnd - $blockStart);
        $this->assertSame(1, substr_count($block, 'configProxy('), 'Expected one proxy call in ' . $methodMarker);

        eval('namespace ' . __NAMESPACE__ . '; class ' . $className . ' {
            public $request;
            public function run() {
                ' . $setup . '
                ' . $block . '
                ' . $return . '
            }
        }');

        $qualifiedClassName = __NAMESPACE__ . '\\' . $className;
        return function () use ($qualifiedClassName) {
            $runner = new $qualifiedClassName();
            return $runner->run();
        };
    }

    private function extractMethod($source, $methodStart, $methodMarker)
    {
        $open = strpos($source, '{', $methodStart);
        $this->assertNotFalse($open, 'Could not find opening brace for ' . $methodMarker);
        $depth = 0;
        for ($i = $open, $length = strlen($source); $i < $length; $i++) {
            if ($source[$i] === '{') {
                $depth++;
            } elseif ($source[$i] === '}' && --$depth === 0) {
                return substr($source, $methodStart, $i - $methodStart + 1);
            }
        }

        $this->fail('Could not find closing brace for ' . $methodMarker);
    }
}
