<?php

use PHPUnit\Framework\TestCase;

/**
 * A CurlClient must be freed by refcounting alone.
 *
 * A callback closure that binds $this and is held by the curl handle forms a
 * CurlClient <-> CurlHandle cycle that only the cycle collector can break. On
 * a long feed run the collector does not fire before the file descriptor
 * limit, so every abandoned client keeps its socket open.
 *
 * Every test disables the collector so a surviving cycle cannot be hidden by
 * it, and runs in a separate process so its stubs and fd count are its own.
 */
class CurlClientLeakTest extends TestCase
{
    /** @var resource|null */
    private $server;

    /** @var string|null */
    private $dir;

    protected function tearDown(): void
    {
        if (is_resource($this->server)) {
            proc_terminate($this->server);
            proc_close($this->server);
        }
        $this->server = null;
        if ($this->dir !== null) {
            foreach (glob($this->dir . '/*') ?: [] as $file) {
                @unlink($file);
            }
            @rmdir($this->dir);
            $this->dir = null;
        }
    }

    private function load(): void
    {
        if (!extension_loaded('curl')) {
            $this->markTestSkipped('curl extension missing');
        }
        if (!is_dir('/proc/self/fd')) {
            $this->markTestSkipped('/proc/self/fd not available');
        }
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($c, $p = null) {} }');
        }
        if (!class_exists('Configure', false)) {
            eval('class Configure {
                public static $values = [];
                public static function read($k) { return self::$values[$k] ?? null; }
            }');
        }
        if (!class_exists('SocketException', false)) {
            eval('class SocketException extends RuntimeException {}');
        }
        if (!class_exists('HttpSocket', false)) {
            eval('class HttpSocket { public $config = []; public function __construct($config = []) {} }');
        }
        require_once __DIR__ . '/../Lib/cakephp/lib/Cake/Network/Http/HttpSocketResponse.php';
        require_once __DIR__ . '/../Lib/Tools/DecompressLimitException.php';
        require_once __DIR__ . '/../Lib/Tools/DecompressTool.php';
        require_once __DIR__ . '/../Lib/Tools/HttpSocketExtended.php';
        require_once __DIR__ . '/../Lib/Tools/UrlEgressValidator.php';
        require_once __DIR__ . '/../Lib/Tools/CurlClient.php';
        gc_disable();
    }

    private static function openFds(): int
    {
        return count(scandir('/proc/self/fd')) - 2;
    }

    private function startServer(): string
    {
        $this->dir = sys_get_temp_dir() . '/curl_leak_' . bin2hex(random_bytes(4));
        mkdir($this->dir, 0700);
        file_put_contents($this->dir . '/router.php', <<<'PHP'
<?php
if (isset($_GET['redirect'])) {
    header('Location: /', true, 302);
    echo 'moved';
} else {
    echo str_repeat('a', 500);
}
PHP);
        $sock = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        if (!$sock) {
            $this->markTestSkipped('cannot find a free port');
        }
        $port = (int)explode(':', stream_socket_get_name($sock, false))[1];
        fclose($sock);
        $cmd = [PHP_BINARY, '-S', "127.0.0.1:$port", $this->dir . '/router.php'];
        $this->server = proc_open($cmd, [['pipe', 'r'], ['file', '/dev/null', 'w'], ['file', '/dev/null', 'w']], $pipes);
        if (!is_resource($this->server)) {
            $this->markTestSkipped('cannot start php -S');
        }
        for ($i = 0; $i < 50; $i++) {
            $conn = @fsockopen('127.0.0.1', $port, $errno, $errstr, 0.2);
            if ($conn) {
                fclose($conn);
                return "http://127.0.0.1:$port";
            }
            usleep(100000);
        }
        $this->markTestSkipped('php -S did not come up');
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testClientIsFreedWithoutCycleCollector(): void
    {
        $this->load();
        $base = $this->startServer();

        $client = new CurlClient(['timeout' => 20]);
        $this->assertSame(500, strlen($client->get("$base/")->body));
        $ref = WeakReference::create($client);
        unset($client);

        $this->assertNull($ref->get(), 'CurlClient survived without gc: it is part of a reference cycle');
        $this->assertSame(0, gc_collect_cycles(), 'The cycle collector found garbage that refcounting missed');
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testClientWithMaxSizeIsFreedWithoutCycleCollector(): void
    {
        $this->load();
        $base = $this->startServer();

        $client = new CurlClient(['timeout' => 20]);
        $client->setMaxSize(1000);
        $this->assertSame(500, strlen($client->get("$base/")->body));
        $ref = WeakReference::create($client);
        unset($client);

        $this->assertNull($ref->get(), 'CurlClient with maxSize survived without gc');
        $this->assertSame(0, gc_collect_cycles());
    }

    /**
     * The client is never used here: the progress callback sits in the stored
     * default options, so the cycle exists from setMaxSize() onwards.
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testUnusedClientWithMaxSizeIsFreed(): void
    {
        $this->load();

        $client = new CurlClient(['timeout' => 20]);
        $client->setMaxSize(1000);
        $ref = WeakReference::create($client);
        unset($client);

        $this->assertNull($ref->get(), 'Default options hold a closure bound to the client');
    }

    /**
     * Fresh client per hop, as Feed::getFollowRedirect does: this is the
     * pattern that exhausted the descriptor limit in production.
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testFreshClientPerRequestDoesNotAccumulateDescriptors(): void
    {
        $this->load();
        $base = $this->startServer();
        $requests = 200;

        $before = self::openFds();
        for ($i = 0; $i < $requests; $i++) {
            $client = new CurlClient(['timeout' => 20]);
            $client->setRedirectValidator(static function () {
                return true;
            });
            $client->get("$base/?redirect=1");
            unset($client);
        }
        $growth = self::openFds() - $before;

        // A leak costs two descriptors (socket and eventfd) per client.
        $this->assertLessThan(10, $growth, "$growth descriptors leaked over $requests clients");
        $this->assertSame(0, gc_collect_cycles());
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testSharedClientKeepsDescriptorCountFlat(): void
    {
        $this->load();
        $base = $this->startServer();
        $client = new CurlClient(['timeout' => 20]);
        $client->get("$base/");

        $before = self::openFds();
        for ($i = 0; $i < 200; $i++) {
            $client->get("$base/");
        }
        $this->assertLessThan(5, self::openFds() - $before);
    }

    /**
     * Guards the static change: the header callback must still deliver the
     * headers that redirect handling depends on.
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testRedirectIsStillDetectedFromHeaders(): void
    {
        $this->load();
        $base = $this->startServer();
        $hops = [];
        $client = new CurlClient(['timeout' => 20]);
        $client->setRedirectValidator(static function ($from, $to) use (&$hops) {
            $hops[] = [$from, $to];
            return true;
        });

        $response = $client->get("$base/?redirect=1");
        $this->assertSame(200, $response->code);
        $this->assertSame([["$base/?redirect=1", "$base/"]], $hops);
    }

    /**
     * Static analysis of the source: no callback option may be assigned a
     * closure that binds $this. Needs no curl extension, so it still guards
     * the fix on hosts where the behavioural tests are skipped.
     */
    public function testCallbackClosuresAreStatic(): void
    {
        $source = file_get_contents(__DIR__ . '/../Lib/Tools/CurlClient.php');
        $this->assertNotFalse($source);
        $found = preg_match_all(
            '/\[(CURLOPT_\w+FUNCTION)\]\s*=\s*(static\s+)?(function|fn)\b/',
            $source,
            $matches,
            PREG_SET_ORDER
        );
        $this->assertGreaterThanOrEqual(3, $found, 'Expected header, write and progress callbacks');
        foreach ($matches as $m) {
            $this->assertNotSame('', trim($m[2]), "{$m[1]} is assigned a non-static closure that binds \$this");
        }
    }
}
