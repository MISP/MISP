<?php

use PHPUnit\Framework\TestCase;

/**
 * Standalone configuration for the Redis service used by CI. The alias is
 * installed only in the isolated test process, not in the rest of the suite.
 */
class RedisConnectionIsolationTestConfig
{
    public static function read($key)
    {
        return [
            'MISP.redis_host' => '127.0.0.1',
            'MISP.redis_port' => 6379,
            'MISP.redis_database' => 13,
        ][$key] ?? null;
    }
}

class RedisConnectionIsolationTest extends TestCase
{
    public function testBrowscapUsesDedicatedRedisConnection(): void
    {
        // CI installs APCu, so its normal login path would not exercise the
        // Redis fallback. Guard the wiring separately from the live test.
        $source = file_get_contents(__DIR__ . '/../Model/UserLoginProfile.php');
        $this->assertSame(1, preg_match('/private\s+function\s+browscapGetBrowser\s*\(\s*\)\s*\{(.*?)\n    \}/s', $source, $matches));
        $this->assertStringContainsString('RedisTool::connect()', $matches[1]);
        $this->assertStringNotContainsString('RedisTool::init()', $matches[1]);
        $this->assertStringContainsString('new \MatthiasMullie\Scrapbook\Adapters\Redis($redis)', $matches[1]);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testScrapbookSerializerDoesNotAffectWorkflowMembers(): void
    {
        if (!extension_loaded('redis')) {
            $this->markTestSkipped('The phpredis extension is required.');
        }

        $probe = new Redis();
        try {
            $available = @$probe->connect('127.0.0.1', 6379, 1.0);
        } catch (RedisException $e) {
            $available = false;
        }
        if (!$available) {
            $this->markTestSkipped('The local Redis test service is unavailable.');
        }
        $probe->close();

        // Other tests define RedisTool and Configure stubs at file scope.
        // Load the real implementation only in this isolated child process.
        $this->assertFalse(class_exists('RedisTool', false), 'RedisTool must not be loaded before the integration test.');
        $this->assertFalse(class_exists('Configure', false), 'Configure must not be loaded before the integration test.');
        $this->assertTrue(class_alias(RedisConnectionIsolationTestConfig::class, 'Configure'));
        require_once __DIR__ . '/../Vendor/autoload.php';
        require_once __DIR__ . '/../Lib/Tools/RedisTool.php';

        $shared = RedisTool::init();
        $cache = RedisTool::connect();
        $reader = RedisTool::connect();
        $key = 'misp:test:workflow:modules_enabled:' . bin2hex(random_bytes(16));

        try {
            $this->assertNotSame($shared, $cache);
            $this->assertSame(Redis::SERIALIZER_NONE, $shared->getOption(Redis::OPT_SERIALIZER));

            // Exercise the real third-party constructor that caused #10704.
            $adapter = new \MatthiasMullie\Scrapbook\Adapters\Redis($cache);
            $this->assertSame(Redis::SERIALIZER_PHP, $cache->getOption(Redis::OPT_SERIALIZER));
            $this->assertSame($shared, RedisTool::init());
            $this->assertSame(Redis::SERIALIZER_NONE, $shared->getOption(Redis::OPT_SERIALIZER));
            $this->assertSame(Redis::SERIALIZER_NONE, $reader->getOption(Redis::OPT_SERIALIZER));

            $this->assertSame(1, $shared->sAdd($key, 'mattermost'));
            $shared->expire($key, 60);

            // A separate raw connection represents the background worker.
            $members = $reader->sMembers($key);
            $this->assertSame(['mattermost'], $members);
            $this->assertTrue(in_array('mattermost', $members, true));
        } finally {
            $reader->del($key);
            $reader->close();
            $cache->close();
            $shared->close();
        }
    }
}
