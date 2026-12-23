<?php

use PHPUnit\Framework\TestCase;

/**
 * Other tests declare a stub RedisTool; this one needs the real class.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class RedisPipelineBatchTest extends TestCase
{
    protected function setUp(): void
    {
        if (!class_exists('Redis')) {
            $this->markTestSkipped('The redis extension is not loaded.');
        }
        require_once __DIR__ . '/../Lib/Tools/RedisTool.php';
    }

    // Hand-written: PHPUnit 8 cannot mock the union types of phpredis 6
    private function redis($failure = null)
    {
        return new class($failure) extends Redis {
            /** @var array size of each pipeline sent */
            public $sent = [];
            public $pipelines = 0;
            public $closed = 0;
            private $queued = 0;
            private $failure;

            public function __construct($failure)
            {
                $this->failure = $failure;
            }

            public function pipeline(): Redis
            {
                $this->pipelines++;
                return $this;
            }

            public function sAdd($key, $value, ...$other): Redis
            {
                $this->queued++;
                return $this;
            }

            public function exec(): array|false
            {
                $this->sent[] = $this->queued;
                $replies = array_fill(0, $this->queued, 1);
                $this->queued = 0;
                switch ($this->failure) {
                    case 'not sent':
                        return false;
                    case 'reply missing':
                        return array_slice($replies, 1);
                    case 'connection lost':
                        throw new RedisException('gone');
                }
                return $replies;
            }

            public function getLastError(): ?string
            {
                return $this->failure === 'refused' ? 'OOM command not allowed' : null;
            }

            public function clearLastError(): bool
            {
                return true;
            }

            public function close(): bool
            {
                $this->closed++;
                return true;
            }
        };
    }

    private function commands($count)
    {
        for ($i = 0; $i < $count; $i++) {
            yield ['sAdd', 'key', "member$i"];
        }
    }

    public function testCommandsGoOutInBoundedPipelines()
    {
        $redis = $this->redis();
        RedisTool::pipelineInBatches($redis, $this->commands(12), 5);
        $this->assertSame([5, 5, 2], $redis->sent);
        $this->assertSame(0, $redis->closed);
    }

    public function testAFullLastBatchIsNotFollowedByAnEmptyOne()
    {
        $redis = $this->redis();
        RedisTool::pipelineInBatches($redis, $this->commands(10), 5);
        $this->assertSame([5, 5], $redis->sent);
        $this->assertSame(2, $redis->pipelines);
    }

    public function testNoCommandsSendNothing()
    {
        $redis = $this->redis();
        RedisTool::pipelineInBatches($redis, []);
        $this->assertSame(0, $redis->pipelines);
        $this->assertSame([], $redis->sent);
    }

    /**
     * @dataProvider failures
     */
    public function testAFailureStopsAndClosesTheConnection($failure)
    {
        $redis = $this->redis($failure);
        $caught = null;
        try {
            RedisTool::pipelineInBatches($redis, $this->commands(12), 5);
        } catch (RedisException $e) {
            $caught = $e;
        }
        $this->assertNotNull($caught, 'The failure was not reported.');
        $this->assertSame([5], $redis->sent);
        $this->assertSame(1, $redis->closed);
    }

    public static function failures()
    {
        return [['not sent'], ['reply missing'], ['refused'], ['connection lost']];
    }

    public function testAFailureDropsTheSharedConnection()
    {
        $redis = $this->redis('not sent');
        $shared = new ReflectionProperty(RedisTool::class, 'connection');
        $shared->setValue(null, $redis);
        $caught = null;
        try {
            RedisTool::pipelineInBatches($redis, $this->commands(1));
        } catch (RedisException $e) {
            $caught = $e;
        }
        $this->assertNotNull($caught, 'The failure was not reported.');
        $this->assertNull($shared->getValue());
    }
}
