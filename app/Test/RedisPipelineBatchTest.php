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
    /** @var array size of each pipeline sent */
    private $sent = [];

    protected function setUp(): void
    {
        if (!class_exists('Redis')) {
            $this->markTestSkipped('The redis extension is not loaded.');
        }
        require_once __DIR__ . '/../Lib/Tools/RedisTool.php';
    }

    private function redis(?callable $exec = null, $error = null)
    {
        $queued = 0;
        $redis = $this->createMock(Redis::class);
        $redis->method('sAdd')->willReturnCallback(function () use (&$queued, $redis) {
            $queued++;
            return $redis;
        });
        $redis->method('exec')->willReturnCallback(function () use (&$queued, $exec) {
            $this->sent[] = $queued;
            $replies = array_fill(0, $queued, 1);
            $queued = 0;
            return $exec ? $exec($replies, count($this->sent)) : $replies;
        });
        $redis->method('getLastError')->willReturn($error);
        return $redis;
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
        $redis->expects($this->never())->method('close');
        RedisTool::pipelineInBatches($redis, $this->commands(12), 5);
        $this->assertSame([5, 5, 2], $this->sent);
    }

    public function testAFullLastBatchIsNotFollowedByAnEmptyOne()
    {
        $redis = $this->redis();
        $redis->expects($this->exactly(2))->method('pipeline');
        RedisTool::pipelineInBatches($redis, $this->commands(10), 5);
        $this->assertSame([5, 5], $this->sent);
    }

    public function testNoCommandsSendNothing()
    {
        $redis = $this->redis();
        $redis->expects($this->never())->method('pipeline');
        RedisTool::pipelineInBatches($redis, []);
        $this->assertSame([], $this->sent);
    }

    /**
     * @dataProvider failures
     */
    public function testAFailureStopsAndClosesTheConnection($failure)
    {
        $exec = function ($replies) use ($failure) {
            switch ($failure) {
                case 'not sent':
                    return false;
                case 'reply missing':
                    return array_slice($replies, 1);
                case 'connection lost':
                    throw new RedisException('gone');
            }
            return $replies;
        };
        $redis = $this->redis($exec, $failure === 'refused' ? 'OOM command not allowed' : null);
        $redis->expects($this->once())->method('close');
        try {
            RedisTool::pipelineInBatches($redis, $this->commands(12), 5);
            $this->fail('The failure was not reported.');
        } catch (RedisException $e) {
            $this->assertCount(1, $this->sent);
        }
    }

    public static function failures()
    {
        return [['not sent'], ['reply missing'], ['refused'], ['connection lost']];
    }

    public function testAFailureDropsTheSharedConnection()
    {
        $redis = $this->redis(function () { return false; });
        $shared = new ReflectionProperty(RedisTool::class, 'connection');
        $before = $shared->getValue();
        $shared->setValue(null, $redis);
        try {
            RedisTool::pipelineInBatches($redis, $this->commands(1));
            $this->fail('The failure was not reported.');
        } catch (RedisException $e) {
            $this->assertNull($shared->getValue());
        } finally {
            $shared->setValue(null, $before);
        }
    }
}
