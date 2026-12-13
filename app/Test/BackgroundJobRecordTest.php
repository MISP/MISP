<?php
/**
 * A job whose arguments cannot be stored as JSON is refused when it is queued,
 * and a queued record that does not decode to a job is dropped by the worker
 * instead of ending the worker process.
 */

use PHPUnit\Framework\TestCase;

if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package = null)
        {
        }
    }
}

require_once __DIR__ . '/../Lib/Tools/BackgroundJobsTool.php';

class BackgroundJobRecordTest extends TestCase
{
    private function validate(array $args)
    {
        $tool = (new ReflectionClass('BackgroundJobsTool'))->newInstanceWithoutConstructor();
        $method = new ReflectionMethod('BackgroundJobsTool', 'validateArgs');
        $method->setAccessible(true);
        return $method->invoke($tool, $args);
    }

    public function testValidUtf8ArgumentsPass()
    {
        $this->assertTrue($this->validate(['contactemail', 7, "Grüße, こんにちは", false, 195, 42]));
        $this->assertTrue($this->validate(['enrichment', 195, 7, '["dns","urlhaus"]', 42]));
    }

    public function testInvalidUtf8ArgumentIsRefused()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->validate(['contactemail', 7, "broken \xC3\x28 text", false, 195, 42]);
    }

    public function testInvalidUtf8InANestedArgumentIsRefused()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->validate(['enrichment', 195, ['module' => "\xFF\xFE"], 42]);
    }

    /**
     * @param mixed $record What the Redis client returns for the popped entry
     * @return array [dequeued value, logged errors]
     */
    private function dequeue($record)
    {
        if (!class_exists('CakeLog', false)) {
            eval('class CakeLog {
                public static $errors = [];
                public static function error($message) { self::$errors[] = $message; return true; }
            }');
        }
        if (!class_exists('BackgroundJob', false)) {
            require __DIR__ . '/../Lib/Tools/BackgroundJobs/BackgroundJob.php';
        }
        $redis = new class($record) {
            private $record;

            public function __construct($record)
            {
                $this->record = $record;
            }

            public function blpop($queue, $timeout)
            {
                return $this->record === null ? [] : [$queue, $this->record];
            }
        };
        $tool = (new ReflectionClass('BackgroundJobsTool'))->newInstanceWithoutConstructor();
        $property = new ReflectionProperty('BackgroundJobsTool', 'RedisConnection');
        $property->setAccessible(true);
        $property->setValue($tool, $redis);

        $result = $tool->dequeue(BackgroundJobsTool::EMAIL_QUEUE, 1);
        return [$result, CakeLog::$errors];
    }

    private function wellFormed()
    {
        return [
            'id' => 'c5b5d3e2-6e1a-4b8e-9d39-2f6f0f6d9a10',
            'command' => BackgroundJobsTool::CMD_EVENT,
            'args' => ['contactemail', '7', 'hello', false, 195, 42],
            'metadata' => ['job_id' => 42],
        ];
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testWellFormedRecordIsReturned()
    {
        [$job, $errors] = $this->dequeue($this->wellFormed());

        $this->assertInstanceOf(BackgroundJob::class, $job);
        $this->assertSame('c5b5d3e2-6e1a-4b8e-9d39-2f6f0f6d9a10', $job->id());
        $this->assertSame(['contactemail', '7', 'hello', false, 195, 42], $job->args());
        $this->assertSame([], $errors);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testEmptyQueueReturnsNothing()
    {
        [$job, $errors] = $this->dequeue(null);

        $this->assertNull($job);
        $this->assertSame([], $errors);
    }

    public function malformedRecords()
    {
        $noCommand = $this->wellFormed();
        unset($noCommand['command']);
        $stringArgs = $this->wellFormed();
        $stringArgs['args'] = 'contactemail 7';
        $intId = $this->wellFormed();
        $intId['id'] = 5;
        return [
            'undecodable JSON comes back as a string' => ['{"id":"c5b5d3e2","command":"event","args":["contactemail","7",'],
            'false' => [false],
            'integer' => [7],
            'array without a command' => [$noCommand],
            'arguments that are not a list' => [$stringArgs],
            'id that is not a string' => [$intId],
        ];
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     * @dataProvider malformedRecords
     */
    public function testMalformedRecordIsDroppedAndLogged($record)
    {
        [$job, $errors] = $this->dequeue($record);

        $this->assertNull($job);
        $this->assertCount(1, $errors);
        $this->assertStringContainsString('malformed', $errors[0]);
    }
}
