<?php

require_once __DIR__ . '/../Vendor/autoload.php';
require_once __DIR__ . '/../Lib/Tools/AfterCommitTool.php';

use PHPUnit\Framework\TestCase;

class AfterCommitToolTest extends TestCase
{
    public function testCallbacksRunOnlyAfterCommit(): void
    {
        $db = $this->database();
        $notifications = [];

        $result = AfterCommitTool::transaction($db, function () use ($db, &$notifications) {
            $this->assertTrue(AfterCommitTool::defer(function () use ($db, &$notifications) {
                $this->assertFalse($db->inTransaction());
                $this->assertFalse(AfterCommitTool::isDeferring());
                $notifications[] = 'committed';
            }));
            $this->assertSame([], $notifications);
            return 42;
        });

        $this->assertSame(42, $result);
        $this->assertSame(['committed'], $notifications);
    }

    public function testRollbackDiscardsCallbacksBeforeRetry(): void
    {
        $db = $this->database();
        $notifications = [];
        $failure = new InvalidArgumentException('Invalid attribute');

        try {
            AfterCommitTool::transaction($db, function () use ($failure, &$notifications) {
                AfterCommitTool::defer(function () use (&$notifications) {
                    $notifications[] = 'rolled back';
                });
                throw $failure;
            });
            $this->fail('The failed save should be reported.');
        } catch (InvalidArgumentException $exception) {
            $this->assertSame($failure, $exception);
        }

        $this->assertFalse($db->inTransaction());
        $this->assertFalse(AfterCommitTool::isDeferring());
        AfterCommitTool::transaction($db, function () use (&$notifications) {
            AfterCommitTool::defer(function () use (&$notifications) {
                $notifications[] = 'retried';
            });
        });
        $this->assertSame(['retried'], $notifications);
    }

    private function database()
    {
        return new class {
            private $active = false;

            public function getConnection()
            {
                return $this;
            }

            public function inTransaction(): bool
            {
                return $this->active;
            }

            public function begin(): bool
            {
                $this->active = true;
                return true;
            }

            public function commit(): bool
            {
                $this->active = false;
                return true;
            }

            public function rollback(): void
            {
                $this->active = false;
            }
        };
    }
}
