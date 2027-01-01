<?php

use PHPUnit\Framework\TestCase;

/**
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class AuditLogRetentionTest extends TestCase
{
    protected function setUp(): void
    {
        if (!class_exists('App', false)) {
            class_alias(AuditRetentionTestApp::class, 'App');
        }
        if (!class_exists('AppModel', false)) {
            class_alias(AuditRetentionTestModel::class, 'AppModel');
        }
        require_once __DIR__ . '/../Model/AuditLog.php';
        require_once __DIR__ . '/../Lib/Migration/SqlDialect.php';
        require_once __DIR__ . '/../../tests/retention_test_support.php';
    }

    public function testValidation(): void
    {
        foreach ([0, '0', 1, '1825', 1825] as $valid) {
            $this->assertSame((int)$valid, AuditLogRetentionPolicy::parseDays($valid));
        }
        foreach ([null, true, false, -1, 1826, 1.0, '1.5', '1e2', ' 1', '01', '', []] as $invalid) {
            try {
                AuditLogRetentionPolicy::parseDays($invalid);
                $this->fail('Invalid retention accepted.');
            } catch (InvalidArgumentException $e) {
                $this->assertNotEmpty($e->getMessage());
            }
        }
    }

    private function withDatabase(callable $test): void
    {
        $dsn = getenv('MISP_RETENTION_TEST_DSN');
        if (!$dsn) {
            $this->markTestSkipped('Retention test database not configured.');
        }
        $pdo = new PDO($dsn, getenv('MISP_RETENTION_TEST_USER'), getenv('MISP_RETENTION_TEST_PASSWORD'), [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        $table = 'audit_retention_' . bin2hex(random_bytes(6));
        $mysql = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql';
        $pdo->exec("CREATE TABLE $table (id INTEGER PRIMARY KEY, created " . ($mysql ? 'DATETIME' : 'TIMESTAMP') . " NOT NULL)" . ($mysql ? ' ENGINE=InnoDB' : ''));
        $pdo->exec("CREATE INDEX {$table}_created ON $table (created)");
        try {
            $model = (new ReflectionClass('AuditLog'))->newInstanceWithoutConstructor();
            $model->retentionTestSource = $mysql ? new Mysql($pdo, $table) : new RetentionTestDataSource($pdo, $table);
            $cutoff = (new DateTimeImmutable('today'))->modify('-30 days');
            $insert = $pdo->prepare("INSERT INTO $table (id, created) VALUES (?, ?)");
            $pdo->beginTransaction();
            for ($id = 1; $id <= 10002; $id++) {
                // The two lowest IDs expire last, regardless of insertion order.
                $seconds = $id <= 2 ? 1 : $id;
                $insert->execute([$id * 2, $cutoff->modify("-$seconds seconds")->format('Y-m-d H:i:s')]);
            }
            $insert->execute([1, $cutoff->format('Y-m-d H:i:s')]);
            $insert->execute([10001, $cutoff->modify('+1 day')->format('Y-m-d H:i:s')]);
            $pdo->commit();
            $test($model, $pdo, $table);
        } finally {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            $pdo->exec("DROP TABLE $table");
        }
    }

    public function testDeletion(): void
    {
        $this->withDatabase(function ($model, $pdo, $table) {
            $this->assertSame(0, $model->enforceRetention(0));
            $this->assertSame(10004, (int)$pdo->query("SELECT COUNT(*) FROM $table")->fetchColumn());
            $deleted = 0;
            $actualCutoff = null;
            $this->assertSame(10002, $model->enforceRetention(30, $deleted, $actualCutoff));
            $this->assertSame(10002, $deleted);
            $this->assertSame((new DateTimeImmutable('today'))->modify('-30 days')->format('Y-m-d H:i:s'), $actualCutoff);
            $this->assertSame([1, 10001], array_map('intval', $pdo->query("SELECT id FROM $table ORDER BY id")->fetchAll(PDO::FETCH_COLUMN)));
            $this->assertSame(0, $model->enforceRetention(30));
        });
    }

    public function testUpgradeGuardsAndLockRelease(): void
    {
        $this->withDatabase(function ($model, $pdo, $table) {
            $source = $model->retentionTestSource;
            $other = new PDO(getenv('MISP_RETENTION_TEST_DSN'), getenv('MISP_RETENTION_TEST_USER'), getenv('MISP_RETENTION_TEST_PASSWORD'), [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
            $otherSource = $source instanceof Mysql ? new Mysql($other, $table) : new RetentionTestDataSource($other, $table);
            $maintenance = new LogTableUpgrade(new SchemaInspector($otherSource));

            // The existing upstream lock must exclude retention on another
            // connection, without deleting any rows or releasing its lock.
            $this->assertTrue($maintenance->lock());
            try {
                $this->assertDeferred($model, $pdo, $table, 'holds the lock');
                $this->assertDeferred($model, $pdo, $table, 'holds the lock');
            } finally {
                $maintenance->unlock();
            }

            // An interrupted, or copied-but-not-finished, upgrade may leave
            // the legacy table even when nobody currently holds the lock.
            $source->legacy = true;
            $this->assertDeferred($model, $pdo, $table, 'finish it first');
            $source->legacy = false;
            $source->createdIndex = false;
            $this->assertDeferred($model, $pdo, $table, 'index is missing');
            $source->createdIndex = true;

            // The guard must release its lock on rejection and on success.
            $this->assertTrue($maintenance->lock());
            $maintenance->unlock();
            $this->assertSame(10002, $model->enforceRetention(30));
            $this->assertTrue($maintenance->lock());
            $maintenance->unlock();
            $this->assertSame([1, 10001], array_map('intval', $pdo->query("SELECT id FROM $table ORDER BY id")->fetchAll(PDO::FETCH_COLUMN)));
        });
    }

    private function assertDeferred(AuditLog $model, PDO $pdo, string $table, string $message): void
    {
        $deleted = null;
        try {
            $model->enforceRetention(30, $deleted);
            $this->fail('Retention should have been deferred.');
        } catch (RuntimeException $e) {
            $this->assertStringContainsString($message, $e->getMessage());
        }
        $this->assertSame(0, $deleted);
        $this->assertFalse($pdo->inTransaction());
        $this->assertSame(10004, (int)$pdo->query("SELECT COUNT(*) FROM $table")->fetchColumn());
    }

    /** @dataProvider failureBatches */
    public function testRollbackAndRecovery(int $rejectId, int $committed): void
    {
        $this->withDatabase(function ($model, $pdo, $table) use ($rejectId, $committed) {
            $trigger = $table . '_reject';
            // Failure injection requires TRIGGER privilege; with binary logging enabled,
            // the disposable database may also need log_bin_trust_function_creators=1.
            $mysql = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql';
            if ($mysql) {
                $pdo->exec("CREATE TRIGGER $trigger BEFORE DELETE ON $table FOR EACH ROW BEGIN IF OLD.id = $rejectId THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'injected deletion failure'; END IF; END");
            } else {
                $pdo->exec("CREATE FUNCTION $trigger() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN IF OLD.id = $rejectId THEN RAISE EXCEPTION ''injected deletion failure''; END IF; RETURN OLD; END;'");
            }
            try {
                if (!$mysql) {
                    $pdo->exec("CREATE TRIGGER $trigger BEFORE DELETE ON $table FOR EACH ROW EXECUTE FUNCTION $trigger()");
                }
                try {
                    $deleted = 0;
                    $model->enforceRetention(30, $deleted);
                    $this->fail('Expected a database failure.');
                } catch (RuntimeException $e) {
                    $this->assertStringContainsString("$committed committed deletions", $e->getMessage());
                    $this->assertStringContainsString('injected deletion failure', $e->getMessage());
                }
                $this->assertSame($committed, $deleted);
                $this->assertFalse($pdo->inTransaction());
                $this->assertSame(10004 - $committed, (int)$pdo->query("SELECT COUNT(*) FROM $table")->fetchColumn());
                if ($committed === 10000) {
                    $this->assertSame([1, 2, 4, 10001], array_map('intval', $pdo->query("SELECT id FROM $table ORDER BY id")->fetchAll(PDO::FETCH_COLUMN)));
                }
            } finally {
                if ($pdo->inTransaction()) {
                    $pdo->rollBack();
                }
                if ($mysql) {
                    $pdo->exec("DROP TRIGGER $trigger");
                } else {
                    $pdo->exec("DROP TRIGGER IF EXISTS $trigger ON $table");
                    $pdo->exec("DROP FUNCTION $trigger()");
                }
            }
            $this->assertSame(10002 - $committed, $model->enforceRetention(30));
            $this->assertSame([1, 10001], array_map('intval', $pdo->query("SELECT id FROM $table ORDER BY id")->fetchAll(PDO::FETCH_COLUMN)));
        });
    }

    public function failureBatches(): array
    {
        return [[20004, 0], [4, 10000]];
    }
}

class AuditRetentionTestApp
{
    public static function uses($class, $package) {}
}

class AuditRetentionTestModel
{
    public $retentionTestSource;
    public function getDataSource() { return $this->retentionTestSource; }
    public function getSqlDialect() { return new SqlDialect($this->getDataSource()); }
}
