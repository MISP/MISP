<?php
/**
 * Exercise the real MISP datasource and LogTableUpgrade on a disposable
 * database loaded from an install baseline. Never run against a live instance.
 */
if (getenv('MISP_RETENTION_UPGRADE_TEST') !== '1') {
    throw new RuntimeException('This test requires a disposable retention_test database.');
}

require_once __DIR__ . '/../app/Test/OracleBootstrap.php';
App::uses('ClassRegistry', 'Utility');
App::uses('SchemaInspector', 'Migration');
App::uses('LogTableUpgrade', 'Migration');

function checkRetentionUpgrade($condition, $message)
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

$model = ClassRegistry::init('AuditLog');
$db = $model->getDataSource();
$pdo = $db->getConnection();
$mysql = $db instanceof Mysql;
$schema = new SchemaInspector($db);
$upgrade = new LogTableUpgrade($schema);
checkRetentionUpgrade($pdo->query($mysql ? 'SELECT DATABASE()' : 'SELECT current_database()')->fetchColumn() === 'retention_test',
    'Refusing to modify a database other than retention_test.');
checkRetentionUpgrade(!$schema->hasTable('audit_logs_legacy'), 'Expected a fresh install baseline.');
checkRetentionUpgrade((int)$pdo->query('SELECT COUNT(*) FROM audit_logs')->fetchColumn() === 0, 'Expected an empty audit log.');
checkRetentionUpgrade($schema->hasIndex('audit_logs', 'created', false), 'Fresh install is missing the retention index.');

$cutoff = (new DateTimeImmutable('today'))->modify('-30 days');
$old = $cutoff->modify('-1 day')->format('Y-m-d H:i:s');
$boundary = $cutoff->format('Y-m-d H:i:s');
$insert = $pdo->prepare("INSERT INTO audit_logs (id, created, user_id, org_id, request_type, action, model, model_id) VALUES (?, ?, 1, 1, 2, 'add', 'Event', 1)");
$insert->execute([1, $old]);
$insert->execute([2, $boundary]);
$insert->execute([3, $old]);
$insert->closeCursor();
unset($insert);

$ids = static function () use ($pdo) {
    return array_map('intval', $pdo->query('SELECT id FROM audit_logs ORDER BY id')->fetchAll(PDO::FETCH_COLUMN));
};
$deferred = static function ($reason) use ($model, $ids) {
    $before = $ids();
    $deleted = -1;
    try {
        $model->enforceRetention(30, $deleted);
        throw new LogicException('Retention should have been deferred.');
    } catch (RuntimeException $e) {
        checkRetentionUpgrade(str_contains($e->getMessage(), $reason), 'Unexpected retention failure: ' . $e->getMessage());
    }
    checkRetentionUpgrade($deleted === 0 && $ids() === $before, 'Deferred retention modified the audit log.');
};
$locked = static function (callable $operation) use ($upgrade) {
    checkRetentionUpgrade($upgrade->lock(), 'Could not obtain the upgrade lock.');
    try {
        return $operation();
    } finally {
        $upgrade->unlock();
    }
};

checkRetentionUpgrade($model->enforceRetention(0) === 0 && $ids() === [1, 2, 3], 'Disabled retention modified the audit log.');
// Reproduce an unindexed layout without modifying a real installation.
$pdo->exec($mysql ? 'ALTER TABLE audit_logs DROP INDEX created' : 'DROP INDEX idx_audit_logs_created');
$deferred('index is missing');
echo "Unindexed layout: retention deferred.\n";

$locked(static function () use ($upgrade) {
    checkRetentionUpgrade($upgrade->swap('audit_logs'), 'Expected the unindexed layout to be swapped.');
    $interruption = new RuntimeException('Intentional interruption after the first copy batch.');
    try {
        $upgrade->copy('audit_logs', 1, 0, null, static function () use ($interruption) {
            throw $interruption;
        });
        throw new LogicException('Expected the copy to be interrupted.');
    } catch (RuntimeException $e) {
        if ($e !== $interruption) {
            throw $e;
        }
    }
});
checkRetentionUpgrade($ids() === [3], 'Expected the newest legacy row to have been copied.');
checkRetentionUpgrade($upgrade->bounds('audit_logs')['next'] === 3, 'Unexpected backfill progress marker.');
$deferred('finish it first');
checkRetentionUpgrade($upgrade->bounds('audit_logs')['next'] === 3, 'Retention changed the backfill progress marker.');
echo "Interrupted copy: retention deferred; progress preserved.\n";

// A new row written to the replacement table must survive the resumed copy.
$insert = $pdo->prepare("INSERT INTO audit_logs (created, user_id, org_id, request_type, action, model, model_id) VALUES (?, 1, 1, 2, 'add', 'Event', 1)");
$insert->execute([$boundary]);
$insert->closeCursor();
unset($insert);
$liveIds = $ids();
checkRetentionUpgrade(count($liveIds) === 2 && $liveIds[0] === 3 && $liveIds[1] > 3, 'New write did not receive a distinct ID.');
$liveId = $liveIds[1];

$locked(static function () use ($upgrade) {
    checkRetentionUpgrade($upgrade->copy('audit_logs', 1) === 2, 'Resumed copy did not restore the remaining two rows.');
});
checkRetentionUpgrade($ids() === [1, 2, 3, $liveId], 'Resumed copy lost or duplicated rows.');
$deferred('finish it first');
echo "Fully copied, not finished: retention deferred.\n";

$locked(static function () use ($upgrade) {
    checkRetentionUpgrade($upgrade->finish('audit_logs') === 0, 'Finish unexpectedly discarded uncopied rows.');
});
checkRetentionUpgrade(!$schema->hasTable('audit_logs_legacy'), 'Legacy table still exists after finish.');
checkRetentionUpgrade($schema->hasIndex('audit_logs', 'created', false), 'Replacement is missing the retention index.');
$deleted = 0;
checkRetentionUpgrade($model->enforceRetention(30, $deleted) === 2 && $deleted === 2, 'Expected exactly two expired rows to be deleted.');
checkRetentionUpgrade($ids() === [2, $liveId], 'Retention removed a boundary or live row.');
checkRetentionUpgrade($model->enforceRetention(30) === 0, 'A second run was not idempotent.');
echo "Finished upgrade: two expired rows deleted; boundary and live rows preserved; repeat is a no-op.\n";
