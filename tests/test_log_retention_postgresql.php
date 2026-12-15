<?php
// Regression: a competing PostgreSQL deletion must not leave expired candidates.
class App { public static function uses($class, $package) {} }
class AppModel {
    public $source;
    public function getDataSource() { return $this->source; }
    public function getSqlDialect() { return new SqlDialect($this->getDataSource()); }
}
require __DIR__ . '/../app/Model/AuditLog.php';
require_once __DIR__ . '/../app/Lib/Migration/SqlDialect.php';
function connection(): PDO {
    $dsn = getenv('MISP_RETENTION_TEST_DSN');
    if (!$dsn || getenv('GITHUB_ACTIONS') !== 'true') {
        throw new RuntimeException('Disposable CI database required');
    }
    return new PDO($dsn, getenv('MISP_RETENTION_TEST_USER'), getenv('MISP_RETENTION_TEST_PASSWORD'), [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
}
function model(PDO $pdo, string $table): AuditLog {
    $model = (new ReflectionClass('AuditLog'))->newInstanceWithoutConstructor();
    $model->source = new class($pdo, $table) {
        private $pdo;
        private $table;
        public function __construct($pdo, $table) { $this->pdo = $pdo; $this->table = $table; }
        public function getConnection() { return $this->pdo; }
        public function fullTableName($model) { return $this->table; }
    };
    return $model;
}
function check(bool $ok, string $message): void {
    if (!$ok) { throw new RuntimeException($message); }
}
if (($argv[1] ?? '') === 'worker') {
    $pdo = connection();
    $table = $argv[2];
    check((bool)preg_match('/^retention_concurrency_[a-f0-9]{12}$/D', $table), 'Invalid test table');
    $pdo->exec("SET lock_timeout = '30s'");
    echo "READY\n";
    flush();
    try {
        $count = model($pdo, $table)->enforceRetention(30);
        echo json_encode(['count' => $count, 'transaction' => $pdo->inTransaction()]) . "\n";
    } catch (Throwable $e) {
        echo json_encode(['error' => $e->getMessage(), 'transaction' => $pdo->inTransaction()]) . "\n";
    }
    exit;
}
function startWorker(string $table): array {
    $process = proc_open([PHP_BINARY, __FILE__, 'worker', $table], [1 => ['pipe','w'], 2 => ['pipe','w']], $pipes);
    check(is_resource($process), 'Worker could not start');
    stream_set_timeout($pipes[1], 120);
    check(trim((string)fgets($pipes[1])) === 'READY', 'Worker did not become ready');
    return [$process, $pipes];
}
function finishWorker(array $worker): array {
    [$process, $pipes] = $worker;
    $line = fgets($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    check(proc_close($process) === 0, 'Worker failed: ' . $err);
    $result = json_decode((string)$line, true, 512, JSON_THROW_ON_ERROR);
    check($result['transaction'] === false, 'Transaction left open');
    echo json_encode($result) . "\n";
    return $result;
}
// Force a stale PostgreSQL candidate snapshot by committing a competing
// deletion only after the actual retention command reaches a lock wait.
if (($argv[1] ?? '') === 'competing-delete') {
    $pdo = connection();
    check($pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'pgsql', 'PostgreSQL-specific test');
    $table = 'retention_concurrency_' . bin2hex(random_bytes(6));
    $pdo->exec("CREATE TABLE $table (id INTEGER PRIMARY KEY, created TIMESTAMP NOT NULL)");
    try {
        $pdo->exec("CREATE INDEX {$table}_created ON $table (created)");
        $pdo->exec("INSERT INTO $table SELECT i, TIMESTAMP '2000-01-01' FROM generate_series(1,20001) AS i");
        $pdo->exec("INSERT INTO $table VALUES (30000, '2099-01-01')");
        $pdo->beginTransaction();
        $pdo->exec("DELETE FROM $table WHERE id <= 10000");
        $worker = startWorker($table);
        $observer = connection();
        $wait = $observer->prepare("SELECT count(*) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND wait_event_type = 'Lock' AND query LIKE ?");
        $deadline = microtime(true) + 10;
        do {
            $wait->execute(["%DELETE FROM $table%"]);
            $blocked = (int)$wait->fetchColumn() > 0;
            $wait->closeCursor();
            if (!$blocked) { usleep(20000); }
        } while (!$blocked && microtime(true) < $deadline);
        check($blocked, 'Worker did not reach a database lock wait');
        $pdo->commit();
        $result = finishWorker($worker);
        check(isset($result['count']), 'Retention failed unexpectedly');
        $remaining = (int)$pdo->query("SELECT COUNT(*) FROM $table WHERE id < 30000")->fetchColumn();
        echo "Competing delete: worker deleted {$result['count']}, remaining expired $remaining\n";
        check($result['count'] === 10001, 'Committed deletion count mismatch');
        check((int)$pdo->query("SELECT COUNT(*) FROM $table WHERE id=30000")->fetchColumn() === 1, 'Retained row lost');
        check($remaining === 0, 'Retention returned successfully while expired candidates remained');
    } finally {
        if ($pdo->inTransaction()) { $pdo->rollBack(); }
        $pdo->exec("DROP TABLE $table");
    }
    exit;
}
throw new InvalidArgumentException('Expected competing-delete or worker mode.');
