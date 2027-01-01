<?php

// Isolated retention-test datasource. SQL and advisory locks use the real
// disposable database. Logical schema metadata is mapped to the random test
// table so no application audit table is ever modified.
require_once __DIR__ . '/../app/Lib/Migration/Collation.php';
require_once __DIR__ . '/../app/Lib/Migration/Grammar/AbstractGrammar.php';
require_once __DIR__ . '/../app/Lib/Migration/SchemaInspector.php';
require_once __DIR__ . '/../app/Lib/Migration/LogTableUpgrade.php';

class RetentionTestDataSource
{
    public $cacheSources = true;
    public $legacy = false;
    public $createdIndex = true;

    private $pdo;
    private $table;

    public function __construct(PDO $pdo, string $table)
    {
        $this->pdo = $pdo;
        $this->table = $table;
    }

    public function getConnection() { return $this->pdo; }
    public function fullTableName($model) { return $this->table; }
    public function rawQuery($sql) { return $this->pdo->query($sql); }
    public function listSources()
    {
        return $this->legacy ? ['audit_logs', 'audit_logs_legacy'] : ['audit_logs'];
    }
    public function index($table)
    {
        return $this->createdIndex ? ['created' => ['column' => 'created', 'unique' => false]] : [];
    }
}

class Mysql extends RetentionTestDataSource {}
