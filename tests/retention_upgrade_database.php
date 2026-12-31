<?php
// CI-only configuration for the disposable retention upgrade database.
class DATABASE_CONFIG
{
    public $default;

    public function __construct()
    {
        if (getenv('MISP_RETENTION_UPGRADE_TEST') !== '1') {
            throw new RuntimeException('This configuration is only for retention upgrade CI.');
        }
        $postgres = getenv('MISP_RETENTION_UPGRADE_DB_DRIVER') === 'pgsql';
        $this->default = [
            'datasource' => $postgres ? 'Database/PostgresObserverExtended' : 'Database/MysqlObserverExtended',
            'persistent' => false,
            'host' => '127.0.0.1',
            'port' => (int)getenv('MISP_RETENTION_UPGRADE_DB_PORT'),
            'login' => 'retention',
            'password' => 'retention-test',
            'database' => 'retention_test',
            'schema' => 'public',
            'prefix' => '',
            'encoding' => $postgres ? 'utf8' : 'utf8mb4',
            'flags' => [PDO::ATTR_STRINGIFY_FETCHES => true],
        ];
    }
}
