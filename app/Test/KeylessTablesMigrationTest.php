<?php
/**
 * The migration that gives bruteforces, system_settings and attr_value_counts
 * an id, against scripted live schemas: the classic keyless and naturally
 * keyed tables, a bruteforces table MySQL keyed on an invisible my_row_id, and
 * a re-run after a partial failure.
 *
 * @see MigrationSchemaStubs.php for how the real Cake drivers are loaded without a connection.
 */

require_once __DIR__ . '/MigrationSchemaStubs.php';
require_once APPLIBS . 'Migration/AbstractMigration.php';
require_once APPLIBS . 'Migration/Migrations/Migration_20260909_175232_add_id_to_keyless_tables.php';

use PHPUnit\Framework\TestCase;

if (!class_exists('KeylessTablesTestInspector', false)) {
    /**
     * A schema inspector with a scripted answer: table => its columns and its
     * indexes, the latter in the shape the drivers' index() returns.
     */
    class KeylessTablesTestInspector extends SchemaInspector
    {
        public $tables = array();

        public function __construct(array $tables)
        {
            parent::__construct(new MigrationTestMysql());
            $this->tables = $tables;
        }

        public function hasTable($table)
        {
            return isset($this->tables[$table]);
        }

        public function columns($table)
        {
            if (!isset($this->tables[$table])) {
                return array();
            }
            return array_fill_keys($this->tables[$table]['columns'], array());
        }

        public function indexes($table)
        {
            return isset($this->tables[$table]) ? $this->tables[$table]['indexes'] : array();
        }
    }
}

class KeylessTablesMigrationTest extends TestCase
{
    const MYSQL_ID = '`id` int(11) NOT NULL AUTO_INCREMENT PRIMARY KEY FIRST';

    /**
     * @param array $tables
     * @return SchemaBuilder
     */
    private function declared(array $tables)
    {
        $migration = new Migration_20260909_175232_add_id_to_keyless_tables();
        $migration->setSchemaInspector(new KeylessTablesTestInspector($tables));
        $schema = new SchemaBuilder(new MysqlGrammar(new MigrationTestMysql()));
        $migration->up($schema);
        return $schema;
    }

    /**
     * @param array $tables Overrides of the classic shape, table => spec.
     * @return array
     */
    private function tables(array $tables = array())
    {
        return array_merge(array(
            'bruteforces' => array(
                'columns' => array('ip', 'username', 'expire'),
                'indexes' => array(),
            ),
            'system_settings' => array(
                'columns' => array('setting', 'value'),
                'indexes' => array('PRIMARY' => array('column' => 'setting', 'unique' => 1)),
            ),
            'attr_value_counts' => array(
                'columns' => array('value', 'cnt_v1', 'cnt_v2'),
                'indexes' => array('PRIMARY' => array('column' => 'value', 'unique' => 1)),
            ),
        ), $tables);
    }

    /**
     * The old key goes in the statement that brings the new one: MySQL with
     * sql_require_primary_key or sql_generate_invisible_primary_key refuses a
     * statement that leaves a table without a primary key.
     */
    public function testANaturalKeyIsReplacedInOneStatement()
    {
        $this->assertSame(
            array(
                'ALTER TABLE `bruteforces` ADD ' . self::MYSQL_ID . ';',
                'ALTER TABLE `system_settings` ADD UNIQUE INDEX `setting` (`setting`);',
                'ALTER TABLE `system_settings` DROP PRIMARY KEY, ADD ' . self::MYSQL_ID . ';',
                'ALTER TABLE `attr_value_counts` ADD UNIQUE INDEX `value` (`value`);',
                'ALTER TABLE `attr_value_counts` DROP PRIMARY KEY, ADD ' . self::MYSQL_ID . ';',
            ),
            $this->declared($this->tables())->toSql()
        );
    }

    /**
     * PostgreSQL has neither setting, and keeps a statement per operation.
     */
    public function testPostgresKeepsAStatementPerOperation()
    {
        $statements = $this->declared($this->tables())->toSql(
            new PostgresGrammar(new MigrationTestPostgres())
        );
        $this->assertSame(
            array(
                'ALTER TABLE "bruteforces" ADD "id" serial NOT NULL PRIMARY KEY;',
                'CREATE UNIQUE INDEX "idx_system_settings_setting" ON "system_settings" ("setting");',
                'ALTER TABLE "system_settings" DROP CONSTRAINT "system_settings_pkey";',
                'ALTER TABLE "system_settings" ADD "id" serial NOT NULL PRIMARY KEY;',
            ),
            array_slice($statements, 0, 4)
        );
    }

    /**
     * A table created without a key while sql_generate_invisible_primary_key
     * was on is keyed on an invisible my_row_id: it goes with its key, in the
     * statement that adds the id.
     */
    public function testAnInvisibleGeneratedKeyIsDroppedWithItsColumn()
    {
        $statements = $this->declared($this->tables(array(
            'bruteforces' => array(
                'columns' => array('my_row_id', 'ip', 'username', 'expire'),
                'indexes' => array('PRIMARY' => array('column' => 'my_row_id', 'unique' => 1)),
            ),
        )))->toSql();
        $this->assertSame(
            'ALTER TABLE `bruteforces` DROP PRIMARY KEY, DROP COLUMN `my_row_id`, ADD ' . self::MYSQL_ID . ';',
            $statements[0]
        );
    }

    /**
     * Any other key on bruteforces gives way to the id too; its columns stay.
     */
    public function testAnyOtherKeyOnBruteforcesGivesWay()
    {
        $statements = $this->declared($this->tables(array(
            'bruteforces' => array(
                'columns' => array('ip', 'username', 'expire'),
                'indexes' => array('PRIMARY' => array('column' => array('ip', 'username'), 'unique' => 1)),
            ),
        )))->toSql();
        $this->assertSame(
            'ALTER TABLE `bruteforces` DROP PRIMARY KEY, ADD ' . self::MYSQL_ID . ';',
            $statements[0]
        );
    }

    /**
     * A re-run after a partial failure declares only what is still missing.
     */
    public function testARerunDeclaresOnlyWhatIsMissing()
    {
        $this->assertSame(
            array(
                'ALTER TABLE `system_settings` DROP PRIMARY KEY, ADD ' . self::MYSQL_ID . ';',
            ),
            $this->declared($this->tables(array(
                'bruteforces' => array(
                    'columns' => array('id', 'ip', 'username', 'expire'),
                    'indexes' => array('PRIMARY' => array('column' => 'id', 'unique' => 1)),
                ),
                'system_settings' => array(
                    'columns' => array('setting', 'value'),
                    'indexes' => array(
                        'PRIMARY' => array('column' => 'setting', 'unique' => 1),
                        'setting' => array('column' => 'setting', 'unique' => 1),
                    ),
                ),
                'attr_value_counts' => array(
                    'columns' => array('id', 'value', 'cnt_v1', 'cnt_v2'),
                    'indexes' => array('PRIMARY' => array('column' => 'id', 'unique' => 1)),
                ),
            )))->toSql()
        );
    }
}
