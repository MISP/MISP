<?php
/**
 * The migration that folds the Legacy STIX galaxies runs the routine every
 * galaxy update runs, and is applied whether or not anything moved. What the
 * routine does is LegacyStixGalaxiesTest's; here a fake galaxies table answers
 * its first reads.
 */

require_once __DIR__ . '/MigrationLedgerStubs.php';
require_once APPLIBS . 'Tools/LegacyStixGalaxies.php';
require_once APPLIBS . 'Migration/Migrations/Migration_20261209_213629_fold_legacy_stix_galaxies.php';

use PHPUnit\Framework\TestCase;

if (!class_exists('ClassRegistry', false)) {
    class ClassRegistry
    {
        public static $instances = array();

        public static function init($name)
        {
            if (!isset(self::$instances[$name])) {
                throw new RuntimeException("No fake registered for $name.");
            }
            return self::$instances[$name];
        }
    }
}

/** galaxies: answers each find() with the next queued result, or fails. */
class FoldLegacyStixMigrationGalaxies
{
    public $answers = array();
    public $queries = array();
    /** @var Throwable|null */
    public $failure = null;

    public function find($type, $query)
    {
        if ($this->failure !== null) {
            throw $this->failure;
        }
        $this->queries[] = $query;
        return empty($this->answers) ? array() : array_shift($this->answers);
    }
}

class FoldLegacyStixMigrationLog
{
    public $entries = array();

    public function createLogEntry($user, $action, $model, $modelId = 0, $title = '', $change = '')
    {
        $this->entries[] = compact('action', 'title');
    }
}

class FoldLegacyStixGalaxiesMigrationTest extends TestCase
{
    const MIGRATION = 'Migration_20261209_213629_fold_legacy_stix_galaxies';

    /** @var FoldLegacyStixMigrationGalaxies */
    private $galaxies;

    protected function setUp(): void
    {
        $this->galaxies = new FoldLegacyStixMigrationGalaxies();
        ClassRegistry::$instances['Galaxy'] = $this->galaxies;
    }

    protected function tearDown(): void
    {
        unset(ClassRegistry::$instances['Galaxy'], ClassRegistry::$instances['Log']);
    }

    private function migration()
    {
        $class = self::MIGRATION;
        return new $class();
    }

    public function testItIsDataOnly()
    {
        $migration = $this->migration();
        $this->assertFalse($migration->requiresLogout);
        $this->assertSame('20261209_213629_fold_legacy_stix_galaxies', $migration->id());
        foreach (array(AbstractGrammar::FLAVOUR_MYSQL, AbstractGrammar::FLAVOUR_PGSQL) as $flavour) {
            $schema = new SchemaBuilder(AbstractGrammar::offline($flavour));
            $migration->up($schema);
            $this->assertSame(array(), $schema->toSql(), $flavour);
        }
    }

    public function testWithNoLegacyStixGalaxyTheFoldRunsAndItIsApplied()
    {
        $this->assertTrue($this->migration()->afterUp());

        $this->assertNotEmpty($this->galaxies->queries, 'the fold looked for Legacy STIX galaxies');
    }

    /** No fake can be written to and no other model is registered: nothing moves. */
    public function testALegacyGalaxyWhoseStixGalaxyIsNotLoadedLeavesItAppliedWithNothingMoved()
    {
        $this->galaxies->answers = array(
            array(array('Galaxy' => array(
                'id' => 12,
                'uuid' => '8b6a7c7e-6e51-5f2a-9b1b-5c3e0f4a1d27',
                'type' => 'stix-2.1-malware',
            ))),
            array(),
        );

        $this->assertTrue($this->migration()->afterUp());
    }

    /** The next galaxy update folds again: a failure does not hold back later migrations. */
    public function testAFoldThatFailsIsLoggedAndLeavesItApplied()
    {
        $log = new FoldLegacyStixMigrationLog();
        ClassRegistry::$instances['Log'] = $log;
        $this->galaxies->failure = new RuntimeException('Table galaxies is gone.');

        $this->assertTrue($this->migration()->afterUp());

        $this->assertCount(1, $log->entries);
        $this->assertSame('error', $log->entries[0]['action']);
    }
}
