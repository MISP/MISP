<?php
/**
 * A warninglist can be created without a description (#10027), against the
 * configured MySQL/MariaDB database.
 *
 * Every test runs in a transaction that is rolled back. Skipped unless
 * ATTRIBUTE_VALUE_DB_TESTS is set, and it boots the real application, so it
 * must run on its own:
 *     ATTRIBUTE_VALUE_DB_TESTS=1 ./app/Vendor/bin/phpunit app/Test/WarninglistDescriptionDbTest.php
 */

use PHPUnit\Framework\TestCase;

class WarninglistDescriptionDbTest extends TestCase
{
    private static $booted = false;

    /** @var Warninglist */
    private $warninglist;

    /** @var DboSource */
    private $db;

    protected function setUp(): void
    {
        if (!getenv('ATTRIBUTE_VALUE_DB_TESTS')) {
            $this->markTestSkipped('Needs the database, see the file header.');
        }
        if (!self::$booted) {
            if (class_exists('App', false)) {
                $this->markTestSkipped('Needs its own process: run this file alone.');
            }
            require_once __DIR__ . '/OracleBootstrap.php';
            App::uses('ClassRegistry', 'Utility');
            self::$booted = true;
        }
        $this->warninglist = ClassRegistry::init('Warninglist');
        $this->db = $this->warninglist->getDataSource();
        if (!($this->db instanceof Mysql)) {
            $this->db = null;
            $this->markTestSkipped('MySQL/MariaDB only.');
        }
        $this->db->begin();
    }

    protected function tearDown(): void
    {
        if ($this->db) {
            $this->db->rollback();
        }
    }

    private function row(array $fields = [])
    {
        return $fields + [
            'name' => 'wldesc' . bin2hex(random_bytes(4)),
            'type' => 'string',
            'category' => 'false_positive',
            'version' => 1,
            'enabled' => 0,
            'default' => 0,
        ];
    }

    private function create(array $row)
    {
        $this->warninglist->create();
        return $this->warninglist->save([
            'Warninglist' => $row,
            'WarninglistEntry' => [['value' => 'one.example']],
        ]);
    }

    private function storedDescription()
    {
        return $this->warninglist->find('first', [
            'conditions' => ['Warninglist.id' => $this->warninglist->id],
            'fields' => ['Warninglist.description'],
            'recursive' => -1,
        ])['Warninglist']['description'];
    }

    public function descriptions()
    {
        return [
            'empty' => [['description' => '']],
            'null' => [['description' => null]],
            'omitted' => [[]],
        ];
    }

    /**
     * @dataProvider descriptions
     */
    public function testAWarninglistCanBeCreatedWithoutADescription(array $description)
    {
        $saved = $this->create($this->row($description));

        $this->assertNotFalse($saved, json_encode($this->warninglist->validationErrors));
        $this->assertSame('', $this->storedDescription());
    }

    public function testADescriptionIsStillStored()
    {
        $this->assertNotFalse($this->create($this->row(['description' => 'Known resolvers'])));
        $this->assertSame('Known resolvers', $this->storedDescription());
    }

    public function testAnEditWithoutADescriptionKeepsTheStoredOne()
    {
        $this->assertNotFalse($this->create($this->row(['description' => 'Known resolvers'])));
        $id = $this->warninglist->id;

        $this->warninglist->create();
        $saved = $this->warninglist->save(['Warninglist' => ['id' => $id, 'version' => 2]]);

        $this->assertNotFalse($saved, json_encode($this->warninglist->validationErrors));
        $this->assertSame('Known resolvers', $this->storedDescription());
    }

    public function testAnEditCanClearTheDescription()
    {
        $this->assertNotFalse($this->create($this->row(['description' => 'Known resolvers'])));
        $id = $this->warninglist->id;

        $this->warninglist->create();
        $saved = $this->warninglist->save(['Warninglist' => ['id' => $id, 'description' => null]]);

        $this->assertNotFalse($saved, json_encode($this->warninglist->validationErrors));
        $this->assertSame('', $this->storedDescription());
    }

    public function testANameIsStillRequired()
    {
        $this->assertFalse($this->create($this->row(['name' => '', 'description' => ''])));
        $this->assertArrayHasKey('name', $this->warninglist->validationErrors);
        $this->assertArrayNotHasKey('description', $this->warninglist->validationErrors);
    }
}