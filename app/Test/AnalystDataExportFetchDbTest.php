<?php
/**
 * AnalystData::fetchForExport(): the rows on a set of uuids under their own
 * ACL, with no replies nested in and, for relationships, no target preview;
 * the model flags it changes are back as they were afterwards.
 *
 * Everything is saved inside the test's transaction, which is rolled back.
 * The lesser user belongs to another organisation than the analyst data.
 *
 * Skipped unless ATTRIBUTE_VALUE_DB_TESTS is set, and it boots the real
 * application, so it must run on its own:
 *   ATTRIBUTE_VALUE_DB_TESTS=1 app/Vendor/bin/phpunit app/Test/AnalystDataExportFetchDbTest.php
 */

use PHPUnit\Framework\TestCase;

class AnalystDataExportFetchDbTest extends TestCase
{
    private static $booted = false;

    /** @var Note */
    private $note;

    /** @var Relationship */
    private $relationship;

    /** @var DboSource */
    private $db;

    /** @var DbFixture */
    private $fixture;

    /** @var array */
    private $admin;

    /** @var array */
    private $lesser;

    /** @var string */
    private $event;

    /** @var array name => uuid */
    private $rows = [];

    /** @var mixed */
    private $currentUserId;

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
            require_once __DIR__ . '/DbFixtureSupport.php';
            App::uses('ClassRegistry', 'Utility');
            App::uses('CakeText', 'Utility');
            self::$booted = true;
        }
        $this->note = ClassRegistry::init('Note');
        $this->relationship = ClassRegistry::init('Relationship');
        $this->db = $this->note->getDataSource();
        $this->currentUserId = Configure::read('CurrentUserId');

        $this->db->begin();
        $this->fixture = new DbFixture();
        $this->admin = $this->fixture->admin();
        $this->lesser = $this->fixture->user($this->fixture->org());
        Configure::write('CurrentUserId', $this->admin['id']);
        $this->event = $this->fixture->event($this->admin)['uuid'];
        $this->rows['note'] = $this->save($this->note, [
            'note' => 'exported',
            'object_type' => 'Event',
            'object_uuid' => $this->event,
            'distribution' => 3,
        ]);
        $this->rows['reply'] = $this->save($this->note, [
            'note' => 'reply',
            'object_type' => 'Note',
            'object_uuid' => $this->rows['note'],
            'distribution' => 3,
        ]);
        foreach (['shared' => 3, 'own' => 0] as $name => $distribution) {
            $this->rows[$name] = $this->save($this->relationship, [
                'relationship_type' => $name,
                'object_type' => 'Note',
                'object_uuid' => $this->rows['note'],
                'related_object_type' => 'Event',
                'related_object_uuid' => $this->event,
                'distribution' => $distribution,
            ]);
        }
    }

    protected function tearDown(): void
    {
        if (!$this->db) {
            return;
        }
        Configure::write('CurrentUserId', $this->currentUserId);
        $this->db->rollback();
    }

    public function testNotesComeWithoutReplies()
    {
        $this->note->fetchRecursive = true;
        $rows = $this->note->fetchForExport($this->admin, [$this->event]);
        $this->assertSame([$this->rows['note']], $this->uuids($rows, $this->event, 'Note'));
        $this->assertArrayNotHasKey('Note', $rows[$this->event]['Note'][0]);
        $this->assertTrue($this->note->fetchRecursive);

        $nested = $this->note->fetchForUuids([$this->event], $this->admin);
        $this->assertSame($this->rows['reply'], $nested[$this->event]['Note'][0]['Note'][0]['uuid']);
    }

    public function testRelationshipsComeWithoutTargetPreview()
    {
        $this->relationship->fetchRecursive = true;
        $rows = $this->relationship->fetchForExport($this->admin, [$this->rows['note']]);
        $found = $rows[$this->rows['note']]['Relationship'];
        $this->assertCount(2, $found);
        foreach ($found as $row) {
            $this->assertArrayNotHasKey('related_object', $row);
        }
        $this->assertTrue($this->relationship->fetchRecursive);

        $previewed = $this->relationship->fetchForUuids([$this->rows['note']], $this->admin);
        $this->assertNotEmpty($previewed[$this->rows['note']]['Relationship'][0]['related_object']);
    }

    public function testTheRowsOwnAclApplies()
    {
        $rows = $this->relationship->fetchForExport($this->lesser, [$this->rows['note']]);
        $this->assertSame([$this->rows['shared']], $this->uuids($rows, $this->rows['note'], 'Relationship'));
    }

    private function uuids(array $rows, $parent, $type)
    {
        return array_column($rows[$parent][$type] ?? [], 'uuid');
    }

    /**
     * @return string the uuid of the saved row
     */
    private function save(AnalystData $model, array $row)
    {
        $row['uuid'] = CakeText::uuid();
        $model->current_user = $this->admin;
        $model->create();
        $saved = $model->save([$model->current_type => $row]);
        $this->assertNotFalse($saved, json_encode($model->validationErrors));
        return $row['uuid'];
    }
}
