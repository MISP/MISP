<?php
/**
 * AnalystData::captureAnalystData() on a flat row that nests its replies
 * under a key of its own type, as event JSON carries the event's own
 * threads: the row and every reply are saved. The wrapped form still is.
 *
 * Everything is saved inside the test's transaction, which is rolled back.
 *
 * Skipped unless ATTRIBUTE_VALUE_DB_TESTS is set, and it boots the real
 * application, so it must run on its own:
 *   ATTRIBUTE_VALUE_DB_TESTS=1 app/Vendor/bin/phpunit app/Test/AnalystDataCaptureNestingDbTest.php
 */

use PHPUnit\Framework\TestCase;

class AnalystDataCaptureNestingDbTest extends TestCase
{
    private static $booted = false;

    /** @var Note */
    private $note;

    /** @var Opinion */
    private $opinion;

    /** @var DboSource */
    private $db;

    /** @var array */
    private $admin;

    /** @var string */
    private $event;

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
        $this->opinion = ClassRegistry::init('Opinion');
        $this->db = $this->note->getDataSource();
        $this->currentUserId = Configure::read('CurrentUserId');

        $this->db->begin();
        $fixture = new DbFixture();
        $this->admin = $fixture->admin();
        Configure::write('CurrentUserId', $this->admin['id']);
        $this->event = $fixture->event($this->admin)['uuid'];
    }

    protected function tearDown(): void
    {
        if (!$this->db) {
            return;
        }
        Configure::write('CurrentUserId', $this->currentUserId);
        $this->db->rollback();
    }

    public function testANoteNestingNotesAndOpinionsIsSavedWithThem()
    {
        $root = $this->row('Note', 'Event', $this->event);
        $reply = $this->row('Note', 'Note', $root['uuid']);
        $deeper = $this->row('Note', 'Note', $reply['uuid']);
        $opinion = $this->row('Opinion', 'Note', $root['uuid']);
        $reply['Note'] = [$deeper];
        $root['Note'] = [$reply];
        $root['Opinion'] = [$opinion];

        $result = $this->note->captureAnalystData($this->admin, $root);
        $this->assertSame(4, $result['imported'], json_encode($result['errors']));
        $this->assertSame($this->event, $this->stored($this->note, $root['uuid']));
        $this->assertSame($root['uuid'], $this->stored($this->note, $reply['uuid']));
        $this->assertSame($reply['uuid'], $this->stored($this->note, $deeper['uuid']));
        $this->assertSame($root['uuid'], $this->stored($this->opinion, $opinion['uuid']));
    }

    public function testAnOpinionNestingOpinionsIsSavedWithThem()
    {
        $root = $this->row('Opinion', 'Event', $this->event);
        $reply = $this->row('Opinion', 'Opinion', $root['uuid']);
        $root['Opinion'] = [$reply];

        $result = $this->opinion->captureAnalystData($this->admin, $root);
        $this->assertSame(2, $result['imported'], json_encode($result['errors']));
        $this->assertSame($root['uuid'], $this->stored($this->opinion, $reply['uuid']));
    }

    public function testAWrappedRowIsStillSaved()
    {
        $row = $this->row('Note', 'Event', $this->event);
        $result = $this->note->captureAnalystData($this->admin, ['Note' => $row]);
        $this->assertSame(1, $result['imported'], json_encode($result['errors']));
        $this->assertSame($this->event, $this->stored($this->note, $row['uuid']));
    }

    private function row($type, $parentType, $parent)
    {
        $row = [
            'uuid' => CakeText::uuid(),
            'note_type_name' => $type,
            'object_type' => $parentType,
            'object_uuid' => $parent,
            'distribution' => 0,
        ];
        return $row + ($type === 'Note' ? ['note' => 'nested'] : ['opinion' => 40]);
    }

    /**
     * @return string|null the object_uuid of the stored row
     */
    private function stored(AnalystData $model, $uuid)
    {
        $found = $model->find('first', [
            'conditions' => [$model->alias . '.uuid' => $uuid],
            'fields' => ['object_uuid'],
            'recursive' => -1,
            'callbacks' => false,
        ]);
        return $found[$model->alias]['object_uuid'] ?? null;
    }
}
