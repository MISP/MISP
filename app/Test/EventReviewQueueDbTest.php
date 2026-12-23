<?php
/**
 * EventReviewQueue and Review: what a reader finds in the queue, whose review
 * counts, and when a review stops counting.
 *
 * Everything is saved inside the test's transaction, which is rolled back.
 *
 * Skipped unless ATTRIBUTE_VALUE_DB_TESTS is set, and it boots the real
 * application, so it must run on its own:
 *   ATTRIBUTE_VALUE_DB_TESTS=1 app/Vendor/bin/phpunit app/Test/EventReviewQueueDbTest.php
 */

use PHPUnit\Framework\TestCase;

class EventReviewQueueDbTest extends TestCase
{
    private static $booted = false;

    /** @var Review */
    private $review;

    /** @var DboSource */
    private $db;

    /** @var DbFixture */
    private $fixture;

    /** @var array */
    private $owner;

    /** @var array of another organisation */
    private $reader;

    /** @var array */
    private $event;

    /** @var array name => uuid */
    private $uuids = [];

    /** @var array name => id */
    private $ids = [];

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
            App::uses('EventReviewQueue', 'Tools/EventOverview');
            self::$booted = true;
        }
        $this->review = ClassRegistry::init('Review');
        $this->db = $this->review->getDataSource();
        $this->db->begin();
        $this->fixture = new DbFixture();
        $this->owner = $this->fixture->user($this->fixture->org());
        $this->reader = $this->fixture->user($this->fixture->org());
        $this->event = $this->fixture->event($this->owner, ['distribution' => 1]);
        $this->uuids['event'] = $this->event['uuid'];

        $this->save('report', 'EventReport', ['name' => 'Triage report', 'content' => 'text']);
        $this->save('object', 'MispObject', ['name' => 'domain-ip', 'description' => '', 'template_uuid' => CakeText::uuid(), 'template_version' => 1, 'meta-category' => 'network', 'comment' => '']);
        $inObject = ['object_id' => $this->ids['object'], 'object_relation' => 'domain'];
        $this->saveAttribute('field', 'domain', 'field.example', $inObject);
        $this->saveAttribute('hiddenField', 'hostname', 'secret-field.example', ['distribution' => 0] + $inObject);
        $this->saveAttribute('shared', 'domain', 'shared.example');
        $this->saveAttribute('hidden', 'domain', 'secret.example', ['distribution' => 0]);
        $this->saveAttribute('deleted', 'domain', 'gone.example', ['deleted' => 1]);
        $this->saveNote('noteOnEvent', 'Event', 'event', 3);
        $this->saveNote('noteOnField', 'Attribute', 'field', 3);
        $this->saveNote('noteOnHidden', 'Attribute', 'hidden', 3);
        $this->saveNote('hiddenNote', 'Event', 'event', 0);
    }

    protected function tearDown(): void
    {
        if ($this->db) {
            $this->db->rollback();
        }
    }

    public function testTheQueueHoldsWhatTheReaderCanSee()
    {
        $all = ['event', 'report', 'object', 'shared', 'hidden', 'noteOnEvent', 'hiddenNote', 'noteOnField', 'noteOnHidden'];
        $this->assertSame($all, $this->names($this->owner));
        $this->assertSame(['event', 'report', 'object', 'shared', 'noteOnEvent', 'noteOnField'], $this->names($this->reader));

        $totals = $this->totals($this->reader);
        $this->assertSame(['pending' => 6, 'reviewed' => 0, 'all' => 6], $totals['']);
        $this->assertSame(['pending' => 1, 'reviewed' => 0, 'all' => 1], $totals['Attribute']);
        foreach (['hidden', 'hiddenField', 'deleted', 'hiddenNote', 'noteOnHidden'] as $name) {
            $this->assertNull($this->queue($this->reader)->find($this->uuids[$name]), $name);
        }
        $this->assertCount(1, $this->queue($this->reader)->fields($this->ids['object']));
        $this->assertCount(2, $this->queue($this->owner)->fields($this->ids['object']));
    }

    public function testFiltersDoNotRevealHiddenRecords()
    {
        $this->assertSame(['object'], $this->names($this->reader, ['q' => 'field.example']));
        $this->assertSame([], $this->names($this->reader, ['q' => 'secret']));
        $this->assertSame(['object', 'hidden'], $this->names($this->owner, ['q' => 'secret']));
        $this->assertSame([], $this->names($this->reader, ['type' => 'hostname']));
        $this->assertSame(['object', 'shared'], $this->names($this->reader, ['type' => 'domain']));
        $this->assertSame(['object'], $this->names($this->reader, ['object' => 'domain-ip']));
        $this->assertSame(['type' => ['domain'], 'object' => ['domain-ip']], $this->queue($this->reader)->choices());
        $this->assertSame(['domain', 'hostname'], $this->queue($this->owner)->choices()['type']);
    }

    public function testAReviewBelongsToTheOrganisation()
    {
        $colleague = $this->fixture->user($this->owner['org_id']);
        $this->assertTrue($this->review->mark($this->owner, $this->uuids['shared']));
        $this->assertTrue($this->queue($colleague)->find($this->uuids['shared'])['reviewed']);
        $this->assertFalse($this->queue($this->reader)->find($this->uuids['shared'])['reviewed']);
        $this->assertSame(1, $this->totals($colleague)['Attribute']['reviewed']);
        $this->assertSame(0, $this->totals($this->reader)['Attribute']['reviewed']);

        // Again, by someone else: one row, renewed
        $this->assertTrue($this->review->mark($colleague, strtoupper($this->uuids['shared'])));
        $rows = $this->review->find('all', ['conditions' => ['Review.uuid' => $this->uuids['shared']], 'recursive' => -1]);
        $this->assertCount(1, $rows);
        $this->assertEquals($colleague['id'], $rows[0]['Review']['user_id']);

        $this->review->mark($this->reader, $this->uuids['shared']);
        $this->review->unmark($this->owner, $this->uuids['shared']);
        $this->assertFalse($this->queue($this->owner)->find($this->uuids['shared'])['reviewed']);
        $this->assertTrue($this->queue($this->reader)->find($this->uuids['shared'])['reviewed']);
    }

    public function testAnObjectsReviewCoversItsAttributesUntilTheyChange()
    {
        $this->review->mark($this->owner, $this->uuids['object']);
        $field = $this->queue($this->owner)->find($this->uuids['field']);
        $this->assertTrue($field['reviewed']);
        $this->assertTrue($field['viaObject']);
        $this->assertSame($this->uuids['object'], $field['parent']['uuid']);

        $this->touch('MispAttribute', 'field', time() + 60);
        $field = $this->queue($this->owner)->find($this->uuids['field']);
        $this->assertFalse($field['reviewed']);
        $this->assertTrue($field['changed']);
        $this->assertTrue($this->queue($this->owner)->find($this->uuids['hiddenField'])['reviewed']);
    }

    public function testAReviewedRecordThatChangesIsPendingAgain()
    {
        foreach (['report' => 'EventReport', 'object' => 'MispObject', 'shared' => 'MispAttribute'] as $name => $model) {
            $this->review->mark($this->owner, $this->uuids[$name]);
            $this->assertContains($name, $this->names($this->owner, [], 'reviewed'));
            $this->touch($model, $name, time() + 60);
            $record = $this->queue($this->owner)->find($this->uuids[$name]);
            $this->assertSame([false, true], [$record['reviewed'], $record['changed']]);
            $this->assertContains($name, $this->names($this->owner, [], 'pending'));
        }
    }

    public function testAnEditedNoteHasToBeReviewedAgain()
    {
        $this->review->mark($this->owner, $this->uuids['noteOnEvent']);
        $this->assertTrue($this->queue($this->owner)->find($this->uuids['noteOnEvent'])['reviewed']);
        $note = ClassRegistry::init('Note');
        $note->id = $this->ids['noteOnEvent'];
        $note->afterSave(false);
        $this->assertFalse($this->queue($this->owner)->find($this->uuids['noteOnEvent'])['reviewed']);
    }

    public function testNextPendingGoesRoundAndSkipsReviewedRecords()
    {
        $queue = $this->queue($this->reader);
        $this->assertSame($this->uuids['event'], $queue->nextPending()['uuid']);
        $this->review->mark($this->reader, $this->uuids['report']);
        $next = $queue->nextPending('', $queue->find($this->uuids['event']));
        $this->assertSame($this->uuids['object'], $next['uuid']);
        // From an attribute, its object comes first
        $this->assertSame($this->uuids['object'], $queue->nextPending('', $queue->find($this->uuids['field']))['uuid']);
        $this->assertSame($this->uuids['event'], $queue->nextPending('', $queue->find($this->uuids['noteOnField']))['uuid']);
        $this->assertNull($queue->nextPending('EventReport'));
    }

    public function testPagesRunAcrossRecordTypes()
    {
        for ($i = 0; $i < 9; $i++) {
            $this->saveAttribute('extra' . $i, 'domain', "extra$i.example");
        }
        $queue = $this->queue($this->reader);
        $counts = $queue->counts();
        $seen = [];
        foreach ([1 => 8, 2 => 7] as $page => $size) {
            $result = $queue->page($counts, '', 'all', $page);
            $this->assertCount($size, $result['rows']);
            $this->assertSame([15, 2], [$result['total'], $result['pages']]);
            $seen = array_merge($seen, array_column($result['rows'], 'uuid'));
        }
        $this->assertCount(15, array_unique($seen));
        $this->assertSame(2, $queue->page($counts, '', 'all', 99)['page']);
        $this->assertSame([], $queue->page($counts, 'Event', 'reviewed', 1)['rows']);
    }

    public function testReviewsGoWithTheEvent()
    {
        $other = $this->fixture->event($this->owner);
        $this->review->mark($this->owner, $other['uuid']);
        foreach (['event', 'report', 'object', 'field', 'shared'] as $name) {
            $this->review->mark($this->owner, $this->uuids[$name]);
            $this->review->mark($this->reader, $this->uuids[$name]);
        }
        $this->review->forgetEvent($this->event);
        $this->assertSame(0, $this->review->find('count', ['conditions' => ['Review.uuid' => array_values($this->uuids)]]));
        $this->assertSame(1, $this->review->find('count', ['conditions' => ['Review.uuid' => $other['uuid']]]));
    }

    private function queue(array $user, array $filters = [])
    {
        return new EventReviewQueue($user, $this->event, $filters);
    }

    private function totals(array $user)
    {
        $queue = $this->queue($user);
        return $queue->totals($queue->counts());
    }

    /**
     * @return string[] the names of the queued records, in order
     */
    private function names(array $user, array $filters = [], $status = 'all')
    {
        $queue = $this->queue($user, $filters);
        $counts = $queue->counts();
        $names = array_flip($this->uuids);
        $found = [];
        for ($page = 1; $page <= $queue->page($counts, '', $status, 1)['pages']; $page++) {
            foreach ($queue->page($counts, '', $status, $page)['rows'] as $row) {
                $found[] = $names[$row['uuid']];
            }
        }
        return $found;
    }

    private function touch($model, $name, $timestamp)
    {
        $model = ClassRegistry::init($model);
        $model->create();
        $this->assertNotEmpty($model->save(
            [$model->alias => ['id' => $this->ids[$name], 'timestamp' => $timestamp]],
            ['validate' => false, 'callbacks' => false, 'atomic' => false, 'fieldList' => ['timestamp']]
        ));
    }

    private function saveAttribute($name, $type, $value, array $fields = [])
    {
        $this->save($name, 'MispAttribute', $fields + [
            'type' => $type, 'category' => 'Network activity', 'value' => $value, 'to_ids' => 0,
            'object_id' => 0, 'comment' => '', 'disable_correlation' => 1,
        ]);
    }

    private function saveNote($name, $type, $parent, $distribution)
    {
        $this->save($name, 'Note', [
            'note' => 'About ' . $parent, 'object_type' => $type, 'object_uuid' => $this->uuids[$parent],
            'distribution' => $distribution, 'org_uuid' => $this->owner['Organisation']['uuid'],
            'orgc_uuid' => $this->owner['Organisation']['uuid'], 'authors' => 'desk',
            'created' => date('Y-m-d H:i:s'), 'modified' => date('Y-m-d H:i:s'),
        ]);
    }

    private function save($name, $model, array $fields)
    {
        $model = ClassRegistry::init($model);
        $fields += ['uuid' => CakeText::uuid(), 'distribution' => 5, 'sharing_group_id' => 0, 'deleted' => 0, 'timestamp' => time() - 60];
        if ($model->alias !== 'Note') {
            $fields['event_id'] = $this->event['id'];
        }
        $model->create();
        $saved = $model->save([$model->alias => $fields], ['validate' => false, 'callbacks' => $model->alias === 'Attribute', 'atomic' => false]);
        $this->assertNotEmpty($saved, $name);
        $this->uuids[$name] = $fields['uuid'];
        $this->ids[$name] = (int)$model->id;
    }
}
