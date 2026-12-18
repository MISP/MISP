<?php
/*
 * The value pages' reads against the configured MySQL/MariaDB database: soft-deleted
 * attributes and discarded proposals reach the event's owner org and site admins
 * (sync users too, for attributes), as in Event::fetchEvent(), and nobody else.
 *
 * Every test runs in a transaction that is rolled back. Skipped unless
 * ATTRIBUTE_VALUE_DB_TESTS is set, and it boots the real application, so it
 * must run on its own:
 *     ATTRIBUTE_VALUE_DB_TESTS=1 ./app/Vendor/bin/phpunit app/Test/ValueDeletedOccurrencesDbTest.php
 */

use PHPUnit\Framework\TestCase;

class ValueDeletedOccurrencesDbTest extends TestCase
{
    private static $booted = false;

    private $db;

    private $value;

    private $users = [];

    private $ids = [];

    private $needle;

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
            App::uses('AttributeValue', 'Model');
            AttributeValue::$strictConditions = true;
            self::$booted = true;
        }
        $attribute = ClassRegistry::init('MispAttribute');
        $this->db = $attribute->getDataSource();
        if (!($this->db instanceof Mysql)) {
            $this->db = null;
            $this->markTestSkipped('MySQL/MariaDB only.');
        }
        $this->db->begin();

        $fixture = new DbFixture();
        $ownerOrg = $fixture->org();
        $otherOrg = $fixture->org();
        $this->users = [
            'owner' => $fixture->user($ownerOrg),
            'other' => $fixture->user($otherOrg),
            'sync' => $fixture->user($otherOrg, DbFixture::SYNC),
            'admin' => $fixture->admin(),
        ];
        $this->needle = 'n79-' . bin2hex(random_bytes(6));

        foreach (['live' => 'live comment', 'gone' => 'withdrawn comment'] as $key => $comment) {
            $event = $fixture->event($this->users['owner'], ['distribution' => 3, 'published' => 1]);
            $attribute->create();
            $saved = $attribute->save(['Attribute' => [
                'event_id' => $event['id'],
                'category' => 'Other',
                'type' => 'text',
                'value' => $this->needle,
                'comment' => $comment,
                'distribution' => 5,
                'to_ids' => 0,
                'disable_correlation' => 1,
            ]]);
            $this->assertNotFalse($saved, json_encode($attribute->validationErrors));
            $this->ids[$key] = (int)$attribute->id;
        }
        $attribute->updateAll(['Attribute.deleted' => 1], ['Attribute.id' => $this->ids['gone']]);

        $proposal = ClassRegistry::init('ShadowAttribute');
        foreach (['proposed', 'discarded'] as $key) {
            $proposal->create();
            $saved = $proposal->save(['ShadowAttribute' => [
                'event_id' => $event['id'],
                'event_uuid' => $event['uuid'],
                'event_org_id' => $event['orgc_id'],
                'org_id' => $otherOrg,
                'old_id' => 0,
                'type' => 'text',
                'category' => 'Other',
                'value' => $this->needle,
            ]]);
            $this->assertNotFalse($saved, json_encode($proposal->validationErrors));
            $this->ids[$key] = (int)$proposal->id;
        }
        $proposal->updateAll(['ShadowAttribute.deleted' => 1], ['ShadowAttribute.id' => $this->ids['discarded']]);

        $this->value = ClassRegistry::init('Value');
    }

    protected function tearDown(): void
    {
        if ($this->db) {
            $this->db->rollback();
        }
    }

    private function ids(array ...$keys)
    {
        $ids = [];
        foreach ($keys as $key) {
            $ids = array_merge($ids, array_map(function ($k) {
                return $this->ids[$k];
            }, $key));
        }
        sort($ids);
        return $ids;
    }

    private static function sorted(array $ids)
    {
        $ids = array_map('intval', $ids);
        sort($ids);
        return $ids;
    }

    public function testOccurrenceIdsShowDeletedRowsOnlyToOwnerSyncAndAdmin()
    {
        $want = [
            'owner' => ['live', 'gone'],
            'other' => ['live'],
            'sync' => ['live', 'gone'],
            'admin' => ['live', 'gone'],
        ];
        foreach ($want as $who => $keys) {
            $got = array_keys($this->value->occurrenceIdsFor($this->users[$who], $this->needle));
            $this->assertSame($this->ids($keys), self::sorted($got), $who);
        }
    }

    public function testDeletedFilterAndCountStayWithTheOwner()
    {
        foreach (['owner' => ['gone'], 'other' => []] as $who => $keys) {
            $rows = $this->value->occurrencesFor($this->users[$who], $this->needle, ['deleted' => 'only']);
            $got = array_map(function ($row) {
                return $row['Attribute']['id'];
            }, $rows);
            $this->assertSame($this->ids($keys), self::sorted($got), $who);
            $this->assertSame(count($keys), $this->value->occurrenceCountFor(
                $this->users[$who],
                $this->needle,
                ['deleted' => 'only']
            ), $who);
        }
        $rows = $this->value->occurrencesFor($this->users['other'], $this->needle, ['deleted' => 'include']);
        $this->assertCount(1, $rows);
    }

    public function testCommentsOfAnotherOrgsDeletedRowsStayHidden()
    {
        $comments = function ($who) {
            $out = array_column($this->value->commentsFor($this->users[$who], $this->needle), 'comment');
            sort($out);
            return $out;
        };
        $this->assertSame(['live comment', 'withdrawn comment'], $comments('owner'));
        $this->assertSame(['live comment'], $comments('other'));
    }

    public function testDiscardedProposalsReachOnlyOwnerAndAdmin()
    {
        $want = [
            'owner' => ['proposed', 'discarded'],
            'other' => ['proposed'],
            'sync' => ['proposed'],
            'admin' => ['proposed', 'discarded'],
        ];
        foreach ($want as $who => $keys) {
            $got = array_keys($this->value->proposalsFor($this->users[$who], $this->needle, ['reach' => 'proposed']));
            $this->assertSame($this->ids($keys), self::sorted($got), $who);
        }
    }
}
