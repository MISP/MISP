<?php
/**
 * What a push lets leave the instance: Event::checkDistributionForPush and
 * SharingGroup::checkIfServerInSG through a distribution and sharing group
 * matrix, and the rows Collection::collectDataForPush and
 * AnalystData::collectDataForPush select for a server, push rules included.
 *
 * Everything is created inside a transaction that is rolled back. Every
 * sharing group belongs to the local organisation; the server's organisation
 * is a member of some, and the server is listed in some.
 *
 * Skipped unless ATTRIBUTE_VALUE_DB_TESTS is set, and it boots the real
 * application, so it must run on its own:
 *     ATTRIBUTE_VALUE_DB_TESTS=1 ./app/Vendor/bin/phpunit app/Test/PushDistributionDbTest.php
 */

use PHPUnit\Framework\TestCase;

class PushDistributionDbTest extends TestCase
{
    /**
     * Sharing groups: [member orgs, servers (server id => all_orgs), roaming,
     * pushed to the remote server]. 'remote' and 'other' are organisations,
     * 'server' the remote server, 0 this instance.
     */
    const GROUPS = [
        'listed for all orgs' => [[], [0 => false, 'server' => true], false, true],
        'listed, remote org a member' => [['remote'], [0 => false, 'server' => false], false, true],
        'listed, remote org not a member' => [['other'], [0 => false, 'server' => false], false, false],
        'not listed, remote org a member' => [['remote'], [0 => false], false, false],
        'roaming, remote org a member' => [['remote'], [0 => false], true, true],
        'roaming, remote org not a member' => [['other'], [0 => false], true, false],
        'no servers, remote org a member' => [['remote'], [], false, true],
        'no servers, remote org not a member' => [['other'], [], false, false],
    ];

    private static $booted = false;

    /** @var DboSource */
    private $db;

    /** @var DbFixture */
    private $fixture;

    /** @var Event */
    private $event;

    /** @var array */
    private $admin;

    /** @var array name => organisation id */
    private $orgs;

    /** @var array name => Organisation row */
    private $orgRows = [];

    /** @var array */
    private $server;

    /** @var array label => sharing group id */
    private $groups = [];

    /** @var mixed */
    private $hostOrgId;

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
        $this->event = ClassRegistry::init('Event');
        $this->db = $this->event->getDataSource();
        $this->hostOrgId = Configure::read('MISP.host_org_id');
        $this->currentUserId = Configure::read('CurrentUserId');
        $this->db->begin();
        $this->fixture = new DbFixture();
        $this->orgs = ['local' => $this->fixture->org(), 'remote' => $this->fixture->org(false), 'other' => $this->fixture->org(false)];
        foreach ($this->orgs as $name => $id) {
            $this->orgRows[$name] = ClassRegistry::init('Organisation')->find('first', [
                'recursive' => -1,
                'conditions' => ['Organisation.id' => $id],
            ])['Organisation'];
        }
        Configure::write('MISP.host_org_id', $this->orgs['local']);
        $this->admin = $this->fixture->admin($this->orgs['local']);
        // A push runs as the user who started it
        Configure::write('CurrentUserId', $this->admin['id']);
        $this->server = $this->fixture->server($this->orgs['remote']);
        foreach (self::GROUPS as $label => list($members, $servers, $roaming)) {
            $serverIds = [];
            foreach ($servers as $server => $allOrgs) {
                $serverIds[$server === 'server' ? (int)$this->server['Server']['id'] : $server] = $allOrgs;
            }
            $this->groups[$label] = $this->fixture->sharingGroup($this->orgs['local'], array_map(function ($name) {
                return $this->orgs[$name];
            }, $members), $serverIds, $roaming);
        }
    }

    protected function tearDown(): void
    {
        if (!$this->db) {
            return;
        }
        Configure::write('MISP.host_org_id', $this->hostOrgId);
        Configure::write('CurrentUserId', $this->currentUserId);
        $this->db->rollback();
    }

    /**
     * The sharing group as a push carries it: flat, with its servers and its
     * member organisations' uuids.
     *
     * @param int $id
     * @return array
     */
    private function group($id)
    {
        $sg = ClassRegistry::init('SharingGroup')->find('first', [
            'conditions' => ['SharingGroup.id' => $id],
            'contain' => [
                'SharingGroupServer',
                'SharingGroupOrg' => ['Organisation' => ['fields' => ['Organisation.id', 'Organisation.uuid']]],
            ],
        ]);
        return $sg['SharingGroup'] + ['SharingGroupOrg' => $sg['SharingGroupOrg'], 'SharingGroupServer' => $sg['SharingGroupServer']];
    }

    /**
     * @param string $context Event, Collection or an analyst data type
     * @param int $distribution
     * @param int|null $sharingGroupId
     * @return array the object as checkDistributionForPush reads it
     */
    private function pushed($context, $distribution, $sharingGroupId = null)
    {
        $object = ['distribution' => $distribution, 'sharing_group_id' => $sharingGroupId ?: 0];
        if ($context === 'Event') {
            $wrapped = ['Event' => $object];
            if ($sharingGroupId) {
                $wrapped['SharingGroup'] = $this->group($sharingGroupId);
            }
            return $wrapped;
        }
        if ($sharingGroupId) {
            $object['SharingGroup'] = $this->group($sharingGroupId);
        }
        return [$context => $object];
    }

    /**
     * @param array $fields Server fields to change
     * @return array
     */
    private function serverWith(array $fields)
    {
        $server = $this->server;
        $server['Server'] = $fields + $server['Server'];
        return $server;
    }

    public function testOnlyCommunityDistributionsLeaveForAnExternalServer()
    {
        $internalForTheHost = $this->serverWith(['internal' => 1, 'remote_org_id' => $this->orgs['local']]);
        $internalForAnother = $this->serverWith(['internal' => 1]);
        $externalForTheHost = $this->serverWith(['remote_org_id' => $this->orgs['local']]);
        foreach (['Event', 'Collection', 'Note'] as $context) {
            foreach ([0 => false, 1 => false, 2 => true, 3 => true] as $distribution => $expected) {
                $object = $this->pushed($context, $distribution);
                $case = "$context, distribution $distribution";
                $this->assertSame($expected, $this->event->checkDistributionForPush($object, $this->server, $context), $case);
                $this->assertTrue($this->event->checkDistributionForPush($object, $internalForTheHost, $context), "$case, internal server of the host org");
                $this->assertSame($expected, $this->event->checkDistributionForPush($object, $internalForAnother, $context), "$case, internal server of another org");
                $this->assertSame($expected, $this->event->checkDistributionForPush($object, $externalForTheHost, $context), "$case, external server of the host org");
            }
        }
        Configure::write('MISP.host_org_id', 0);
        $this->assertFalse(
            $this->event->checkDistributionForPush($this->pushed('Event', 0), $internalForTheHost, 'Event'),
            'without a host organisation no server is internal to it'
        );
    }

    public function testASharingGroupLeavesOnlyForItsServersOrMembers()
    {
        foreach (['Event', 'Collection', 'Note'] as $context) {
            foreach (self::GROUPS as $label => list(, , , $expected)) {
                $this->assertSame(
                    $expected,
                    $this->event->checkDistributionForPush($this->pushed($context, 4, $this->groups[$label]), $this->server, $context),
                    "$context, $label"
                );
            }
        }
    }

    /**
     * @param array $fields Collection fields to set
     * @return string uuid
     */
    private function collection(array $fields)
    {
        $model = ClassRegistry::init('Collection');
        $model->create();
        $uuid = CakeText::uuid();
        $now = date('Y-m-d H:i:s');
        $this->assertNotFalse($model->save(['Collection' => $fields + [
            'uuid' => $uuid,
            'name' => 'push fixture ' . $uuid,
            'type' => 'research',
            'org_id' => $this->orgs['local'],
            'orgc_id' => $this->orgs['local'],
            'user_id' => $this->admin['id'],
            'published' => 1,
            'sharing_group_id' => 0,
            'created' => $now,
            'modified' => $now,
        ]], ['validate' => false, 'callbacks' => false, 'atomic' => false]));
        return $uuid;
    }

    /**
     * @param array $fields Note fields to set
     * @return string uuid
     */
    private function note(array $fields)
    {
        $model = ClassRegistry::init('Note');
        $model->create();
        $uuid = CakeText::uuid();
        $now = date('Y-m-d H:i:s');
        $this->assertNotFalse($model->save(['Note' => $fields + [
            'uuid' => $uuid,
            'object_uuid' => CakeText::uuid(),
            'object_type' => 'Event',
            'org_uuid' => $this->orgRows['local']['uuid'],
            'orgc_uuid' => $this->orgRows['local']['uuid'],
            'sharing_group_id' => 0,
            'note' => 'push fixture',
            'created' => $now,
            'modified' => $now,
        ]], ['validate' => false, 'callbacks' => false, 'atomic' => false]));
        return $uuid;
    }

    /**
     * One record per distribution and per sharing group, made by $make.
     *
     * @param callable $make fields => uuid
     * @return array [name => uuid, names pushed to the remote server]
     */
    private function records(callable $make)
    {
        $uuids = [];
        foreach (range(0, 3) as $distribution) {
            $uuids["distribution $distribution"] = $make(['distribution' => $distribution]);
        }
        $expected = ['distribution 2', 'distribution 3'];
        foreach (self::GROUPS as $label => list(, , , $pushed)) {
            $uuids[$label] = $make(['distribution' => 4, 'sharing_group_id' => $this->groups[$label]]);
            if ($pushed) {
                $expected[] = $label;
            }
        }
        return [$uuids, $expected];
    }

    /**
     * @param array $uuids name => uuid
     * @param array $found the pushed records
     * @param string $type
     * @return string[] the names of the fixture's records among them
     */
    private function names(array $uuids, array $found, $type)
    {
        $byUuid = array_flip($uuids);
        $names = [];
        foreach ($found as $record) {
            $uuid = $record[$type]['uuid'];
            if (isset($byUuid[$uuid])) {
                $names[] = $byUuid[$uuid];
            }
        }
        sort($names);
        return $names;
    }

    public function testACollectionLeavesWhenPublishedAndSharedWithTheServer()
    {
        $collections = ClassRegistry::init('Collection');
        list($uuids, $expected) = $this->records(function (array $fields) {
            return $this->collection($fields);
        });
        $uuids['unpublished'] = $this->collection(['distribution' => 3, 'published' => 0]);
        sort($expected);

        $this->assertSame($expected, $this->names($uuids, $collections->collectDataForPush($this->server), 'Collection'));

        // A distribution 1 collection may go to an internal server of the host
        // org; distribution 0 never leaves
        $internal = $this->serverWith(['internal' => 1, 'remote_org_id' => $this->orgs['local']]);
        $internal['RemoteOrg'] = $this->orgRows['local'];
        $all = array_values(array_diff(array_keys($uuids), ['distribution 0', 'unpublished']));
        sort($all);
        $this->assertSame($all, $this->names($uuids, $collections->collectDataForPush($internal), 'Collection'));

        $this->assertSame($expected, $this->names($uuids, $collections->collectDataForPush($this->rules(['OR' => ['local']])), 'Collection'));
        $this->assertSame([], $this->names($uuids, $collections->collectDataForPush($this->rules(['OR' => ['other']])), 'Collection'));
        $this->assertSame([], $this->names($uuids, $collections->collectDataForPush($this->rules(['NOT' => ['local']])), 'Collection'));
    }

    public function testAnalystDataLeavesWhenSharedWithTheServer()
    {
        $analystData = ClassRegistry::init('AnalystData');
        list($uuids, $expected) = $this->records(function (array $fields) {
            return $this->note($fields);
        });
        sort($expected);

        $this->assertSame($expected, $this->names($uuids, $analystData->collectDataForPush($this->server, ['Note'])['Note'], 'Note'));

        $internal = $this->serverWith(['internal' => 1, 'remote_org_id' => $this->orgs['local']]);
        $internal['RemoteOrg'] = $this->orgRows['local'];
        $all = array_values(array_diff(array_keys($uuids), ['distribution 0']));
        sort($all);
        $this->assertSame($all, $this->names($uuids, $analystData->collectDataForPush($internal, ['Note'])['Note'], 'Note'));
        $this->assertSame($expected, $this->names($uuids, $analystData->collectDataForPush($this->rules(['OR' => ['local']]), ['Note'])['Note'], 'Note'));
        $this->assertSame([], $this->names($uuids, $analystData->collectDataForPush($this->rules(['OR' => ['other']]), ['Note'])['Note'], 'Note'));
        $this->assertSame([], $this->names($uuids, $analystData->collectDataForPush($this->rules(['NOT' => ['local']]), ['Note'])['Note'], 'Note'));
    }

    /**
     * @param array $orgs OR / NOT => organisation names
     * @return array the remote server with these push rules
     */
    private function rules(array $orgs)
    {
        $rules = ['orgs' => ['OR' => [], 'NOT' => []]];
        foreach ($orgs as $kind => $names) {
            foreach ($names as $name) {
                $rules['orgs'][$kind][] = $this->orgRows[$name]['uuid'];
            }
        }
        return $this->serverWith(['push_rules' => json_encode($rules)]);
    }
}
