<?php
/** Enrichment results on another org's event, saved into an extension, without CakePHP or a DB. */
require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

/**
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class ExtensionEnrichmentTest extends TestCase
{
    const BASE = '0c2b6d0e-4f9b-4a5e-9a39-7b1f3c1e0a10';
    const EXTENSION = '5e7a1d42-8c3f-4b8e-a1d9-2f6c0b9e4a20';

    const IP = 'a1000000-0000-4000-8000-000000000100';
    const SHA256 = 'a1000000-0000-4000-8000-000000000101';
    const FILENAME = 'a1000000-0000-4000-8000-000000000102';
    const FILE = 'b1000000-0000-4000-8000-000000000300';
    const OTHER_OBJECT = 'b1000000-0000-4000-8000-000000000301';
    const FILE_TEMPLATE = '688c46fb-5edb-40a3-8273-1af7923e2215';

    const NEW_OBJECT = 'c1000000-0000-4000-8000-000000000001';
    const NEW_ATTRIBUTE = 'c1000000-0000-4000-8000-000000000002';
    const NEW_MD5 = 'c1000000-0000-4000-8000-000000000003';
    const TWIN = 'c1000000-0000-4000-8000-000000000004';

    const SHA256_VALUE = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

    private $user = ['id' => 7, 'org_id' => 1, 'Role' => ['perm_site_admin' => false]];

    protected function setUp(): void
    {
        require_once __DIR__ . '/ExtensionEnrichmentStubs.php';
    }

    public function testTheCapIsTheEventsWhenNothingNarrowsIt()
    {
        $cap = $this->event()->extensionEnrichmentOrigin($this->user, ['model' => 'Attribute', 'id' => 100])['cap'];

        $this->assertSame(['distribution' => 1, 'sharing_group_id' => null, 'set_by' => 'event', 'reason' => null], $cap);
    }

    public function testTheCapIsTheNarrowestOfEventObjectAndAttribute()
    {
        $event = $this->event();
        $event->Attribute->visible[101]['Object']['distribution'] = 2;
        $event->Attribute->visible[101]['Attribute']['distribution'] = 0;

        $cap = $event->extensionEnrichmentOrigin($this->user, ['model' => 'Attribute', 'id' => 101])['cap'];

        $this->assertSame(0, $cap['distribution']);
        $this->assertSame('attribute', $cap['set_by']);
    }

    public function testAnObjectsCapIgnoresItsAttributes()
    {
        $event = $this->event();
        $event->Object->visible[300]['Object']['distribution'] = 4;
        $event->Object->visible[300]['Object']['sharing_group_id'] = 5;
        $event->Object->visible[300]['Attribute'][0]['distribution'] = 0;

        $cap = $event->extensionEnrichmentOrigin($this->user, ['model' => 'Object', 'id' => 300])['cap'];

        $this->assertSame(['distribution' => 4, 'sharing_group_id' => 5, 'set_by' => 'object', 'reason' => null], $cap);
    }

    public function testTwoSharingGroupsInTheChainCapToTheOrganisation()
    {
        $event = $this->event();
        $event->events->rows[0]['distribution'] = 4;
        $event->events->rows[0]['sharing_group_id'] = 5;
        $event->Attribute->visible[100]['Attribute']['distribution'] = 4;
        $event->Attribute->visible[100]['Attribute']['sharing_group_id'] = 6;

        $cap = $event->extensionEnrichmentOrigin($this->user, ['model' => 'Attribute', 'id' => 100])['cap'];

        $this->assertSame(0, $cap['distribution']);
        $this->assertSame('sharing_groups', $cap['reason']);
    }

    public function testASharingGroupTheUserCannotUseCapsToTheOrganisation()
    {
        $event = $this->event();
        $event->Attribute->visible[100]['Attribute']['distribution'] = 4;
        $event->Attribute->visible[100]['Attribute']['sharing_group_id'] = 8;

        $cap = $event->extensionEnrichmentOrigin($this->user, ['model' => 'Attribute', 'id' => 100])['cap'];

        $this->assertSame(0, $cap['distribution']);
        $this->assertSame('sharing_group_unusable', $cap['reason']);
        $this->assertSame('attribute', $cap['set_by']);
    }

    public function testAnOriginTheUserCannotSeeIsRefused()
    {
        $this->expectException(NotFoundException::class);
        $this->event()->extensionEnrichmentOrigin($this->user, ['model' => 'Attribute', 'id' => 999]);
    }

    /**
     * @dataProvider notAnExtension
     */
    public function testOnlyTheUsersOrganisationsExtensionOfTheBaseIsATarget($targetId)
    {
        $this->expectException(ForbiddenException::class);
        $this->event()->saveModuleResultsIntoExtension($this->user, ['model' => 'Attribute', 'id' => 100], $targetId, []);
    }

    public function notAnExtension()
    {
        return ['another org\'s extension' => [30], 'an event extending nothing' => [40], 'the base itself' => [10], 'no event' => [99]];
    }

    public function testTheEnrichedAttributeEchoedBackIsSkippedAndItsTagsReported()
    {
        $event = $this->event();
        $outcome = $event->saveModuleResultsIntoExtension($this->user, ['model' => 'Attribute', 'id' => 100], 20, [
            'Attribute' => [$this->result(self::IP, 'ip-dst', '198.51.100.7', 5, [['name' => 'tlp:amber']])],
            'Object' => [[
                'uuid' => self::NEW_OBJECT,
                'name' => 'asn',
                'distribution' => 5,
                'Attribute' => [$this->result(self::NEW_ATTRIBUTE, 'AS', 'AS64500', 5) + ['object_relation' => 'asn']],
                'ObjectReference' => [['object_uuid' => self::NEW_OBJECT, 'referenced_uuid' => self::IP, 'relationship_type' => 'related-to']],
            ]],
        ]);

        $this->assertSame(['kind' => 'attribute', 'state' => 'skipped', 'reason' => 'base', 'tags_dropped' => ['tlp:amber']], $outcome['results'][self::IP]);
        $this->assertSame(['kind' => 'object', 'state' => 'saved', 'uuid' => self::NEW_OBJECT], $outcome['results'][self::NEW_OBJECT]);
        $sent = $event->sent[0]['data'];
        $this->assertSame(20, $event->sent[0]['id']);
        $this->assertArrayNotHasKey('Attribute', $sent);
        $this->assertSame(self::IP, $sent['Object'][0]['ObjectReference'][0]['referenced_uuid']);
        $this->assertSame(['saved' => 1, 'existing' => 0, 'skipped' => 1, 'failed' => 0, 'capped' => 0, 'attributes_failed' => 0], $outcome['counts']);
    }

    public function testTheEnrichedAttributeUnderAFreshUuidIsSkippedToo()
    {
        $event = $this->event();
        $outcome = $event->saveModuleResultsIntoExtension($this->user, ['model' => 'Attribute', 'id' => 100], 20, [
            'Attribute' => [$this->result(self::NEW_ATTRIBUTE, 'ip-dst', '198.51.100.7', 5)],
        ]);

        $this->assertSame('skipped', $outcome['results'][self::NEW_ATTRIBUTE]['state']);
        $this->assertSame([], $event->sent);
    }

    public function testAdditionsToTheBasesObjectBecomeANewObjectThatExtendsIt()
    {
        $event = $this->event();
        $outcome = $event->saveModuleResultsIntoExtension($this->user, ['model' => 'Attribute', 'id' => 101], 20, [
            'Object' => [[
                'id' => '300',
                'uuid' => self::FILE,
                'name' => 'file',
                'comment' => 'Their comment',
                'distribution' => 5,
                'Attribute' => [
                    $this->result(self::SHA256, 'sha256', self::SHA256_VALUE, 5, [['name' => 'their:tag']]) + ['object_relation' => 'sha256'],
                    $this->result(self::NEW_MD5, 'md5', 'd41d8cd98f00b204e9800998ecf8427e', 5) + ['object_relation' => 'md5'],
                ],
                'ObjectReference' => [
                    ['object_uuid' => self::FILE, 'referenced_uuid' => self::FILE, 'relationship_type' => 'related-to'],
                    ['object_uuid' => self::FILE, 'referenced_uuid' => self::OTHER_OBJECT, 'relationship_type' => 'drops'],
                ],
            ]],
        ]);

        $object = $event->sent[0]['data']['Object'][0];
        $this->assertNotSame(self::FILE, $object['uuid']);
        $this->assertSame(['file', 'file', self::FILE_TEMPLATE, 24], [$object['name'], $object['meta-category'], $object['template_uuid'], $object['template_version']]);
        $this->assertArrayNotHasKey('comment', $object);
        $this->assertSame([self::NEW_MD5], array_column($object['Attribute'], 'uuid'));
        $this->assertSame([
            ['object_uuid' => $object['uuid'], 'referenced_uuid' => self::OTHER_OBJECT, 'relationship_type' => 'drops'],
            ['object_uuid' => $object['uuid'], 'referenced_uuid' => self::FILE, 'relationship_type' => 'extends'],
        ], $object['ObjectReference']);
        $this->assertSame(
            ['kind' => 'object', 'state' => 'saved', 'uuid' => $object['uuid'], 'tags_dropped' => ['their:tag']],
            $outcome['results'][self::FILE]
        );
    }

    public function testTheBasesObjectIsRecognisedByTheIdTheScreenPosts()
    {
        $event = $this->event();
        $event->saveModuleResultsIntoExtension($this->user, ['model' => 'Object', 'id' => 300], 20, [
            'Object' => [[
                'id' => '300',
                'uuid' => self::NEW_OBJECT,
                'name' => 'file',
                'Attribute' => [$this->result(self::NEW_MD5, 'md5', 'd41d8cd98f00b204e9800998ecf8427e', 5) + ['object_relation' => 'md5']],
            ], [
                'uuid' => 'b1000000-0000-4000-8000-000000000302',
                'name' => 'pe',
                'Attribute' => [],
                'ObjectReference' => [['referenced_uuid' => self::NEW_OBJECT, 'relationship_type' => 'included-in']],
            ]],
        ]);

        $objects = $event->sent[0]['data']['Object'];
        $this->assertSame(self::FILE, end($objects[0]['ObjectReference'])['referenced_uuid']);
        $this->assertSame(self::FILE, $objects[1]['ObjectReference'][0]['referenced_uuid']);
    }

    public function testNothingNewOnTheBasesObjectIsSkipped()
    {
        $event = $this->event();
        $outcome = $event->saveModuleResultsIntoExtension($this->user, ['model' => 'Object', 'id' => 300], 20, [
            'Object' => [[
                'uuid' => self::FILE,
                'name' => 'file',
                'Attribute' => [$this->result(self::SHA256, 'sha256', self::SHA256_VALUE, 5) + ['object_relation' => 'sha256']],
            ]],
        ]);

        $this->assertSame(['kind' => 'object', 'state' => 'skipped', 'reason' => 'base'], $outcome['results'][self::FILE]);
        $this->assertSame([], $event->sent);
    }

    public function testTheTemplateMayRefuseTheAdditionsAlone()
    {
        $event = $this->event();
        $outcome = $event->saveModuleResultsIntoExtension($this->user, ['model' => 'Object', 'id' => 300], 20, [
            'Object' => [[
                'uuid' => self::FILE,
                'name' => 'file',
                'Attribute' => [$this->result(self::NEW_ATTRIBUTE, 'size-in-bytes', '1024', 5) + ['object_relation' => 'size-in-bytes']],
            ]],
        ]);

        $this->assertSame('skipped', $outcome['results'][self::FILE]['state']);
        $this->assertSame('template', $outcome['results'][self::FILE]['reason']);
        $this->assertStringContainsString('requires at least one of', $outcome['results'][self::FILE]['message']);
        $this->assertSame([], $event->sent);
    }

    public function testAnotherObjectOfTheBaseIsSkipped()
    {
        $event = $this->event();
        $outcome = $event->saveModuleResultsIntoExtension($this->user, ['model' => 'Attribute', 'id' => 100], 20, [
            'Object' => [['uuid' => self::FILE, 'name' => 'file', 'Attribute' => []]],
        ]);

        $this->assertSame(['kind' => 'object', 'state' => 'skipped', 'reason' => 'base'], $outcome['results'][self::FILE]);
    }

    public function testAnAttributeOfTheBaseInsideANewObjectIsSavedUnderAFreshUuid()
    {
        $event = $this->event();
        $event->saveModuleResultsIntoExtension($this->user, ['model' => 'Attribute', 'id' => 100], 20, [
            'Object' => [[
                'uuid' => self::NEW_OBJECT,
                'name' => 'domain-ip',
                'Attribute' => [$this->result(self::IP, 'ip-dst', '198.51.100.7', 5) + ['object_relation' => 'ip']],
            ]],
        ]);

        $uuid = $event->sent[0]['data']['Object'][0]['Attribute'][0]['uuid'];
        $this->assertNotSame(self::IP, $uuid);
        $this->assertTrue(Validation::uuid($uuid));
    }

    public function testResultsAreCappedAtTheOriginsReach()
    {
        $event = $this->event();
        $event->events->rows[1]['distribution'] = 3;
        $uuid = function ($n) {
            return sprintf('d1000000-0000-4000-8000-%012d', $n);
        };
        $outcome = $event->saveModuleResultsIntoExtension($this->user, ['model' => 'Attribute', 'id' => 100], 20, [
            'Attribute' => [
                $this->result($uuid(1), 'domain', 'a.example', 3),
                $this->result($uuid(2), 'domain', 'b.example', 5),
                $this->result($uuid(3), 'domain', 'c.example', 0),
                array_merge($this->result($uuid(4), 'domain', 'd.example', 4), ['sharing_group_id' => 9]),
                array_merge($this->result($uuid(5), 'domain', 'e.example', 4), ['sharing_group_id' => 8]),
            ],
            'Object' => [[
                'uuid' => $uuid(6),
                'name' => 'domain-ip',
                'distribution' => 2,
                'Attribute' => [$this->result($uuid(7), 'domain', 'f.example', 5) + ['object_relation' => 'domain']],
            ]],
            'EventReport' => [['uuid' => $uuid(8), 'name' => 'Report', 'content' => '…', 'distribution' => 3]],
        ]);

        $sent = $event->sent[0]['data'];
        $levels = array_map(function ($item) {
            return [$item['distribution'], $item['sharing_group_id']];
        }, $sent['Attribute']);
        $this->assertSame([[1, 0], [1, 0], [0, 0], [4, 9], [0, 0]], $levels);
        $this->assertSame([1, 1], [$sent['Object'][0]['distribution'], $sent['Object'][0]['Attribute'][0]['distribution']]);
        $this->assertSame(1, $sent['EventReport'][0]['distribution']);
        $capped = ['distribution' => 1, 'sharing_group_id' => null];
        $this->assertSame($capped, $outcome['results'][$uuid(1)]['capped']);
        $this->assertSame($capped, $outcome['results'][$uuid(2)]['capped']);
        $this->assertArrayNotHasKey('capped', $outcome['results'][$uuid(3)]);
        $this->assertArrayNotHasKey('capped', $outcome['results'][$uuid(4)]);
        $this->assertSame(['distribution' => 0, 'sharing_group_id' => null], $outcome['results'][$uuid(5)]['capped']);
        $this->assertSame($capped, $outcome['results'][$uuid(6)]['capped']);
        $this->assertSame(5, $outcome['counts']['capped']);
    }

    public function testAnInheritingResultKeepsInheritingWhenTheExtensionIsWithinTheCap()
    {
        $event = $this->event();
        $event->events->rows[1]['distribution'] = 0;
        $outcome = $event->saveModuleResultsIntoExtension($this->user, ['model' => 'Attribute', 'id' => 100], 20, [
            'Attribute' => [$this->result(self::NEW_ATTRIBUTE, 'domain', 'a.example', 5)],
        ]);

        $this->assertSame(5, $event->sent[0]['data']['Attribute'][0]['distribution']);
        $this->assertArrayNotHasKey('capped', $outcome['results'][self::NEW_ATTRIBUTE]);
    }

    public function testTheOutcomeTellsSavedExistingAndFailedApart()
    {
        $event = $this->event();
        $event->events->rows[1]['distribution'] = 3;
        $event->targetHolds['domain|held.example'] = self::TWIN;
        $event->failing['domain|bad.example'] = true;
        $outcome = $event->saveModuleResultsIntoExtension($this->user, ['model' => 'Attribute', 'id' => 100], 20, [
            'Attribute' => [
                $this->result(self::NEW_ATTRIBUTE, 'domain', 'new.example', 5),
                $this->result(self::NEW_MD5, 'domain', 'held.example', 5),
                $this->result(self::NEW_OBJECT, 'domain', 'bad.example', 5),
            ],
            'Tag' => [['name' => 'extended-analysis="automatic-expansion"']],
        ], 'From the module');

        $this->assertSame(['kind' => 'attribute', 'state' => 'saved', 'uuid' => self::NEW_ATTRIBUTE, 'capped' => ['distribution' => 1, 'sharing_group_id' => null]], $outcome['results'][self::NEW_ATTRIBUTE]);
        $this->assertSame(['kind' => 'attribute', 'state' => 'existing', 'uuid' => self::TWIN], $outcome['results'][self::NEW_MD5]);
        $this->assertSame(['kind' => 'attribute', 'state' => 'failed'], $outcome['results'][self::NEW_OBJECT]);
        $this->assertSame(1, $outcome['counts']['capped'], 'what was not written is not reported capped');
        $this->assertSame([['name' => 'extended-analysis="automatic-expansion"']], $event->sent[0]['data']['Tag']);
        $this->assertSame(20, $outcome['event_id']);
        $this->assertSame('Saved.', $outcome['message']);
    }

    public function testTheSameAnswerImportedTwiceIsAlreadyThere()
    {
        $event = $this->event();
        $answer = [
            'Attribute' => [$this->result(self::NEW_ATTRIBUTE, 'domain', 'a.example', 5)],
            'Object' => [[
                'uuid' => self::NEW_OBJECT,
                'name' => 'domain-ip',
                'Attribute' => [$this->result(self::NEW_MD5, 'domain', 'b.example', 5) + ['object_relation' => 'domain']],
            ]],
        ];
        $first = $event->saveModuleResultsIntoExtension($this->user, ['model' => 'Attribute', 'id' => 100], 20, $answer);
        $again = $event->saveModuleResultsIntoExtension($this->user, ['model' => 'Attribute', 'id' => 100], 20, $answer);

        $this->assertSame(['saved' => 2, 'existing' => 0], array_slice($first['counts'], 0, 2));
        $this->assertSame(['kind' => 'attribute', 'state' => 'existing', 'uuid' => self::NEW_ATTRIBUTE], $again['results'][self::NEW_ATTRIBUTE]);
        $this->assertSame(['kind' => 'object', 'state' => 'existing', 'uuid' => self::NEW_OBJECT], $again['results'][self::NEW_OBJECT]);
        $this->assertSame(['saved' => 0, 'existing' => 2], array_slice($again['counts'], 0, 2));
    }

    public function testASavedObjectSaysHowManyOfItsAttributesFailed()
    {
        $event = $this->event();
        $event->failing['ip-dst|not an ip'] = true;
        $outcome = $event->saveModuleResultsIntoExtension($this->user, ['model' => 'Attribute', 'id' => 100], 20, [
            'Object' => [[
                'uuid' => self::NEW_OBJECT,
                'name' => 'domain-ip',
                'Attribute' => [
                    $this->result(self::NEW_ATTRIBUTE, 'domain', 'a.example', 5) + ['object_relation' => 'domain'],
                    $this->result(self::NEW_MD5, 'ip-dst', 'not an ip', 5) + ['object_relation' => 'ip'],
                ],
            ]],
        ]);

        $this->assertSame(['kind' => 'object', 'state' => 'saved', 'uuid' => self::NEW_OBJECT, 'attributes_failed' => 1], $outcome['results'][self::NEW_OBJECT]);
        $this->assertSame(1, $outcome['counts']['attributes_failed']);
    }

    public function testLegacyRowsFollowTheSameRules()
    {
        $event = $this->event();
        $event->Attribute->rows[] = [
            'id' => 400, 'uuid' => self::TWIN, 'event_id' => 20, 'object_id' => 0, 'deleted' => 0,
            'type' => 'domain', 'category' => 'Network activity', 'value' => 'example.com', 'value1_id' => 501, 'value2_id' => null,
        ];
        ClassRegistry::$instances['Value'] = new ExtensionEnrichmentValues();
        ClassRegistry::$instances['Value']->ids['example.com'] = [501];

        $outcome = $event->saveFreeTextIntoExtension($this->user, ['model' => 'Attribute', 'id' => 100], 20, [
            ['type' => 'ip-dst', 'value' => '198.51.100.7', 'tags' => 'tlp:amber', 'distribution' => '5'],
            ['type' => 'domain', 'value' => 'example.com', 'distribution' => '5'],
            ['type' => 'domain', 'value' => 'new.example', 'remove_tags' => 'false-positive', 'distribution' => '5'],
            ['type' => 'malware-sample', 'value' => 'x.exe', 'data' => 'eA==', 'distribution' => '0'],
            ['type' => 'ip-dst', 'value' => '203.0.113.9', 'distribution' => '3'],
        ]);

        $results = $outcome['results'];
        $this->assertSame(['kind' => 'attribute', 'state' => 'skipped', 'reason' => 'base', 'tags_dropped' => ['tlp:amber']], $results[0]);
        $this->assertSame(['kind' => 'attribute', 'state' => 'existing', 'uuid' => self::TWIN], $results[1]);
        $this->assertSame(['false-positive'], $results[2]['tags_kept']);
        $this->assertSame('saved', $results[2]['state']);
        $this->assertSame('saved', $results[3]['state']);
        $this->assertSame(['distribution' => 1, 'sharing_group_id' => null], $results[4]['capped']);
        $this->assertSame('saved', $results[4]['state']);

        $sent = $event->sent[0];
        $this->assertSame(20, $sent['id']);
        $this->assertFalse($sent['proposals']);
        $this->assertSame(['new.example', '203.0.113.9', 'x.exe'], array_column($sent['data'], 'value'));
        $this->assertArrayNotHasKey('remove_tags', $sent['data'][0]);
        $this->assertSame(['saved' => 3, 'existing' => 1, 'skipped' => 1, 'failed' => 0, 'capped' => 1, 'attributes_failed' => 0], $outcome['counts']);
    }

    private function result($uuid, $type, $value, $distribution, array $tags = [])
    {
        $attribute = ['uuid' => $uuid, 'type' => $type, 'category' => 'Network activity', 'value' => $value, 'distribution' => $distribution, 'sharing_group_id' => 0];
        if (!empty($tags)) {
            $attribute['Tag'] = $tags;
        }
        return $attribute;
    }

    private function event()
    {
        $event = new ExtensionEnrichmentTestEvent();
        $event->events = new ExtensionEnrichmentTable('Event', [
            ['id' => 10, 'uuid' => self::BASE, 'orgc_id' => 2, 'info' => 'Base', 'distribution' => 1, 'sharing_group_id' => 0, 'extends_uuid' => ''],
            ['id' => 20, 'uuid' => self::EXTENSION, 'orgc_id' => 1, 'info' => 'Ours', 'distribution' => 1, 'sharing_group_id' => 0, 'extends_uuid' => self::BASE],
            ['id' => 30, 'uuid' => 'e1000000-0000-4000-8000-000000000030', 'orgc_id' => 3, 'distribution' => 3, 'sharing_group_id' => 0, 'extends_uuid' => self::BASE],
            ['id' => 40, 'uuid' => 'e1000000-0000-4000-8000-000000000040', 'orgc_id' => 1, 'distribution' => 3, 'sharing_group_id' => 0, 'extends_uuid' => ''],
        ]);
        $ip = ['id' => 100, 'uuid' => self::IP, 'event_id' => 10, 'object_id' => 0, 'deleted' => 0, 'type' => 'ip-dst', 'value' => '198.51.100.7', 'distribution' => 5, 'sharing_group_id' => 0];
        $sha256 = ['id' => 101, 'uuid' => self::SHA256, 'event_id' => 10, 'object_id' => 300, 'deleted' => 0, 'type' => 'sha256', 'object_relation' => 'sha256', 'value' => self::SHA256_VALUE, 'distribution' => 5, 'sharing_group_id' => 0];
        $filename = ['id' => 102, 'uuid' => self::FILENAME, 'event_id' => 10, 'object_id' => 300, 'deleted' => 0, 'type' => 'filename', 'object_relation' => 'filename', 'value' => 'x.exe', 'distribution' => 5, 'sharing_group_id' => 0];
        $event->Attribute = new ExtensionEnrichmentAttributes('Attribute', [$ip, $sha256, $filename]);
        $event->Attribute->visible = [
            100 => ['Attribute' => $ip, 'Object' => ['id' => null, 'distribution' => null, 'sharing_group_id' => null]],
            101 => ['Attribute' => $sha256, 'Object' => ['id' => 300, 'distribution' => 5, 'sharing_group_id' => 0]],
        ];
        $file = [
            'id' => 300, 'uuid' => self::FILE, 'event_id' => 10, 'deleted' => 0, 'name' => 'file', 'meta-category' => 'file',
            'template_uuid' => self::FILE_TEMPLATE, 'template_version' => 24, 'distribution' => 5, 'sharing_group_id' => 0,
            'comment' => 'Their comment',
        ];
        $event->Object = new ExtensionEnrichmentObjects('Object', [$file]);
        $event->Object->visible = [300 => ['Object' => $file, 'Attribute' => [$sha256, $filename]]];
        $event->Object->ObjectTemplate = new ExtensionEnrichmentTemplates();
        $event->Object->ObjectTemplate->templates[] = [
            'ObjectTemplate' => [
                'uuid' => self::FILE_TEMPLATE, 'version' => 24, 'name' => 'file',
                'requirements' => ['requiredOneOf' => ['filename', 'md5', 'sha256']],
            ],
            'ObjectTemplateElement' => [
                ['object_relation' => 'md5', 'multiple' => false],
                ['object_relation' => 'sha256', 'multiple' => false],
                ['object_relation' => 'size-in-bytes', 'multiple' => false],
            ],
        ];
        $event->EventReport = new ExtensionEnrichmentTable('EventReport');
        $event->SharingGroup = new ExtensionEnrichmentSharingGroups();
        $event->SharingGroup->usable = [5, 6, 9];
        return $event;
    }
}
