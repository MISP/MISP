<?php
/** Where an enrichment's results go when they go to your extension, without CakePHP or a DB. */
require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

/**
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class ExtensionImportTest extends TestCase
{
    const BASE = '0c2b6d0e-4f9b-4a5e-9a39-7b1f3c1e0a10';
    const OTHER_BASE = '0c2b6d0e-4f9b-4a5e-9a39-7b1f3c1e0a11';
    const IP = 'a1000000-0000-4000-8000-000000000100';
    const SHA256 = 'a1000000-0000-4000-8000-000000000101';
    const FILE = 'b1000000-0000-4000-8000-000000000300';

    const AUTO = 'extended-event:extended-analysis="automatic-expansion"';
    const COMPLEMENTARY = 'extended-event:extended-analysis="complementary-analysis"';
    const UPDATE = 'extended-event:update';
    const HIDDEN = 'extended-event:human-readable';

    private $user = ['id' => 7, 'org_id' => 1, 'Role' => ['perm_site_admin' => false]];

    protected function setUp(): void
    {
        require_once __DIR__ . '/ExtensionImportStubs.php';
    }

    public function testWithoutCandidatesANewExtensionIsSelectedWithTheBasesDefaults()
    {
        $choice = $this->choice($this->event());

        $this->assertSame([], $choice['candidates']);
        $this->assertSame('new', $choice['selected']);
        $this->assertSame([
            'info' => 'Phishing wave — enrichment',
            'date' => date('Y-m-d'),
            'threat_level_id' => 2,
            'analysis' => 0,
            'distribution' => 1,
            'sharing_group_id' => null,
            'distribution_fallback' => null,
        ], $choice['new']);
        $this->assertSame(['id' => 10, 'uuid' => self::BASE, 'info' => 'Phishing wave', 'orgc' => ['id' => 2, 'name' => 'CIRCL'],
            'distribution' => 1, 'sharing_group_id' => null, 'threat_level_id' => 2], $choice['base']);
        $this->assertSame(['model' => 'Attribute', 'id' => 100, 'type' => 'ip-dst', 'value' => '198.51.100.7', 'object' => null], $choice['origin']);
    }

    public function testCandidatesAreTheOrgsModifiableExtensionsOfThisEventNewestFirst()
    {
        $event = $this->event();
        $this->addExtension($event, 20, 100);
        $this->addExtension($event, 21, 300);
        $this->addExtension($event, 22, 200, ['orgc_id' => 3]);
        $this->addExtension($event, 23, 400, ['extends_uuid' => self::OTHER_BASE]);
        $this->addExtension($event, 24, 500, ['user_id' => 99]);

        $choice = $this->choice($event, function (array $row) {
            return (int)$row['Event']['user_id'] === 7;
        });

        $this->assertSame([21, 20], array_column($choice['candidates'], 'id'));
        $this->assertSame(21, $choice['selected']);
        $this->assertSame(0, $choice['more_candidates']);
        $this->assertSame([
            'id' => 21, 'uuid' => 'e1000000-0000-4000-8000-000000000021', 'info' => 'Extension 21', 'timestamp' => 300,
            'published' => true, 'attribute_count' => 21, 'distribution' => 1, 'sharing_group_id' => null,
            'sharing_group_name' => null, 'merged' => false, 'tags' => [],
        ], $choice['candidates'][0]);
    }

    public function testACandidateSharedWithAGroupNamesIt()
    {
        $event = $this->event();
        $this->addExtension($event, 20, 100, ['distribution' => 4, 'sharing_group_id' => 6]);
        $this->addExtension($event, 21, 200, ['distribution' => 4, 'sharing_group_id' => 9]);

        $candidates = array_column($this->choice($event)['candidates'], null, 'id');

        $this->assertSame([6, 'Telcos'], [$candidates[20]['sharing_group_id'], $candidates[20]['sharing_group_name']]);
        $this->assertSame([9, null], [$candidates[21]['sharing_group_id'], $candidates[21]['sharing_group_name']]);
    }

    public function testTheExtensionMergedIntoTheViewIsSelected()
    {
        $event = $this->event();
        $this->addExtension($event, 20, 100);
        $this->addExtension($event, 21, 300);

        $choice = $this->choice($event, null, [20]);

        $this->assertSame(20, $choice['selected']);
        $this->assertSame([false, true], array_column($choice['candidates'], 'merged'));
    }

    public function testAtMostTenCandidatesAreListedButTheSelectedOneAlways()
    {
        $event = $this->event();
        for ($i = 0; $i < 13; $i++) {
            $this->addExtension($event, 60 + $i, 1000 - $i);
        }

        $choice = $this->choice($event, null, [72]);

        $this->assertCount(11, $choice['candidates']);
        $this->assertSame(72, end($choice['candidates'])['id']);
        $this->assertSame(72, $choice['selected']);
        $this->assertSame(2, $choice['more_candidates']);
    }

    public function testNoTagsAreOfferedToAUserWhoCannotTag()
    {
        $this->assertNull($this->choice($this->event(), null, [], false)['tags']);
    }

    public function testNoTagsAreOfferedWhenTheTaxonomyIsDisabled()
    {
        $event = $this->event();
        ClassRegistry::$instances['Taxonomy']->enabled = false;

        $this->assertNull($this->choice($event)['tags']);
    }

    public function testTheTaxonomysTagsAreOfferedWithAutomaticExpansionByDefault()
    {
        $tags = $this->choice($this->event())['tags'];

        $this->assertSame('extended-event', $tags['namespace']);
        $this->assertSame([self::AUTO, self::COMPLEMENTARY, self::UPDATE], array_column($tags['entries'], 'name'));
        $this->assertSame([true, false, false], array_column($tags['entries'], 'default'));
        $this->assertSame('#123456', $tags['entries'][1]['colour']);
        $this->assertRegExp('/^#[0-9a-f]{6}$/i', $tags['entries'][0]['colour']);
        $this->assertArrayNotHasKey('tag_id', $tags['entries'][0]);
    }

    public function testATagRestrictedToAnotherOrgIsNotOffered()
    {
        $event = $this->event();
        ClassRegistry::$instances['Taxonomy']->entries[1]['existing_tag']['Tag']['org_id'] = 5;

        $names = array_column($this->choice($event)['tags']['entries'], 'name');

        $this->assertSame([self::AUTO, self::UPDATE], $names);
    }

    public function testACandidateListsTheTaxonomysTagsItCarries()
    {
        $event = $this->event();
        $this->addExtension($event, 20, 100);
        $event->EventTag->rows = [
            ['event_id' => 20, 'tag_id' => 501],
            ['event_id' => 20, 'tag_id' => 503],
            ['event_id' => 20, 'tag_id' => 1],
        ];

        $this->assertSame([self::COMPLEMENTARY, self::UPDATE], $this->choice($event)['candidates'][0]['tags']);
    }

    public function testANewExtensionFallsBackToTheOrganisationWhenTheBasesGroupIsUnusable()
    {
        $event = $this->event();
        $event->events->rows[0]['distribution'] = 4;
        $event->events->rows[0]['sharing_group_id'] = 8;

        $new = $this->choice($event)['new'];

        $this->assertSame([0, null, 'sharing_group_unusable'], [$new['distribution'], $new['sharing_group_id'], $new['distribution_fallback']]);
    }

    /**
     * @dataProvider allowedLevels
     */
    public function testTheAllowedLevelsAreThoseNotWiderThanTheCap($eventLevel, $expected)
    {
        $event = $this->event();
        $event->events->rows[0]['distribution'] = $eventLevel[0];
        $event->events->rows[0]['sharing_group_id'] = $eventLevel[1];

        $this->assertSame($expected, $this->choice($event)['allowed']);
    }

    public function allowedLevels()
    {
        return [
            'organisation' => [[0, 0], ['distributions' => [0], 'sharing_group_id' => null]],
            'community' => [[1, 0], ['distributions' => [0, 1, 4], 'sharing_group_id' => null]],
            'connected' => [[2, 0], ['distributions' => [0, 1, 2, 4], 'sharing_group_id' => null]],
            'all' => [[3, 0], ['distributions' => [0, 1, 2, 3, 4], 'sharing_group_id' => null]],
            'a group' => [[4, 5], ['distributions' => [0, 4], 'sharing_group_id' => 5]],
        ];
    }

    public function testTheCapSaysWhoSharedTheAttributeHowNarrowly()
    {
        $event = $this->event();
        $event->Attribute->visible[100]['Attribute']['distribution'] = 0;

        $cap = $this->choice($event)['cap'];

        $this->assertSame('Your organisation only', $cap['label']);
        $this->assertSame('CIRCL shared 198.51.100.7 with "Your organisation only", so what was found from it goes no wider.', $cap['message']);
    }

    public function testTheCapNamesTheObjectHoldingTheAttribute()
    {
        $event = $this->event();
        $event->Object->visible[300]['Object']['distribution'] = 4;
        $event->Attribute->visible[101]['Object']['distribution'] = 4;
        $event->Attribute->visible[101]['Object']['sharing_group_id'] = 5;

        $choice = $this->choice($event, null, [], true, ['model' => 'Attribute', 'id' => 101]);

        $this->assertSame('Banks', $choice['cap']['label']);
        $this->assertSame('CIRCL shared the file object holding ' . str_repeat('e3b0', 15) . 'e3b… with "Banks", so what was found from it goes no wider.', $choice['cap']['message']);
        $this->assertSame(['id' => 300, 'name' => 'file'], $choice['origin']['object']);
    }

    public function testTheCapOfAnObjectSetByTheEvent()
    {
        $choice = $this->choice($this->event(), null, [], true, ['model' => 'Object', 'id' => 300]);

        $this->assertSame(['model' => 'Object', 'id' => 300, 'name' => 'file'], $choice['origin']);
        $this->assertSame('CIRCL shared this event with "This community only", so what was found from it goes no wider.', $choice['cap']['message']);
    }

    public function testTheCapExplainsTwoSharingGroups()
    {
        $event = $this->event();
        $event->events->rows[0]['distribution'] = 4;
        $event->events->rows[0]['sharing_group_id'] = 5;
        $event->Attribute->visible[100]['Attribute']['distribution'] = 4;
        $event->Attribute->visible[100]['Attribute']['sharing_group_id'] = 6;

        $cap = $this->choice($event)['cap'];

        $this->assertSame('Your organisation only', $cap['label']);
        $this->assertStringContainsString('within two different sharing groups', $cap['message']);
    }

    public function testTheCapNamesTheGroupTheOrgCannotShareWith()
    {
        $event = $this->event();
        $event->Attribute->visible[100]['Attribute']['distribution'] = 4;
        $event->Attribute->visible[100]['Attribute']['sharing_group_id'] = 8;

        $cap = $this->choice($event)['cap'];

        $this->assertSame('CIRCL shared 198.51.100.7 within the sharing group "Closed", which your organisation cannot share with, so what was found from it stays in your organisation.', $cap['message']);
    }

    public function testANewExtensionIsCreatedUnpublishedAsTheUsersOrgsExtensionOfTheBase()
    {
        $event = $this->event();

        $result = $event->createEnrichmentExtension($this->user, $this->base($event), ['info' => '  Mine  ', 'analysis' => '1']);

        $this->assertSame(['id' => 50], $result);
        $this->assertSame([
            'info' => 'Mine',
            'date' => date('Y-m-d'),
            'threat_level_id' => 2,
            'analysis' => 1,
            'distribution' => 1,
            'sharing_group_id' => 0,
            'extends_uuid' => self::BASE,
            'orgc_id' => 1,
            'published' => 0,
        ], $event->addedEvents[0]['data']['Event']);
        $this->assertSame([1, false], [$event->addedEvents[0]['org_id'], $event->addedEvents[0]['fromXml']]);
    }

    public function testANewExtensionsFieldsAreValidated()
    {
        $event = $this->event();

        $result = $event->createEnrichmentExtension($this->user, $this->base($event), [
            'info' => ' ', 'date' => '2026-2-30', 'threat_level_id' => 5, 'analysis' => 'x', 'distribution' => 5,
        ]);

        $this->assertSame(['info', 'date', 'threat_level_id', 'analysis', 'distribution'], array_keys($result['errors']));
        $this->assertSame([], $event->addedEvents);
    }

    public function testANewExtensionsGroupMustBeUsable()
    {
        $event = $this->event();

        $refused = $event->createEnrichmentExtension($this->user, $this->base($event), ['distribution' => 4, 'sharing_group_id' => 8]);
        $missing = $event->createEnrichmentExtension($this->user, $this->base($event), ['distribution' => '4']);
        $accepted = $event->createEnrichmentExtension($this->user, $this->base($event), ['distribution' => '4', 'sharing_group_id' => '5']);

        $this->assertArrayHasKey('sharing_group_id', $refused['errors']);
        $this->assertArrayHasKey('sharing_group_id', $missing['errors']);
        $this->assertSame(['id' => 50], $accepted);
        $this->assertSame([4, 5], [$event->addedEvents[0]['data']['Event']['distribution'], $event->addedEvents[0]['data']['Event']['sharing_group_id']]);
    }

    public function testAFailedCreationIsReported()
    {
        $event = $this->event();
        $event->addResult = 'blocked';

        $this->assertSame(['errors' => ['extension_event' => 'blocked']], $event->createEnrichmentExtension($this->user, $this->base($event), []));
    }

    public function testTagsAreAttachedCreatingTheMissingOnes()
    {
        $event = $this->event();
        $event->EventTag->rows = [['event_id' => 20, 'tag_id' => 501]];
        $taxonomy = ClassRegistry::$instances['Taxonomy'];

        $out = $event->attachExtensionTags($this->user, ['Event' => ['id' => 20]], [
            strtoupper(self::AUTO), self::COMPLEMENTARY, self::UPDATE, self::HIDDEN, 'tlp:red',
        ]);

        $this->assertSame([self::AUTO, self::UPDATE], $out['added']);
        $this->assertSame([self::COMPLEMENTARY], $out['present']);
        $this->assertSame([self::HIDDEN, 'tlp:red'], $out['refused']);
        $this->assertSame([['extended-event', [self::AUTO]]], $taxonomy->added);
        $this->assertSame([[self::AUTO, true]], $event->EventTag->Tag->captured);
        $this->assertContains(['event_id' => 20, 'tag_id' => 503], $event->EventTag->rows);
        $this->assertSame([20], $event->unpublished);
        $this->assertCount(2, $event->log->entries);
    }

    public function testNothingIsUnpublishedWhenEveryTagWasThere()
    {
        $event = $this->event();
        $event->EventTag->rows = [['event_id' => 20, 'tag_id' => 501]];

        $out = $event->attachExtensionTags($this->user, ['Event' => ['id' => 20]], [self::COMPLEMENTARY]);

        $this->assertSame(['added' => [], 'present' => [self::COMPLEMENTARY], 'refused' => []], $out);
        $this->assertSame([], $event->unpublished);
    }

    private function choice($event, callable $mayModify = null, array $mergedIds = [], $mayTag = true, array $origin = ['model' => 'Attribute', 'id' => 100])
    {
        return $event->extensionImportChoice($this->user, $origin, $mayModify ?? function () {
            return true;
        }, $mayTag, $mergedIds);
    }

    private function base($event)
    {
        return $event->extensionEnrichmentOrigin($this->user, ['model' => 'Attribute', 'id' => 100])['event'];
    }

    private function addExtension($event, $id, $timestamp, array $overrides = [])
    {
        $event->events->rows[] = $overrides + [
            'id' => $id, 'uuid' => sprintf('e1000000-0000-4000-8000-0000000000%02d', $id), 'info' => 'Extension ' . $id,
            'orgc_id' => 1, 'org_id' => 1, 'user_id' => 7, 'extends_uuid' => self::BASE, 'timestamp' => $timestamp,
            'published' => 1, 'attribute_count' => $id, 'distribution' => 1, 'sharing_group_id' => 0, 'protected' => null,
        ];
    }

    private function event()
    {
        $event = new ExtensionImportTestEvent();
        $event->events = new ExtensionImportEvents('Event', [
            ['id' => 10, 'uuid' => self::BASE, 'orgc_id' => 2, 'info' => 'Phishing wave', 'distribution' => 1,
             'sharing_group_id' => 0, 'threat_level_id' => 2, 'extends_uuid' => '', 'timestamp' => 1],
        ]);
        $ip = ['id' => 100, 'uuid' => self::IP, 'event_id' => 10, 'object_id' => 0, 'deleted' => 0, 'type' => 'ip-dst',
               'value' => '198.51.100.7', 'distribution' => 5, 'sharing_group_id' => 0];
        $sha256 = ['id' => 101, 'uuid' => self::SHA256, 'event_id' => 10, 'object_id' => 300, 'deleted' => 0, 'type' => 'sha256',
                   'object_relation' => 'sha256', 'value' => str_repeat('e3b0', 17), 'distribution' => 5, 'sharing_group_id' => 0];
        $event->Attribute = new ExtensionEnrichmentAttributes('Attribute', [$ip, $sha256]);
        $event->Attribute->visible = [
            100 => ['Attribute' => $ip, 'Object' => ['id' => null, 'distribution' => null, 'sharing_group_id' => null]],
            101 => ['Attribute' => $sha256, 'Object' => ['id' => 300, 'distribution' => 5, 'sharing_group_id' => 0]],
        ];
        $file = ['id' => 300, 'uuid' => self::FILE, 'event_id' => 10, 'deleted' => 0, 'name' => 'file',
                 'distribution' => 5, 'sharing_group_id' => 0];
        $event->Object = new ExtensionEnrichmentObjects('Object', [$file]);
        $event->Object->visible = [300 => ['Object' => $file, 'Attribute' => [$sha256]]];
        $event->EventReport = new ExtensionEnrichmentTable('EventReport');
        $event->SharingGroup = new ExtensionImportSharingGroups();
        $event->SharingGroup->usable = [5, 6];
        $event->SharingGroup->names = [5 => 'Banks', 6 => 'Telcos', 8 => 'Closed'];
        $event->Orgc = new ExtensionEnrichmentTable('Orgc', [['id' => 2, 'name' => 'CIRCL']]);
        $event->EventTag = new ExtensionImportEventTags('EventTag');
        $event->EventTag->Tag = new ExtensionImportTags();
        $event->log = new ExtensionImportLog();

        $taxonomy = new ExtensionImportTaxonomies();
        $taxonomy->tags = $event->EventTag->Tag;
        $tag = function ($id, $name, array $overrides = []) {
            return ['Tag' => $overrides + ['id' => $id, 'name' => $name, 'colour' => '#123456', 'hide_tag' => false,
                                           'local_only' => false, 'org_id' => 0, 'user_id' => 0]];
        };
        $taxonomy->entries = [
            ['tag' => self::AUTO, 'expanded' => 'Extended analysis: Automatic expansion', 'existing_tag' => false],
            ['tag' => self::COMPLEMENTARY, 'expanded' => 'Extended analysis: Complementary analysis', 'existing_tag' => $tag(501, self::COMPLEMENTARY)],
            ['tag' => self::HIDDEN, 'expanded' => 'Human readable', 'existing_tag' => $tag(502, self::HIDDEN, ['hide_tag' => true])],
            ['tag' => self::UPDATE, 'expanded' => 'Update', 'description' => 'An update.', 'existing_tag' => $tag(503, self::UPDATE)],
        ];
        ClassRegistry::$instances['Taxonomy'] = $taxonomy;
        return $event;
    }
}
