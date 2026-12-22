<?php
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../Lib/Tools/EventOverview/EventEvidenceTool.php';
require_once __DIR__ . '/ViewTemplateHarness.php';
require_once __DIR__ . '/../Lib/Tools/DistributionLevel.php';

class EventEvidenceToolTest extends TestCase
{
    private $event = [
        'Event' => ['uuid' => 'event', 'info' => 'Training event'],
        'EventReport' => [['uuid' => 'report', 'name' => '<i>Bulletin</i>']],
        'Attribute' => [
            ['uuid' => 'a', 'type' => 'text', 'value' => 'Extract'],
            ['uuid' => 'gone', 'type' => 'text', 'value' => 'Removed', 'deleted' => true],
        ],
        'Object' => [[
            'uuid' => 'file', 'name' => 'file', 'id' => 6,
            'Attribute' => [['uuid' => 'name', 'type' => 'filename', 'object_relation' => 'filename', 'value' => 'example.txt']],
            'ObjectReference' => [['referenced_uuid' => 'a', 'relationship_type' => 'supports']],
        ]],
    ];

    private function reader()
    {
        return new class {
            public $calls = [];
            public $thread = [];
            public $queries = [];
            public $activity = [];
            public $descriptions = [];

            public function models()
            {
                return ['Note' => $this, 'Opinion' => $this, 'Relationship' => $this];
            }

            public function describeTargets($user, $targets)
            {
                $this->calls[] = [$user['id'], $targets];
                return array_intersect_key($this->descriptions, array_flip(array_column($targets, 'address')));
            }

            public $notes = [
                ['Note' => ['uuid' => 'claim', 'object_type' => 'Event', 'object_uuid' => 'event', 'note' => 'One <capture>', 'authors' => 'Study desk', 'distribution' => 0]],
                ['Note' => ['uuid' => 'old', 'object_type' => 'EventReport', 'object_uuid' => 'report', 'note' => 'Earlier claim']],
                ['Note' => ['uuid' => 'wrong', 'object_type' => 'Attribute', 'object_uuid' => 'report', 'note' => 'Wrong type']],
            ];

            public function analystDataConditions($user)
            {
                return ['reader' => $user['id']];
            }

            public function find($method, $options)
            {
                $kind = explode('.', $options['fields'][0])[0];
                $this->queries[] = $options;
                $ids = $options['conditions']['AND'][1][$kind . '.object_uuid'];
                $rows = $this->activity[$kind] ?? [];
                if (in_array('Note.note', $options['fields'], true)) {
                    $rows = $this->notes;
                }
                return array_filter($rows, function ($row) use ($ids, $kind) {
                    return in_array($row[$kind]['object_uuid'], $ids, true);
                });
            }

            public function fetchThreadForObject($user, $type, $uuid)
            {
                $this->calls[] = [$user['id'], $type, $uuid];
                return $this->thread;
            }
        };
    }

    private function render($review, $preview = null, $canAdd = true)
    {
        $view = new class extends ViewTemplateHarness {
            public $allowed;
            public function canAccess($controller, $action)
            {
                return $this->allowed;
            }

            public function element($name, $data = [], $options = [])
            {
                if ($name === 'genericElements/assetLoader') {
                    return '';
                }
                return $this->render('Elements/' . $name . '.ctp', $data + [
                    'baseurl' => '', 'me' => ['Role' => ['perm_analyst_data' => true]],
                ]);
            }
        };
        $view->allowed = $canAdd;
        $view->helpers = ['Acl' => $view];
        return $view->render('Events/view_evidence.ctp', [
            'review' => $review, 'eventId' => 42, 'baseurl' => '', 'previewUserId' => $preview,
        ]);
    }

    public function testUnmodifiedEventNeedsNoSpecialTemplatesOrObjectReferences(): void
    {
        $reader = $this->reader();
        $reader->notes = [];
        $event = $this->event;
        $review = EventEvidenceTool::review($event, ['id' => 5], $reader->models());
        $this->assertSame($this->event, $event);
        $this->assertSame('event', $review['selected']);
        $this->assertSame(['event', 'report', 'file', 'name', 'a'], array_keys($review['targets']));
        $this->assertSame(['reader' => 5], $reader->queries[0]['conditions']['AND'][0]);
        $this->assertSame([5, 'Event', 'event'], $reader->calls[0]);
        $html = $this->render($review);
        $this->assertStringContainsString('No notes, opinions or relationships are visible in this view.', $html);
        $this->assertStringNotContainsString('supports', $html);
        $this->assertStringContainsString('example.txt', $html);
        $this->assertStringNotContainsString('Removed', $html);
        foreach (['Note', 'Opinion', 'Relationship'] as $type) {
            $this->assertStringContainsString('/analystData/add/' . $type . '/event/Event', $html);
        }
    }

    public function testNoteAsSubjectRetainsOpinionsRepliesAndRelationshipDirection(): void
    {
        $reader = $this->reader();
        $reader->thread = [
            'Opinion' => [[
                'uuid' => 'op', 'object_type' => 'Note', 'object_uuid' => 'claim',
                'opinion' => 0, 'comment' => 'Dissent',
                'Note' => [['uuid' => 'reply', 'note' => 'Reply text']],
            ]],
            'Relationship' => [[
                'id' => 1, 'uuid' => 'r1', 'object_type' => 'Note', 'object_uuid' => 'claim',
                'related_object_type' => 'Note', 'related_object_uuid' => 'old', 'relationship_type' => 'supersedes',
            ]],
            'RelationshipInbound' => [[
                'id' => 2, 'uuid' => 'r2', 'object_type' => 'EventReport', 'object_uuid' => 'report',
                'related_object_type' => 'Note', 'related_object_uuid' => 'claim', 'relationship_type' => 'contradicts',
            ]],
        ];
        $review = EventEvidenceTool::review($this->event, ['id' => 5], $reader->models(), 'claim');
        $this->assertSame([5, 'Note', 'claim'], $reader->calls[0]);
        $html = $this->render($review);
        foreach (['One &lt;capture&gt;', 'Strongly disagree', 'Dissent', 'Reply text', 'Study desk', 'Your organisation only',
            '/analystData/add/Relationship/claim/Note', 'target:old', 'target:report'] as $expected) {
            $this->assertStringContainsString($expected, $html);
        }
        $this->assertStringContainsString('Earlier versions', $html);
        $this->assertStringContainsString('Contrary material', $html);
        $this->assertStringNotContainsString('Later versions', $html);
        $this->assertSame(1, preg_match('/this note.*supersedes.*Earlier claim/', $html));
        $this->assertSame(1, preg_match('/&lt;i&gt;Bulletin&lt;\/i&gt;.*contradicts.*this note/', $html));
    }

    public function testLinkedTargetsAreOptInAndResolvedForThisReaderOnly(): void
    {
        $reader = $this->reader();
        $reader->descriptions = [
            'case' => ['type' => 'Event', 'label' => 'Case <B>', 'record' => ['id' => 80]],
            'set' => ['type' => 'Collection', 'label' => 'Study', 'record' => ['id' => 81]],
            'ims' => ['type' => 'GalaxyCluster', 'label' => 'Activity set', 'record' => ['id' => 82]],
            'wrong' => ['type' => 'Note', 'label' => 'Mismatched', 'record' => ['id' => 83]],
        ];
        foreach (['case' => 'Event', 'set' => 'Collection', 'ims' => 'GalaxyCluster', 'withheld-note' => 'Note', 'wrong' => 'Event'] as $uuid => $type) {
            $reader->thread['Relationship'][] = [
                'id' => count($reader->thread['Relationship'] ?? []) + 1, 'uuid' => 'link-' . $uuid,
                'object_type' => 'Note', 'object_uuid' => 'claim', 'relationship_type' => 'supported-by',
                'related_object_type' => $type, 'related_object_uuid' => $uuid,
                'related_object' => ['Event' => ['info' => 'Embedded copy']],
            ];
        }
        $local = EventEvidenceTool::review($this->event, ['id' => 7], $reader->models(), 'claim');
        $this->assertCount(1, $reader->calls);
        $this->assertEmpty($local['summary']);
        $this->assertEmpty($local['thread']['Relationship']);
        $this->assertStringContainsString('/linked:1/target:claim', $this->render($local));
        $this->assertStringNotContainsString('/linked:1', $this->render($local, 7));

        $review = EventEvidenceTool::review($this->event, ['id' => 7], $reader->models(), 'claim', true);
        $this->assertSame(7, $reader->calls[2][0]);
        $this->assertCount(3, $review['thread']['Relationship']);
        $this->assertArrayNotHasKey('case', $review['targets']);
        $this->assertArrayNotHasKey('related_object', $review['thread']['Relationship'][0]);
        $html = $this->render($review);
        foreach (['Supporting material', 'Case &lt;B&gt;', '/events/view/80', '/collections/view/81', '/galaxy_clusters/view/82'] as $text) {
            $this->assertStringContainsString($text, $html);
        }
        foreach (['Mismatched', 'Embedded copy', 'withheld-note', '/view/83'] as $text) {
            $this->assertStringNotContainsString($text, $html);
        }
    }

    public function testRevisionSummaryFollowsDirectionAndOmitsWithheldSources(): void
    {
        $reader = $this->reader();
        $reader->thread['RelationshipInbound'] = [[
            'id' => 3, 'uuid' => 'update', 'object_type' => 'Note', 'object_uuid' => 'claim', 'relationship_type' => 'supersedes',
            'related_object_type' => 'Note', 'related_object_uuid' => 'old',
        ]];
        foreach (['a', 'gone'] as $uuid) {
            $reader->thread['Relationship'][] = [
                'id' => count($reader->thread['Relationship'] ?? []) + 1, 'uuid' => 'link-' . $uuid,
                'object_type' => 'Note', 'object_uuid' => 'old', 'relationship_type' => 'supported-by',
                'related_object_type' => 'Attribute', 'related_object_uuid' => $uuid,
            ];
        }
        $review = EventEvidenceTool::review($this->event, ['id' => 7], $reader->models(), 'old');
        $this->assertSame(['a'], array_keys($review['summary']['support']['Attribute']));
        $this->assertSame(['claim'], array_keys($review['summary']['later']['Note']));
        $this->assertArrayNotHasKey('earlier', $review['summary']);
        $this->assertStringNotContainsString('gone', $this->render($review));
    }

    public function testSelectedClaimShowsItsFullTextAndOwnTagsOnly(): void
    {
        $event = $this->event;
        $event['Attribute'][0]['value'] = str_repeat('Claim ', 30) . '<end>';
        $event['Attribute'][0]['AttributeTag'] = [
            ['Tag' => ['name' => 'admiralty-scale:information-credibility="5"']],
            ['Tag' => ['name' => '<desk>'], 'local' => true],
            ['tag_id' => 17],
            ['Tag' => ['name' => 'Hidden label', 'hide_tag' => true]],
        ];
        $event['EventTag'] = [['Tag' => ['name' => 'Event-wide label']]];
        $event['Attribute'][1]['AttributeTag'] = [['Tag' => ['name' => 'Deleted label']]];
        $reader = $this->reader();
        $html = $this->render(EventEvidenceTool::review($event, ['id' => 7], $reader->models(), 'a'), 7);
        foreach (['&lt;end&gt;', 'admiralty-scale:information-credibility=&quot;5&quot;', '&lt;desk&gt; (local)'] as $term) {
            $this->assertStringContainsString($term, $html);
        }
        foreach (['Event-wide label', 'Hidden label', 'Deleted label', '<desk>', '/analystData/'] as $term) {
            $this->assertStringNotContainsString($term, $html);
        }
        $note = $this->render(EventEvidenceTool::review($event, ['id' => 7], $reader->models(), 'claim'));
        $this->assertStringNotContainsString('admiralty-scale', $note);
        $this->assertStringNotContainsString('&lt;end&gt;', $note);
    }

    public function testReportConfidenceStaysOnTheReportWhenReviewingARevision(): void
    {
        $event = $this->event;
        $event['EventReport'][0]['EventReportTag'] = [
            ['Tag' => ['name' => 'estimative-language:confidence-in-analytic-judgment="moderate"']],
        ];
        $reader = $this->reader();
        $report = $this->render(EventEvidenceTool::review($event, ['id' => 7], $reader->models(), 'report'));
        $this->assertStringContainsString('Tags on this report', $report);
        $this->assertStringContainsString('confidence-in-analytic-judgment', $report);
        $note = $this->render(EventEvidenceTool::review($event, ['id' => 7], $reader->models(), 'old'));
        $this->assertStringNotContainsString('confidence-in-analytic-judgment', $note);
        $this->assertStringContainsString('After transfer, verify the links', $note);
    }

    public function testObjectNavigationPreservesPreviewAndAttributeScope(): void
    {
        $event = $this->event;
        $event['Object'][0]['Attribute'][0]['AttributeTag'] = [['Tag' => ['name' => 'Field label']]];
        $event['Object'][0]['Attribute'][] = [
            'uuid' => 'removed', 'deleted' => true, 'object_relation' => 'text', 'value' => 'Deleted field',
        ];
        $reader = $this->reader();
        $object = $this->render(EventEvidenceTool::review($event, ['id' => 7], $reader->models(), 'file'), 7);
        $this->assertStringContainsString('href="/events/viewEvidence/42/viewAs:7/target:name"', $object);
        $this->assertStringNotContainsString('Deleted field', $object);
        $this->assertStringNotContainsString('Field label', $object);
        $field = $this->render(EventEvidenceTool::review($event, ['id' => 7], $reader->models(), 'name'), 7);
        $this->assertStringContainsString('href="/events/viewEvidence/42/viewAs:7/target:file"', $field);
        $this->assertStringContainsString('Field label', $field);
    }

    public function testInvisibleOrMismatchedTargetsNeverLoadAThread(): void
    {
        foreach (['gone', 'wrong', 'unknown'] as $target) {
            $reader = $this->reader();
            $this->assertSame([], EventEvidenceTool::review($this->event, ['id' => 7], $reader->models(), $target));
            $this->assertEmpty($reader->calls);
        }
    }

    public function testPreviewRestrictsBothEndsAndAllActionsEvenForASiteAdmin(): void
    {
        $reader = $this->reader();
        $reader->thread = [
            'Note' => [$reader->notes[0]['Note'] + ['_canEdit' => true, 'id' => 4, '_max_depth_reached' => true]],
            'Relationship' => [[
                'object_type' => 'Event', 'object_uuid' => 'event', 'related_object_type' => 'Attribute',
                'related_object_uuid' => 'missing', 'related_object' => ['Attribute' => ['value' => 'Hidden']],
            ]],
            'RelationshipInbound' => [[
                'object_type' => 'Object', 'object_uuid' => 'report',
                'related_object_type' => 'Event', 'related_object_uuid' => 'event',
            ]],
        ];
        $review = EventEvidenceTool::review($this->event, ['id' => 7], $reader->models(), 'event');
        $this->assertEmpty($review['thread']['Relationship']);
        $this->assertEmpty($review['thread']['RelationshipInbound']);
        $html = $this->render($review, 7);
        $this->assertStringContainsString('Review this note', $html);
        $this->assertStringContainsString('/viewAs:7/target:claim', $html);
        foreach (['/analystData/', 'Hidden', 'missing', 'Wrong type', '/42/target:'] as $term) {
            $this->assertStringNotContainsString($term, $html);
        }
        $this->assertStringNotContainsString('/analystData/', $this->render($review, null, false));
    }

    public function testQueueOnlyCountsVisibleActivityOnTheTypedSubject(): void
    {
        $reader = $this->reader();
        $reader->activity = [
            'Note' => [['Note' => ['object_type' => 'Note', 'object_uuid' => 'claim']]],
            'Opinion' => [
                ['Opinion' => ['object_type' => 'Attribute', 'object_uuid' => 'name']],
                ['Opinion' => ['object_type' => 'Event', 'object_uuid' => 'a']],
            ],
            'Relationship' => [
                ['Relationship' => ['object_type' => 'Object', 'object_uuid' => 'file',
                    'related_object_type' => 'Attribute', 'related_object_uuid' => 'a']],
                ['Relationship' => ['object_type' => 'Note', 'object_uuid' => 'old',
                    'related_object_type' => 'Event', 'related_object_uuid' => 'gone']],
                ['Relationship' => ['object_type' => 'Attribute', 'object_uuid' => 'a',
                    'related_object_type' => 'Note', 'related_object_uuid' => 'event']],
            ],
        ];
        $review = EventEvidenceTool::review($this->event, ['id' => 7], $reader->models(), 'a', true);
        $statuses = array_map(function ($target) {
            return $target['reviewed'];
        }, $review['targets']);
        $this->assertSame([
            'event' => true, 'report' => true, 'file' => true, 'name' => true,
            'a' => false, 'claim' => true, 'old' => false,
        ], $statuses);
        $this->assertCount(4, $reader->queries);
        foreach ($reader->queries as $query) {
            $this->assertSame(['reader' => 7], $query['conditions']['AND'][0]);
        }
        $this->assertSame(['claim', 'old'], $reader->queries[1]['conditions']['AND'][1]['Note.object_uuid']);
        $this->assertCount(1, $reader->calls);
    }

    public function testReviewTabIsOptInAndCarriesThePreviewUser(): void
    {
        $setting = 'MISP.event_evidence_review';
        $original = Configure::read($setting);
        try {
            foreach ([false, true] as $enabled) {
                Configure::write($setting, $enabled);
                $view = new ViewTemplateHarness();
                $view->helpers['request'] = (object)['params' => ['named' => ['viewAs' => 7, 'reviewLinked' => '1']]];
                $view->render('Events/view2.ctp', [
                    'event' => ['Event' => ['info' => 'Training event', 'id' => 42, 'distribution' => 0]],
                    'isSiteAdmin' => true, 'baseurl' => '/misp',
                ]);
                $elements = array_column($view->elements, 1, 0);
                $tabs = array_column($elements['genericElementsBS5/Layout/view_layout']['tabs'], null, 'id');
                $this->assertSame($enabled, isset($tabs['review']));
                $this->assertSame($enabled, in_array('event-evidence', $elements['genericElements/assetLoader']['js'], true));
                if ($enabled) {
                    $this->assertSame('/misp/events/viewEvidence/42/viewAs:7', $tabs['review']['left'][0]['ajax']);
                }
            }
        } finally {
            Configure::write($setting, $original);
        }
    }

    public function testDefaultOpensFirstPendingRecordOrFallsBackToTheEvent(): void
    {
        $reader = $this->reader();
        $review = EventEvidenceTool::review($this->event, ['id' => 7], $reader->models());
        $this->assertSame('file', $review['selected']);
        $this->assertSame(['name'], $review['targets']['file']['attributes']);
        foreach ($review['targets'] as $uuid => $target) {
            $reader->activity['Opinion'][] = ['Opinion' => ['object_type' => $target['type'], 'object_uuid' => $uuid]];
        }
        $review = EventEvidenceTool::review($this->event, ['id' => 7], $reader->models());
        $this->assertSame('event', $review['selected']);
        $this->assertTrue($review['targets']['event']['reviewed']);
    }

    private function queueRows($html)
    {
        $this->assertSame(1, preg_match('~id="queue-data">(.+?)</script>~', $html, $data));
        return array_column(json_decode($data[1], true)['rows'], null, 'uuid');
    }

    public function testQueueFiltersAndSeparateAddButtons(): void
    {
        $reader = $this->reader();
        $review = EventEvidenceTool::review($this->event, ['id' => 7], $reader->models(), 'name');
        $this->assertSame('file', $review['targets']['name']['objectType']);
        $this->assertSame('filename', $review['targets']['name']['attributeType']);
        $this->assertFalse($review['targets']['name']['reviewed']);
        $html = $this->render($review);
        foreach (['Review queue', 'Pending', 'Reviewed', 'Next pending', 'Record type', 'Attribute type',
            'Object type', 'value="filename"', 'value="file"', 'data-current="name"', 'Add note', 'Add opinion',
            'Add relationship', 'data-kind="Attribute" data-status="reviewed"', 'id="queue-page"'] as $label) {
            $this->assertStringContainsString($label, $html);
        }
        $rows = $this->queueRows($html);
        $this->assertSame('One <capture>', $rows['claim']['label']);
        $this->assertSame('pending', $rows['name']['status']);
        $this->assertSame('reviewed', $rows['event']['status']);
        foreach (['modal-header', 'dropdown-toggle', 'openModalChained', '<i>Bulletin</i>', 'One <capture>'] as $markup) {
            $this->assertStringNotContainsString($markup, $html);
        }
        foreach (['Note', 'Opinion', 'Relationship'] as $kind) {
            $this->assertStringContainsString('data-adr-open="/analystData/add/' . $kind . '/name/Attribute"', $html);
        }
    }

    public function testActivityQueriesAreBatchedAcrossLargeEvents(): void
    {
        $reader = $this->reader();
        $reader->notes = [];
        $event = $this->event;
        for ($i = 0; $i < 1100; $i++) {
            $event['Attribute'][] = ['uuid' => 'attr-' . $i, 'type' => 'text', 'value' => 'Value ' . $i];
        }
        $reader->activity['Opinion'][] = ['Opinion' => ['object_type' => 'Attribute', 'object_uuid' => 'attr-1099']];
        $review = EventEvidenceTool::review($event, ['id' => 7], $reader->models(), 'attr-1099');
        $this->assertTrue($review['targets']['attr-1099']['reviewed']);
        $this->assertFalse($review['targets']['attr-1098']['reviewed']);
        $html = $this->render($review);
        $this->assertCount(count($review['targets']), $this->queueRows($html));
        $this->assertLessThan(10, substr_count($html, 'data-review-link'));
        $this->assertCount(6, $reader->queries);
        $this->assertCount(1, $reader->calls);
    }

    public function testOrdinaryThreadKeepsItsDefaultLinksAndActions(): void
    {
        $html = (new ViewTemplateHarness())->render('Elements/AnalystData/thread.ctp', [
            'objectType' => 'Event', 'objectUuid' => 'event', 'baseurl' => '',
            'me' => ['Role' => ['perm_analyst_data' => true]],
            'analystData' => [
                'Note' => [['uuid' => 'claim', 'note' => 'Claim', '_max_depth_reached' => true]],
                'Relationship' => [[
                    'uuid' => 'rel', 'related_object_type' => 'EventReport', 'related_object_uuid' => 'report',
                    'related_object' => ['EventReport' => ['id' => 6, 'name' => 'Bulletin']],
                ]],
            ],
        ]);
        $this->assertStringContainsString('/event_reports/view/6', $html);
        $this->assertStringContainsString('/analystData/add/Opinion/claim/Note', $html);
        $this->assertStringContainsString('/analystData/viewForObject/Note/claim', $html);
        $this->assertStringNotContainsString('viewEvidence', $html);
    }
}
