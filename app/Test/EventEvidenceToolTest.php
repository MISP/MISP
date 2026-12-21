<?php
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../Lib/Tools/EventOverview/EventEvidenceTool.php';
require_once __DIR__ . '/ViewTemplateHarness.php';
require_once __DIR__ . '/../Lib/Tools/DistributionLevel.php';
require_once __DIR__ . '/../Lib/Tools/ModalAccent.php';
require_once __DIR__ . '/../View/Helper/ModalAccentHelper.php';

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
            'Attribute' => [['uuid' => 'name', 'object_relation' => 'filename', 'value' => 'example.txt']],
            'ObjectReference' => [['referenced_uuid' => 'a', 'relationship_type' => 'supports']],
        ]],
    ];

    private function reader()
    {
        return new class {
            public $calls = [];
            public $thread = [];
            public $descriptions = [];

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
                $this->calls[] = $options['conditions'];
                return $this->notes;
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
                return $this->render('Elements/' . $name . '.ctp', $data + [
                    'baseurl' => '', 'me' => ['Role' => ['perm_analyst_data' => true]],
                ]);
            }
        };
        $view->allowed = $canAdd;
        $view->helpers = ['Acl' => $view, 'ModalAccent' => new ModalAccentHelper()];
        return $view->render('Events/view_evidence.ctp', [
            'review' => $review, 'eventId' => 42, 'baseurl' => '', 'previewUserId' => $preview,
        ]);
    }

    public function testUnmodifiedEventNeedsNoSpecialTemplatesOrObjectReferences(): void
    {
        $reader = $this->reader();
        $reader->notes = [];
        $event = $this->event;
        $review = EventEvidenceTool::review($event, ['id' => 5], $reader);
        $this->assertSame($this->event, $event);
        $this->assertSame('event', $review['selected']);
        $this->assertSame(['event', 'report', 'file', 'name', 'a'], array_keys($review['targets']));
        $this->assertSame(['reader' => 5], $reader->calls[0]['AND'][0]);
        $this->assertSame([5, 'Event', 'event'], $reader->calls[1]);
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
        $review = EventEvidenceTool::review($this->event, ['id' => 5], $reader, 'claim');
        $this->assertSame([5, 'Note', 'claim'], $reader->calls[1]);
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
        $local = EventEvidenceTool::review($this->event, ['id' => 7], $reader, 'claim');
        $this->assertCount(2, $reader->calls);
        $this->assertEmpty($local['summary']);
        $this->assertEmpty($local['thread']['Relationship']);
        $this->assertStringContainsString('/linked:1/target:claim', $this->render($local));
        $this->assertStringNotContainsString('/linked:1', $this->render($local, 7));

        $review = EventEvidenceTool::review($this->event, ['id' => 7], $reader, 'claim', true);
        $this->assertSame(7, $reader->calls[4][0]);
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
        $review = EventEvidenceTool::review($this->event, ['id' => 7], $reader, 'old');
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
        $html = $this->render(EventEvidenceTool::review($event, ['id' => 7], $reader, 'a'), 7);
        foreach (['&lt;end&gt;', 'admiralty-scale:information-credibility=&quot;5&quot;', '&lt;desk&gt; (local)'] as $term) {
            $this->assertStringContainsString($term, $html);
        }
        foreach (['Event-wide label', 'Hidden label', 'Deleted label', '<desk>', '/analystData/'] as $term) {
            $this->assertStringNotContainsString($term, $html);
        }
        $note = $this->render(EventEvidenceTool::review($event, ['id' => 7], $reader, 'claim'));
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
        $report = $this->render(EventEvidenceTool::review($event, ['id' => 7], $reader, 'report'));
        $this->assertStringContainsString('Tags on this report', $report);
        $this->assertStringContainsString('confidence-in-analytic-judgment', $report);
        $note = $this->render(EventEvidenceTool::review($event, ['id' => 7], $reader, 'old'));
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
        $object = $this->render(EventEvidenceTool::review($event, ['id' => 7], $reader, 'file'), 7);
        $this->assertStringContainsString('data-adr-open="/events/viewEvidence/42/viewAs:7/target:name"', $object);
        $this->assertStringNotContainsString('Deleted field', $object);
        $this->assertStringNotContainsString('Field label', $object);
        $field = $this->render(EventEvidenceTool::review($event, ['id' => 7], $reader, 'name'), 7);
        $this->assertStringContainsString('data-adr-open="/events/viewEvidence/42/viewAs:7/target:file"', $field);
        $this->assertStringContainsString('Field label', $field);
    }

    public function testInvisibleOrMismatchedTargetsNeverLoadAThread(): void
    {
        foreach (['gone', 'wrong', 'unknown'] as $target) {
            $reader = $this->reader();
            $this->assertSame([], EventEvidenceTool::review($this->event, ['id' => 7], $reader, $target));
            $this->assertCount(1, $reader->calls);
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
        $review = EventEvidenceTool::review($this->event, ['id' => 7], $reader);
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
