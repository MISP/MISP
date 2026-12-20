<?php
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../Lib/Tools/EventOverview/EventEvidenceTool.php';
require_once __DIR__ . '/ViewTemplateHarness.php';

class EventEvidenceToolTest extends TestCase
{
    private function record($name, $id, array $fields, array $links = [])
    {
        $object = ['name' => $name, 'uuid' => $id];
        foreach ($fields as $key => $value) {
            $object['Attribute'][] = [
                'uuid' => $id . '-' . $key,
                'object_relation' => $key,
                'value' => $value,
            ];
        }
        foreach ($links as $target => $type) {
            $object['ObjectReference'][] = [
                'relationship_type' => $type,
                'referenced_uuid' => $target,
            ];
        }
        return $object;
    }

    private function claim($id, array $links = [])
    {
        return $this->record('intelligence-judgment', $id, [
            'judgment' => 'Judgment ' . $id,
        ], $links);
    }

    private function render($review, $preview = null)
    {
        return (new ViewTemplateHarness())->render('Events/view_evidence.ctp', [
            'eventId' => 42, 'baseurl' => '', 'review' => $review,
            'previewUserId' => $preview, 'canNote' => true,
        ]);
    }

    public function testSharedCaptureIsScopedToTheSelectedClaim(): void
    {
        $event['Object'] = [
            $this->claim('j1', ['capture' => 'supported-by']),
            $this->claim('j2'),
            $this->record('page-capture', 'capture', ['archive-record-id' => 'C1']),
            $this->record('collection-scope', 'scope', [
                'channel' => 'Archive', 'coverage' => 'unavailable',
            ], ['j1' => 'describes']),
        ];
        foreach (['a', 'b'] as $id) {
            $event['Object'][] = $this->record('report', $id, ['title' => $id]);
            $event['Object'][] = $this->record('evidence-use', 'use-' . $id, [
                'dependence' => 'shared-origin', 'access' => 'extract', 'assessor' => 'Team A',
            ], ['j1' => 'describes', $id => 'references', 'capture' => 'based-on']);
        }
        $review = EventEvidenceTool::review($event, 'j1');
        $this->assertCount(2, $review['uses']);
        $this->assertSame(['capture' => 'C1'], $review['origins']);
        $this->assertSame(['b' => 'b'], $review['uses'][1]['sources']);
        $this->assertSame(['capture' => 'C1'], $review['evidence']['supported-by']);
        $this->assertStringContainsString('unavailable', $this->render($review));
        $this->assertStringContainsString('extract', $this->render($review));
        $this->assertStringContainsString('Team A', $this->render($review));
        $other = EventEvidenceTool::review($event, 'j2');
        $this->assertEmpty($other['uses']);
        $this->assertEmpty($other['coverage']);
    }

    public function testDeletedAndUnresolvedTargetsNeverSupplyLabels(): void
    {
        $claim = $this->claim('j', ['missing-id' => 'cites', 'old' => 'supersedes']);
        $claim['ObjectReference'][0]['Object'] = ['name' => 'hidden name'];
        $claim['ObjectReference'][1]['comment'] = 'hidden reason';
        $old = $this->claim('old');
        $old['deleted'] = 1;
        $event['Object'] = [$claim, $old];
        $this->assertSame(['claims' => []], EventEvidenceTool::review($event, 'missing-id'));
        $review = EventEvidenceTool::review($event);
        $this->assertEmpty($review['prior']);
        $this->assertEmpty($review['evidence']['cites']);
        $this->assertSame('j', $review['selected']);
        foreach (['missing-id', 'hidden name', 'hidden reason', 'Judgment old'] as $term) {
            $this->assertStringNotContainsString($term, json_encode($review));
        }
        $claim['Attribute'][0]['deleted'] = 1;
        $this->assertSame(['claims' => []],
            EventEvidenceTool::review(['Object' => [$claim]]));
    }

    public function testRevisionHistoryFlagsEarlierCitationsAndTerminatesOnCycles(): void
    {
        $event['Object'] = [
            $this->claim('first'),
            $this->claim('next', ['first' => 'supersedes']),
            $this->claim('latest', ['next' => 'supersedes']),
        ];
        $event['EventReport'] = [
            ['id' => 1, 'name' => 'Initial', 'content' => '@[object](first)'],
            ['id' => 2, 'name' => 'Current', 'content' => '@[object](latest)'],
            ['id' => 3, 'name' => 'Unrelated', 'content' => 'first'],
            ['id' => 4, 'name' => 'Gone', 'content' => '@[object](next)', 'deleted' => true],
        ];
        $event['Object'][1]['timestamp'] = '1735689600';
        $review = EventEvidenceTool::review($event);
        $this->assertStringContainsString('Object updated 2025-01-01 00:00:00 UTC', $this->render($review));
        $this->assertSame('latest', $review['selected']);
        $this->assertSame([true, false], array_column($review['reports'], 'check'));
        $this->assertFalse($review['cycle']);
        $event['Object'][0] = $this->claim('first', ['latest' => 'supersedes']);
        $this->assertTrue(EventEvidenceTool::review($event)['cycle']);
    }

    public function testInverseLinksAndAttributeTargets(): void
    {
        $event['Object'] = [
            $this->claim('j', ['a' => 'cites']),
            $this->record('report', 'r', ['title' => 'Dissent'], ['j' => 'contradicts']),
        ];
        $event['Attribute'] = [['uuid' => 'a', 'value' => 'Passage']];
        $evidence = EventEvidenceTool::review($event)['evidence'];
        $this->assertSame(['r' => 'Dissent'], $evidence['contradicted-by']);
        $this->assertSame(['a' => 'Passage'], $evidence['cites']);
    }

    public function testPreviewKeepsUserAndOmitsAuthoringAndReportLinks(): void
    {
        $new = $this->claim('new', ['old' => 'supersedes']);
        $new['ObjectReference'][0]['comment'] = '<b>Correction</b>';
        $event['Object'] = [$new, $this->claim('old')];
        $event['EventReport'] = [
            ['id' => 8, 'name' => '<i>Review</i>', 'content' => '@[object](old)'],
        ];
        $review = EventEvidenceTool::review($event);
        $html = $this->render($review, 5);
        $this->assertStringContainsString('/viewAs:5/judgment:old', $html);
        $this->assertStringContainsString('&lt;b&gt;Correction&lt;/b&gt;', $html);
        $this->assertStringContainsString('&lt;i&gt;Review&lt;/i&gt;', $html);
        $this->assertStringNotContainsString('/event_reports/view/', $html);
        $this->assertStringNotContainsString('/analystData/add/', $html);
        $this->assertStringContainsString('/analystData/add/Note/new/Object', $this->render($review));
    }
}
