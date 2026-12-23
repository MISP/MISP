<?php
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../Lib/Tools/EventOverview/EventEvidenceTool.php';
require_once __DIR__ . '/../Lib/Tools/EventOverview/EventReviewQueue.php';

class EventEvidenceToolTest extends TestCase
{
    private function thread(): array
    {
        $on = ['object_type' => 'Note', 'object_uuid' => 'claim'];
        $to = function ($type, $uuid, $verb) use ($on) {
            return $on + ['related_object_type' => $type, 'related_object_uuid' => $uuid,
                'relationship_type' => $verb, 'related_object' => ['Event' => ['info' => 'Embedded copy']]];
        };
        return [
            'Note' => [$on + ['uuid' => 'reply'], ['object_type' => 'Event', 'object_uuid' => 'claim', 'uuid' => 'other type']],
            'Opinion' => [$on + ['uuid' => 'opinion']],
            'Relationship' => [
                $to('Attribute', 'source', 'supported-by'),
                $to('Note', 'old', 'supersedes'),
                $to('Event', 'hidden', 'cites'),
                $to('Event', 'mistyped', 'cites'),
                $to('Attribute', 'plain', 'related-to'),
                $on + ['related_object_type' => 'AttributeValue', 'related_object_sha256' => 'ABC', 'relationship_type' => 'cites'],
            ],
            'RelationshipInbound' => [[
                'object_type' => 'EventReport', 'object_uuid' => 'report', 'relationship_type' => 'contradicts',
                'related_object_type' => 'Note', 'related_object_uuid' => 'claim',
            ], [
                'object_type' => 'Note', 'object_uuid' => 'new', 'relationship_type' => 'supersedes',
                'related_object_type' => 'Note', 'related_object_uuid' => 'claim',
            ]],
        ];
    }

    private $described = [
        'source' => ['type' => 'Attribute'], 'old' => ['type' => 'Note'], 'mistyped' => ['type' => 'Attribute'],
        'plain' => ['type' => 'Attribute'], 'report' => ['type' => 'EventReport'], 'new' => ['type' => 'Note'],
        'abc' => ['value' => 'text'],
    ];

    public function testLinkedTargetsNameTheOtherEnd(): void
    {
        $targets = EventEvidenceTool::linkedTargets($this->thread(), 'Note', 'claim');
        $this->assertSame(
            ['source', 'old', 'hidden', 'mistyped', 'plain', 'abc', 'report', 'new'],
            array_column($targets, 'address')
        );
        $this->assertSame([], EventEvidenceTool::linkedTargets($this->thread(), 'Event', 'claim'));
    }

    public function testRelationshipsToHiddenTargetsAndEmbeddedCopiesAreDropped(): void
    {
        $thread = EventEvidenceTool::resolve($this->thread(), 'Note', 'claim', $this->described)['thread'];
        $this->assertSame(['reply'], array_column($thread['Note'], 'uuid'));
        $this->assertCount(1, $thread['Opinion']);
        $this->assertSame(['source', 'old', 'plain'], array_column($thread['Relationship'], 'related_object_uuid'));
        $this->assertCount(4, $thread['Relationship']);
        $this->assertStringNotContainsString('Embedded copy', json_encode($thread));
    }

    public function testANotesLinksAreGroupedByVerbAndDirection(): void
    {
        $summary = EventEvidenceTool::resolve($this->thread(), 'Note', 'claim', $this->described)['summary'];
        $this->assertSame([
            'support' => ['source' => 'Attribute'],
            'earlier' => ['old' => 'Note'],
            'context' => ['abc' => 'AttributeValue'],
            'contrary' => ['report' => 'EventReport'],
            'later' => ['new' => 'Note'],
        ], $summary);
    }

    /**
     * @dataProvider states
     */
    public function testState(array $own, array $object, bool $reviewed, bool $changed, bool $viaObject): void
    {
        $state = EventReviewQueue::state([$own, $object], 100);
        $this->assertSame([$reviewed, $changed, $viaObject], [$state['reviewed'], $state['changed'], $state['viaObject']]);
    }

    public static function states(): array
    {
        $at = function ($created) {
            return ['created' => (string)$created, 'user_id' => '1'];
        };
        return [
            'never reviewed' => [[], [], false, false, false],
            'joined but absent' => [['created' => null, 'user_id' => null], [], false, false, false],
            'reviewed the second it changed' => [$at(100), [], true, false, false],
            'changed since' => [$at(99), [], false, true, false],
            'through its object' => [[], $at(101), true, false, true],
            'its own review comes first' => [$at(101), $at(101), true, false, false],
            'object reviewed after an outdated own review' => [$at(99), $at(101), true, false, true],
            'both outdated' => [$at(98), $at(99), false, true, false],
        ];
    }
}
