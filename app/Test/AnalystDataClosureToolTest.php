<?php

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../Lib/Tools/AnalystDataClosureTool.php';

class AnalystDataClosureToolTest extends TestCase
{
    const ANCHORS = ['Attribute' => [], 'Object' => ['Attribute' => []], 'EventReport' => []];

    /** @var array rows the fake fetch knows */
    private $rows = [];

    /** @var array [type, uuids] per fetch */
    private $calls = [];

    private function complete(array &$tree)
    {
        AnalystDataClosureTool::complete($tree, self::ANCHORS, function ($type, array $uuids) {
            $this->calls[] = [$type, $uuids];
            $result = [];
            foreach ($this->rows as $row) {
                if ($row['type'] === $type && in_array($row['object_uuid'], $uuids, true)) {
                    $result[$row['object_uuid']][$type][] = array_diff_key($row, ['type' => 1]);
                }
            }
            return $result;
        });
    }

    private function row($type, $uuid, $parentType, $parent)
    {
        $this->rows[] = ['type' => $type, 'uuid' => $uuid, 'object_type' => $parentType, 'object_uuid' => $parent];
        return ['uuid' => $uuid, 'object_type' => $parentType, 'object_uuid' => $parent];
    }

    public function testThreadsCompleteToAnyDepthBesideTheirRecord()
    {
        $tree = ['Attribute' => [['uuid' => 'a0'], ['uuid' => 'a1', 'Note' => [['uuid' => 'n0']]]]];
        $expected = [];
        $parent = ['Note', 'n0'];
        foreach (range(1, 4) as $level) {
            foreach (['Note', 'Opinion', 'Relationship'] as $type) {
                $uuid = strtolower($type[0]) . $level;
                $expected[$type][] = $this->row($type, $uuid, $parent[0], $parent[1]);
            }
            $parent = ['Relationship', 'r' . $level];
        }
        $this->complete($tree);
        $this->assertSame(['uuid' => 'a0'], $tree['Attribute'][0]);
        $this->assertSame(array_merge([['uuid' => 'n0']], $expected['Note']), $tree['Attribute'][1]['Note']);
        $this->assertSame($expected['Opinion'], $tree['Attribute'][1]['Opinion']);
        $this->assertSame($expected['Relationship'], $tree['Attribute'][1]['Relationship']);
        // Four levels found, then one level that finds nothing, each type once
        $this->assertCount(15, $this->calls);
    }

    public function testEveryRecordKindAnchorsItsThreads()
    {
        $tree = [
            'Note' => [['uuid' => 'e', 'Note' => [['uuid' => 'e-nested']]]],
            'Object' => [['uuid' => 'o', 'Note' => [['uuid' => 'o-n']], 'Attribute' => [['uuid' => 'oa', 'Note' => [['uuid' => 'oa-n']]]]]],
            'EventReport' => [['uuid' => 'r', 'Opinion' => [['uuid' => 'r-o']]]],
        ];
        $event = $this->row('Note', 'e-add', 'Note', 'e-nested');
        $object = $this->row('Relationship', 'o-add', 'Note', 'o-n');
        $attribute = $this->row('Opinion', 'oa-add', 'Note', 'oa-n');
        $report = $this->row('Note', 'r-add', 'Opinion', 'r-o');
        $this->complete($tree);
        $this->assertSame([['uuid' => 'e', 'Note' => [['uuid' => 'e-nested']]], $event], $tree['Note']);
        $this->assertSame([$object], $tree['Object'][0]['Relationship']);
        $this->assertSame([$attribute], $tree['Object'][0]['Attribute'][0]['Opinion']);
        $this->assertSame([$report], $tree['EventReport'][0]['Note']);
    }

    public function testRowsAlreadyPresentStayAndAreNotRepeated()
    {
        $tree = ['Note' => [['uuid' => 'n', 'Opinion' => [['uuid' => 'o', 'object_type' => 'Note', 'object_uuid' => 'n']]]]];
        $before = $tree;
        $this->row('Opinion', 'o', 'Note', 'n');
        $this->complete($tree);
        $this->assertSame($before, $tree);
        $this->assertCount(3, $this->calls);
    }

    public function testAChildMustNameItsParentsType()
    {
        $tree = ['Note' => [['uuid' => 'n']]];
        $this->row('Note', 'claims-an-attribute', 'Attribute', 'n');
        $this->complete($tree);
        $this->assertSame([['uuid' => 'n']], $tree['Note']);
    }

    public function testACycleEnds()
    {
        $tree = ['Note' => [['uuid' => 'a']]];
        $b = $this->row('Note', 'b', 'Note', 'a');
        $this->row('Note', 'a', 'Note', 'b');
        $this->complete($tree);
        $this->assertSame([['uuid' => 'a'], $b], $tree['Note']);
    }

    public function testNothingIsFetchedWithoutAnalystData()
    {
        $tree = ['Event' => ['uuid' => 'e'], 'Attribute' => [['uuid' => 'a']], 'Object' => [['uuid' => 'o', 'Attribute' => []]]];
        $before = $tree;
        $this->complete($tree);
        $this->assertSame($before, $tree);
        $this->assertSame([], $this->calls);
    }

    public function testLevelsAreFetchedInBatchesPerType()
    {
        $tree = [];
        foreach (range(0, 1000) as $i) {
            $tree['Note'][] = ['uuid' => "n$i"];
        }
        $this->complete($tree);
        $this->assertSame(['Note', 'Note', 'Opinion', 'Opinion', 'Relationship', 'Relationship'], array_column($this->calls, 0));
        $this->assertCount(1000, $this->calls[0][1]);
        $this->assertSame(['n1000'], $this->calls[1][1]);
    }
}
