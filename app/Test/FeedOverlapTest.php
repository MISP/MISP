<?php

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../Vendor/autoload.php';
require_once __DIR__ . '/../Lib/Tools/FeedOverlap.php';

class FeedOverlapTest extends TestCase
{
    public function testSummaryDistinguishesFeedAndServerWithTheSameId()
    {
        $feed = ['id' => 7, 'name' => 'Feed', 'provider' => 'A', 'values' => 50];
        $server = [
            'id' => 7,
            'name' => 'Server',
            'provider' => 'B',
            'values' => 5,
            'is_misp_server' => true,
        ];
        $other = ['id' => 8, 'name' => 'Other', 'provider' => 'C', 'values' => 20];

        $comparison = FeedOverlap::summarise([
            ['Feed' => $feed + ['ComparedFeed' => [
                $other + ['overlap_count' => 0],
                $server + ['overlap_count' => 3],
            ]]],
            ['Feed' => $other + ['ComparedFeed' => [
                $feed + ['overlap_count' => 0],
            ]]],
            ['Feed' => $server + ['ComparedFeed' => [
                $feed + ['overlap_count' => 3],
            ]]],
        ]);

        $this->assertSame(['F7', 'F8', 'S7'], array_keys($comparison['sources']));
        $this->assertSame(1, $comparison['serverCount']);
        $this->assertSame(2, $comparison['comparedPairs']);
        $this->assertSame(1, $comparison['overlappingPairs']);
        $this->assertSame(3, $comparison['matrix']['F7']['S7']);
        $this->assertSame(0, $comparison['matrix']['F7']['F8']);
        $this->assertArrayNotHasKey('F7', $comparison['matrix']['F7']);
        $this->assertArrayNotHasKey('S7', $comparison['matrix']['F8']);
        $this->assertSame(0, $comparison['sources']['F8']['overlappingPeers']);
        $this->assertSame(1, $comparison['sources']['S7']['overlappingPeers']);
        $this->assertSame(
            [['left' => 'F7', 'right' => 'S7', 'shared' => 3]],
            $comparison['topPairs']
        );
    }
}
