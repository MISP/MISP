<?php

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../Vendor/autoload.php';
require_once __DIR__ . '/../Lib/Tools/FeedOverlap.php';

if (!function_exists('__')) {
    function __($singular, ...$args)
    {
        return $args ? vsprintf($singular, $args) : $singular;
    }
}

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
            ['Feed' => $feed], ['Feed' => $other], ['Feed' => $server],
        ], [
            [0, 1, 0],
            [0, 2, 3],
            [1, 2, null],
        ]);

        $this->assertSame(['F7', 'F8', 'S7'], array_keys($comparison['sources']));
        $this->assertSame(1, $comparison['serverCount']);
        $this->assertSame(2, $comparison['comparedPairs']);
        $this->assertSame(1, $comparison['overlappingPairs']);
        $this->assertSame([[0, 3], [null], []], $comparison['matrix']);
        $this->assertSame(0, $comparison['sources']['F8']['overlappingPeers']);
        $this->assertSame(1, $comparison['sources']['S7']['overlappingPeers']);
        $this->assertSame(
            [['left' => 'F7', 'right' => 'S7', 'shared' => 3]],
            $comparison['topPairs']
        );
    }

    public function testTopTenAndTotalsIncludePairsOutsideTheFirstRange()
    {
        $feeds = [];
        for ($index = 0; $index < 25; $index++) {
            $feeds[] = ['Feed' => [
                'id' => $index + 1,
                'name' => 'Source ' . $index,
                'provider' => 'Provider',
                'values' => 50,
            ]];
        }
        $pairs = (function () {
            for ($left = 0; $left < 25; $left++) {
                for ($right = $left + 1; $right < 25; $right++) {
                    yield [$left, $right, $left === 23 ? 9 : 1];
                }
            }
        })();
        $comparison = FeedOverlap::summarise($feeds, $pairs);

        $this->assertSame(300, $comparison['comparedPairs']);
        $this->assertSame(300, $comparison['overlappingPairs']);
        $this->assertSame(24, $comparison['sources']['F25']['overlappingPeers']);
        $this->assertCount(10, $comparison['topPairs']);
        $this->assertSame(['left' => 'F24', 'right' => 'F25', 'shared' => 9], $comparison['topPairs'][0]);
        $this->assertSame([9], $comparison['matrix'][23]);
    }

    public function testPercentageLabelRoundsLikeTheMatrix()
    {
        $this->assertSame('13%', FeedOverlap::percentageLabel(1296, 10000));
        $this->assertSame('12.9%', FeedOverlap::percentageLabel(1294, 10000));
        $this->assertSame('50%', FeedOverlap::percentageLabel(1, 2));
        $this->assertSame('0.1%', FeedOverlap::percentageLabel(1, 1000));
    }
}
