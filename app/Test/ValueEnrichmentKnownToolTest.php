<?php
/**
 * Which returned values the Enrichment tab asks MISP about, in what order,
 * and what it says about the answers: in MISP, too common to count, on a
 * warninglist, and what the known ones share.
 */
if (!defined('APP')) {
    define('APP', __DIR__ . '/../');
}
if (!class_exists('App', false)) {
    class App
    {
        public static function uses($className, $location)
        {
        }
    }
}
if (!function_exists('__')) {
    function __($singular, $args = null)
    {
        $args = func_get_args();
        array_shift($args);
        return $args ? vsprintf($singular, $args) : $singular;
    }
}
if (!function_exists('__n')) {
    function __n($singular, $plural, $count, $args = null)
    {
        $args = func_get_args();
        $args = array_slice($args, 3);
        $text = $count == 1 ? $singular : $plural;
        return $args ? vsprintf($text, $args) : $text;
    }
}
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueUrlTool.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueFindingsTool.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueEnrichmentTimelineTool.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueEnrichmentKnownTool.php';

use PHPUnit\Framework\TestCase;

class ValueEnrichmentKnownToolTest extends TestCase
{
    const RESOLUTIONS = 'shape:resolution-timeline';

    const OWNERSHIP = 'shape:network-ownership';

    private function row($id, $topic, $key, array $others = [], array $extra = [])
    {
        $row = ['id' => $id, 'topic' => $topic, 'sources' => ['m']];
        if ($key !== null) {
            $row['key'] = ['value' => $key, 'type' => 'domain'] + $extra;
        }
        if ($others) {
            $row['others'] = array_map(function ($value) {
                return ['value' => $value, 'type' => 'ip-src', 'relation' => 'ip'];
            }, $others);
        }
        return $row;
    }

    private function tag($name, $galaxy = false)
    {
        return ['id' => crc32($name), 'name' => $name, 'colour' => '#123456',
            'is_galaxy' => $galaxy, 'local' => false];
    }

    public function testSmallTopicsAreAskedFirstAndKeysBeforeTheirOtherValues()
    {
        $rows = [
            $this->row('f1', self::RESOLUTIONS, 'a.example'),
            $this->row('f2', self::RESOLUTIONS, 'b.example'),
            $this->row('f3', self::RESOLUTIONS, 'c.example'),
            $this->row('f4', self::OWNERSHIP, '64496', ['192.0.2.0/24']),
        ];
        $asks = ValueEnrichmentKnownTool::asks($rows);
        $this->assertSame(
            ['64496', '192.0.2.0/24', 'a.example', 'b.example', 'c.example'],
            array_column($asks, 'value')
        );
        $this->assertSame('ip-src', $asks[1]['type']);
    }

    public function testWeakAndCutKeysAreNotAskedButTheirOtherValuesAre()
    {
        $rows = [
            $this->row('f1', self::OWNERSHIP, 'GOOGLE', ['8.8.8.0/24'], ['weak' => true]),
            $this->row('f2', self::OWNERSHIP, str_repeat('x', 20), [], ['cut' => true]),
            $this->row('f3', self::OWNERSHIP, '8.8.8.0/24'),
        ];
        $this->assertSame(
            ['8.8.8.0/24'],
            array_column(ValueEnrichmentKnownTool::asks($rows), 'value')
        );
    }

    public function testEachStateIsSaidAndTheValueCarriesItsAddress()
    {
        $rows = [
            $this->row('f1', self::OWNERSHIP, '64496'),
            $this->row('f2', self::RESOLUTIONS, 'dns.example'),
            $this->row('f3', self::RESOLUTIONS, 'quiet.example'),
            $this->row('f4', 'shape:geolocation', 'United States'),
        ];
        $known = ValueEnrichmentKnownTool::build([
            'rows' => $rows,
            'asks' => ValueEnrichmentKnownTool::asks($rows),
            'counts' => ['64496' => 3],
            'capped' => ['United States' => true],
            'hits' => ['dns.example' => [
                ['id' => 59, 'name' => 'Public DNS resolvers', 'category' => 'false-positive'],
            ]],
        ]);
        $values = (array)$known['values'];
        $this->assertSame(3, $values['64496']['events']);
        $this->assertTrue($values['United States']['common']);
        $this->assertSame([59], $values['dns.example']['lists']);
        $this->assertArrayNotHasKey('quiet.example', $values);
        $this->assertSame(ValueUrlTool::address('64496'), $values['64496']['address']);
        $this->assertSame('Public DNS resolvers', ((array)$known['lists'])[59]['name']);
        $this->assertSame(1, $known['counted']);
        $this->assertSame(1, $known['common']);
        $this->assertSame(1, $known['listed']);
        $this->assertSame(2, $known['rows']);
        $this->assertSame(
            '2 of the 4 returned values are in MISP; United States is too common to count.'
            . ' dns.example is on a warninglist.',
            $known['line']
        );
    }

    public function testNothingKnownIsSaidPlainly()
    {
        $rows = [$this->row('f1', self::RESOLUTIONS, 'a.example'),
            $this->row('f2', self::RESOLUTIONS, 'b.example')];
        $known = ValueEnrichmentKnownTool::build([
            'rows' => $rows,
            'asks' => ValueEnrichmentKnownTool::asks($rows),
        ]);
        $this->assertSame('None of the 2 returned values is in MISP.', $known['line']);
        $this->assertNull($known['shared']);
        $this->assertSame('{}', json_encode($known['values']));
    }

    public function testNothingAskedSaysNothing()
    {
        $known = ValueEnrichmentKnownTool::build([]);
        $this->assertNull($known['line']);
        $this->assertSame(0, $known['asked']);
    }

    public function testACutCheckSaysHowManyWereChecked()
    {
        $rows = [$this->row('f1', self::RESOLUTIONS, 'a.example')];
        $known = ValueEnrichmentKnownTool::build([
            'rows' => $rows,
            'asks' => ValueEnrichmentKnownTool::asks($rows),
            'of' => 2310,
            'counts' => ['a.example' => 1],
        ]);
        $this->assertStringEndsWith('Only the first 1 of 2,310 were checked.', $known['line']);
    }

    public function testACrowdedLaneNamesItsKnownRowsRarestFirst()
    {
        $rows = [];
        $counts = [];
        for ($i = 1; $i <= 8; $i++) {
            $rows[] = $this->row('f' . $i, self::RESOLUTIONS, "n$i.example");
            $counts["n$i.example"] = 10 - $i;
        }
        $rows[] = $this->row('f9', self::RESOLUTIONS, 'wide.example');
        $rows[] = $this->row('f10', self::OWNERSHIP, '64496');
        $known = ValueEnrichmentKnownTool::build([
            'rows' => $rows,
            'asks' => ValueEnrichmentKnownTool::asks($rows),
            'counts' => $counts + ['64496' => 1],
            'capped' => ['wide.example' => true],
            'crowded' => [self::RESOLUTIONS],
        ]);
        $notable = (array)$known['notable'];
        $this->assertSame(['f8', 'f7', 'f6', 'f5', 'f4'], $notable[self::RESOLUTIONS]);
        $this->assertArrayNotHasKey(self::OWNERSHIP, $notable);
    }

    public function testRarestKnownValuesAreReadForWhatTheyShare()
    {
        $counts = [];
        for ($i = 0; $i < 25; $i++) {
            $counts["v$i"] = 25 - $i;
        }
        $read = ValueEnrichmentKnownTool::sharedCandidates($counts);
        $this->assertCount(ValueEnrichmentKnownTool::SHARED_VALUES_MAX, $read);
        $this->assertSame('v24', $read[0]);
        $this->assertNotContains('v0', $read);
    }

    public function testHandlingAndBookkeepingTagsAreNotLabels()
    {
        foreach (['tlp:clear', 'PAP:GREEN', 'misp:event-type="observation"',
            'osint:source-type="blog-post"', 'type:OSINT', 'workflow:state="draft"'] as $name) {
            $this->assertFalse(ValueEnrichmentKnownTool::countsAsLabel($name, false), $name);
        }
        foreach (['malware', 'kill-chain:Delivery', 'circl:incident-classification="phishing"'] as $name) {
            $this->assertTrue(ValueEnrichmentKnownTool::countsAsLabel($name, false), $name);
        }
        $this->assertTrue(ValueEnrichmentKnownTool::countsAsLabel('misp-galaxy:threat-actor="APT28"', true));
    }

    public function testATagTwoKnownValuesCarryIsShared()
    {
        $known = ValueEnrichmentKnownTool::build([
            'labels' => [
                'a.example' => ['malware' => $this->tag('malware'), 'tlp:clear' => $this->tag('tlp:clear')],
                'b.example' => ['malware' => $this->tag('malware'), 'tlp:clear' => $this->tag('tlp:clear')],
                'c.example' => ['phishing' => $this->tag('phishing')],
            ],
            'events' => ['a.example' => [1], 'b.example' => [2], 'c.example' => [3]],
        ]);
        $shared = $known['shared'];
        $this->assertSame(['malware'], array_column($shared['labels'], 'name'));
        $this->assertSame(['a.example', 'b.example'], $shared['labels'][0]['values']);
        $this->assertSame('a.example and b.example are both tagged malware in MISP.', $shared['line']);
        $this->assertSame([], $shared['events']);
        $this->assertSame(3, $shared['values']);
    }

    public function testAClusterTheReaderMayKnowComesBeforeATag()
    {
        $actor = 'misp-galaxy:threat-actor="APT99"';
        $hidden = 'misp-galaxy:threat-actor="Hidden"';
        $labels = [];
        foreach (['a.example', 'b.example', 'c.example'] as $value) {
            $labels[$value] = [
                'malware' => $this->tag('malware'),
                $actor => $this->tag($actor, true),
                $hidden => $this->tag($hidden, true),
            ];
        }
        $known = ValueEnrichmentKnownTool::build([
            'labels' => $labels,
            'clusters' => [$actor => ['value' => 'APT99', 'type' => 'threat-actor', 'id' => 42,
                'galaxy' => 'Threat Actor', 'galaxy_id' => 7, 'iconClass' => 'fas fa-user-secret',
                'description' => str_repeat('d', 400)]],
        ]);
        $shared = $known['shared'];
        $this->assertSame([$actor, 'malware'], array_column($shared['labels'], 'name'));
        $this->assertSame('threat-actor', $shared['labels'][0]['galaxy']);
        $cluster = $shared['labels'][0]['cluster'];
        $this->assertSame(42, $cluster['id']);
        $this->assertSame('Threat Actor', $cluster['galaxy']);
        $this->assertSame('fas fa-user-secret', $cluster['iconClass']);
        $this->assertSame(crc32($actor), $cluster['tag_id']);
        $this->assertSame(301, preg_match_all('/./us', $cluster['description']));
        $this->assertArrayNotHasKey('cluster', $shared['labels'][1]);
        $this->assertSame(crc32('malware'), $shared['labels'][1]['tag_id']);
        $this->assertSame(
            'a.example, b.example and c.example all carry the threat-actor cluster APT99 in MISP.',
            $shared['line']
        );
    }

    public function testAnEventHoldingTwoKnownValuesIsNamedWhenNoLabelIsShared()
    {
        $known = ValueEnrichmentKnownTool::build([
            'labels' => ['a.example' => [], 'b.example' => [], 'c.example' => []],
            'events' => ['a.example' => [7, 9], 'b.example' => [7], 'c.example' => [9, 7]],
            'eventInfo' => [
                7 => ['info' => 'Phishing kit', 'date' => '2026-01-02', 'org' => 'CIRCL', 'last' => 100],
                9 => ['info' => 'Older report', 'date' => '2025-01-02', 'org' => 'CIRCL', 'last' => 50],
            ],
        ]);
        $shared = $known['shared'];
        $this->assertSame([7, 9], array_column($shared['events'], 'id'));
        $this->assertSame(['a.example', 'b.example', 'c.example'], $shared['events'][0]['values']);
        $this->assertSame(
            'a.example, b.example and c.example are in the same event: Phishing kit.',
            $shared['line']
        );
    }

    public function testNothingSharedOrOneValueReadSaysNothing()
    {
        $this->assertNull(ValueEnrichmentKnownTool::build([
            'labels' => ['a.example' => ['malware' => $this->tag('malware')]],
        ])['shared']);
        $this->assertNull(ValueEnrichmentKnownTool::build([
            'labels' => ['a.example' => ['malware' => $this->tag('malware')],
                'b.example' => ['phishing' => $this->tag('phishing')]],
            'events' => ['a.example' => [1], 'b.example' => [2]],
        ])['shared']);
    }

    public function testValuesAreNamedAsTheirRowsLabelThem()
    {
        $rows = [$this->row('f1', self::OWNERSHIP, '64496', [], ['label' => 'AS64496']),
            $this->row('f2', self::RESOLUTIONS, 'a.example')];
        $known = ValueEnrichmentKnownTool::build([
            'rows' => $rows,
            'asks' => ValueEnrichmentKnownTool::asks($rows),
            'capped' => ['64496' => true],
            'labels' => ['64496' => ['malware' => $this->tag('malware')],
                'a.example' => ['malware' => $this->tag('malware')]],
        ]);
        $this->assertStringContainsString('AS64496 is too common to count', $known['line']);
        $this->assertSame('AS64496 and a.example are both tagged malware in MISP.', $known['shared']['line']);
    }

    public function testManyValuesAreCountedNotListed()
    {
        $labels = [];
        foreach (['a', 'b', 'c', 'd', 'e'] as $v) {
            $labels["$v.example"] = ['malware' => $this->tag('malware')];
        }
        $known = ValueEnrichmentKnownTool::build(['labels' => $labels]);
        $this->assertSame('5 of the known values are tagged malware in MISP.', $known['shared']['line']);
    }
}
