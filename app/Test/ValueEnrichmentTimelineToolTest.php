<?php
/**
 * The enrichment timeline: per-topic counts over every Findings row, the
 * notable rows of a crowded lane, the asked marks and MISP's own marks.
 */
if (!class_exists('App', false)) {
    class App
    {
        public static function uses($className, $location)
        {
        }
    }
}
if (!class_exists('MispAttribute', false)) {
    class MispAttribute
    {
        const NON_CORRELATING_TYPES = ['comment', 'counter', 'float', 'boolean'];
    }
}
if (!class_exists('Validation', false)) {
    class Validation
    {
        public static function uuid($check)
        {
            return true;
        }
    }
}
if (!class_exists('CakeText', false)) {
    class CakeText
    {
        public static function uuid()
        {
            return '00000000-0000-4000-8000-000000000000';
        }
    }
}
require_once __DIR__ . '/../Lib/Tools/AnalystGraphDocumentTool.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueNewEventTool.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueFindingsTool.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueEnrichmentTimelineTool.php';

use PHPUnit\Framework\TestCase;

class ValueEnrichmentTimelineToolTest extends TestCase
{
    const BY_TEMPLATE = [
        'asn' => 'network-ownership',
        'geolocation' => 'geolocation',
        'whois' => 'registration',
        'passive-dns' => 'resolution-timeline',
    ];

    const ASKED = 1764547200; // 2025-12-01

    private function attr($relation, $type, $value, $correlates = true)
    {
        return ['relation' => $relation, 'type' => $type, 'value' => $value,
            'correlates' => $correlates];
    }

    private function pdns($name, $first, $last)
    {
        return ['name' => 'passive-dns', 'attributes' => [
            $this->attr('rdata', 'text', $name),
            $this->attr('rrtype', 'text', 'A', false),
            $this->attr('time_first', 'datetime', $first, false),
            $this->attr('time_last', 'datetime', $last, false),
        ]];
    }

    private function answer($module, array $objects, $state = 'ok', $at = self::ASKED)
    {
        return ['module' => $module, 'type' => 'ip-dst', 'state' => $state,
            'ran_at' => $at, 'objects' => $objects, 'attributes' => [],
            'elements' => []];
    }

    private function runs($names = 3)
    {
        $pdns = [];
        for ($i = 0; $i < $names; $i++) {
            $pdns[] = $this->pdns(
                'n' . $i . '.example',
                gmdate('Y-m-d', self::ASKED - (400 - $i) * 86400),
                gmdate('Y-m-d', self::ASKED - (300 - $i) * 86400)
            );
        }
        return [
            $this->answer('circl_passivedns', $pdns),
            $this->answer('ipasn', [['name' => 'asn', 'attributes' => [
                $this->attr('asn', 'AS', '15169'),
                $this->attr('last-seen', 'datetime', gmdate('Y-m-d', self::ASKED), false),
            ]]], 'ok', self::ASKED - 3600),
            $this->answer('rdap', [['name' => 'whois', 'attributes' => [
                $this->attr('registrant-name', 'whois-registrant-name', 'Google LLC'),
                $this->attr('creation-date', 'datetime', '2023-12-28', false),
                $this->attr('modification-date', 'datetime', '2024-01-02', false),
            ]]]),
            $this->answer('mmdb_lookup', [['name' => 'geolocation', 'attributes' => [
                $this->attr('country', 'text', 'United States'),
            ]]]),
            ['module' => 'abuseipdb', 'type' => 'ip-dst', 'state' => 'error',
                'ran_at' => self::ASKED - 7200],
        ];
    }

    private function build(array $runs, $record = null, $now = null)
    {
        $all = ValueFindingsTool::all($runs, '8.8.8.8', self::BY_TEMPLATE,
            ['geolocation', 'network-ownership', 'resolution-timeline', 'registration']);
        return ValueEnrichmentTimelineTool::build($all, $runs, $record,
            $now ?? self::ASKED + 86400);
    }

    private function lane(array $out, $topic)
    {
        foreach ($out['lanes'] as $lane) {
            if ($lane['topic'] === $topic) {
                return $lane;
            }
        }
        $this->fail('no lane ' . $topic);
    }

    public function testOneLanePerTopicInTheFindingsOrderCountingEveryRow(): void
    {
        $out = $this->build($this->runs());
        $this->assertSame(
            ['shape:geolocation', 'shape:network-ownership', 'shape:resolution-timeline', 'shape:registration'],
            array_column($out['lanes'], 'topic')
        );
        $pdns = $this->lane($out, 'shape:resolution-timeline');
        $this->assertSame('Resolution timeline', $pdns['label']);
        $this->assertSame([3, 3, 0, 0], [$pdns['dated'], $pdns['spans'], $pdns['instants'], $pdns['undated']]);
        $this->assertTrue($pdns['bars']);
        $this->assertArrayNotHasKey('notable', $pdns);

        $geo = $this->lane($out, 'shape:geolocation');
        $this->assertSame([0, 1], [$geo['dated'], $geo['undated']]);
        $this->assertArrayNotHasKey('from', $geo);

        $whois = $this->lane($out, 'shape:registration');
        $this->assertSame([1, 0, 2], [$whois['dated'], $whois['spans'], $whois['instants']]);
        $this->assertSame(strtotime('2023-12-28'), $whois['from']);
        $this->assertSame(strtotime('2024-01-02'), $whois['to']);

        $this->assertSame(['time_first', 'time_last'], $out['pairs']->{'passive-dns'});
    }

    public function testAHalfSpanIsASingleDateAndCurrentWhenAsked(): void
    {
        $asn = $this->lane($this->build($this->runs()), 'shape:network-ownership');
        $this->assertSame([1, 0, 1], [$asn['dated'], $asn['spans'], $asn['instants']]);
        $this->assertSame(1, $asn['current']);
    }

    public function testAskedMarksCarryEveryStoredRunInOrder(): void
    {
        $out = $this->build($this->runs());
        $this->assertSame(
            ['abuseipdb', 'ipasn', 'circl_passivedns', 'mmdb_lookup', 'rdap'],
            array_column($out['asked'], 'module')
        );
        $this->assertSame('error', $out['asked'][0]['state']);
    }

    public function testTheRangeCoversDatesAskedMarksRecordAndToday(): void
    {
        $record = ['first' => strtotime('2015-06-01'), 'last' => strtotime('2025-11-20'),
            'first_observed' => false, 'last_observed' => true];
        $out = $this->build($this->runs(), $record, self::ASKED + 86400);
        $this->assertSame(strtotime('2015-06-01'), $out['range']['from']);
        $this->assertSame(self::ASKED + 86400, $out['range']['to']);
        $this->assertSame($record, $out['record']);

        $bare = $this->build($this->runs());
        $this->assertSame(strtotime('2023-12-28'), $bare['range']['from']);
        $this->assertNull($bare['record']);
    }

    public function testACrowdedLaneNamesItsNotableRowsAndCountsCurrentOnes(): void
    {
        $runs = $this->runs(40);
        // Three names still resolving when asked, one long-lived.
        $runs[0]['objects'][] = $this->pdns('live-a.example', '2020-01-01', gmdate('Y-m-d', self::ASKED));
        $runs[0]['objects'][] = $this->pdns('live-b.example', '2025-11-01', gmdate('Y-m-d', self::ASKED - 3 * 86400));
        $runs[0]['objects'][] = $this->pdns('stale.example', '2025-10-01', gmdate('Y-m-d', self::ASKED - 9 * 86400));
        $out = $this->build($runs);
        $lane = $this->lane($out, 'shape:resolution-timeline');
        $this->assertSame(43, $lane['dated']);
        $this->assertFalse($lane['bars']);
        $this->assertSame(2, $lane['current']);

        $all = ValueFindingsTool::all($runs, '8.8.8.8', self::BY_TEMPLATE);
        $ids = [];
        foreach ($all['rows'] as $row) {
            $ids[$row['key']['value']] = $row['id'];
        }
        $this->assertSame([$ids['live-a.example'], $ids['live-b.example']], $lane['notable']['current']);
        $this->assertSame($ids['live-b.example'], $lane['notable']['newest'][0]);
        $this->assertSame($ids['live-a.example'], $lane['notable']['longest'][0]);
        $this->assertCount(ValueEnrichmentTimelineTool::NOTABLE_EACH, $lane['notable']['longest']);
    }

    public function testCurrentIsMeasuredFromWhenTheModuleWasAsked(): void
    {
        $runs = [
            $this->answer('circl_passivedns', [$this->pdns('a.example', '2025-01-01', '2025-11-30')], 'ok', self::ASKED - 400 * 86400),
        ];
        $lane = $this->lane($this->build($runs), 'shape:resolution-timeline');
        $this->assertSame(1, $lane['current'], 'a far end after the ask is current');

        $runs[0]['objects'][0] = $this->pdns('a.example', '2023-01-01', '2023-06-01');
        $lane = $this->lane($this->build($runs), 'shape:resolution-timeline');
        $this->assertSame(0, $lane['current']);
    }

    public function testNothingAnsweredIsAnEmptyTimelineOverToday(): void
    {
        $out = $this->build([]);
        $this->assertSame([], $out['lanes']);
        $this->assertSame([], $out['asked']);
        $this->assertSame($out['today'], $out['range']['from']);
        $this->assertSame($out['today'], $out['range']['to']);
    }
}
