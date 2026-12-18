<?php
/**
 * Findings: one row per returned object, named by its key value, merged
 * across modules, with the value being enriched never listed.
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

use PHPUnit\Framework\TestCase;

class ValueFindingsToolTest extends TestCase
{
    const BY_TEMPLATE = [
        'asn' => 'network-ownership',
        'geolocation' => 'geolocation',
        'whois' => 'registration',
        'passive-dns' => 'resolution-timeline',
        'dns-record' => 'resolution-timeline',
    ];

    private function attr($relation, $type, $value, $correlates = true)
    {
        return ['relation' => $relation, 'type' => $type, 'value' => $value,
            'correlates' => $correlates];
    }

    private function answer($module, array $objects, array $attributes = [], $type = 'ip-dst')
    {
        return ['module' => $module, 'type' => $type, 'state' => 'ok',
            'objects' => $objects, 'attributes' => $attributes, 'elements' => []];
    }

    private function echoed($value = '8.8.8.8')
    {
        return ['type' => 'ip-dst', 'value' => $value, 'correlates' => true];
    }

    private function pdns($name, $rrtype, $first, $last)
    {
        return ['name' => 'passive-dns', 'attributes' => [
            $this->attr('rdata', 'text', $name),
            $this->attr('rrname', 'text', '8.8.8.8'),
            $this->attr('rrtype', 'text', $rrtype, false),
            $this->attr('count', 'counter', '3', false),
            $this->attr('time_first', 'datetime', $first, false),
            $this->attr('time_last', 'datetime', $last, false),
        ]];
    }

    private function eightEights()
    {
        return [
            $this->answer('ipasn', [['name' => 'asn', 'attributes' => [
                $this->attr('asn', 'AS', '15169'),
                $this->attr('last-seen', 'datetime', '2026-11-29T12:00:00', false),
                $this->attr('subnet-announced', 'ip-src', '8.8.8.0/24'),
            ]]], [$this->echoed()]),
            $this->answer('mmdb_lookup', [
                ['name' => 'geolocation', 'attributes' => [
                    $this->attr('latitude', 'float', '38', false),
                    $this->attr('country', 'text', 'United States'),
                    $this->attr('countrycode', 'text', 'US'),
                    $this->attr('text', 'text', 'db_source: GeoOpen-Country.', false),
                ]],
                ['name' => 'geolocation', 'attributes' => [
                    $this->attr('latitude', 'float', '38', false),
                    $this->attr('country', 'text', 'United States'),
                    $this->attr('countrycode', 'text', 'US'),
                    $this->attr('text', 'text', 'db_source: GeoOpen-Country-ASN.', false),
                ]],
                ['name' => 'asn', 'attributes' => [
                    $this->attr('asn', 'text', '15169'),
                    $this->attr('description', 'text', 'ASNOrganization: GOOGLE.'),
                ]],
            ], [$this->echoed()]),
            $this->answer('rdap', [['name' => 'whois', 'attributes' => [
                $this->attr('text', 'text', 'status: active', false),
                $this->attr('creation-date', 'datetime', '2023-12-28T17:24:33-05:00', false),
                $this->attr('ip-address', 'ip-src', '8.8.8.8'),
                $this->attr('registrant-name', 'whois-registrant-name', 'Google LLC'),
            ]]], [$this->echoed()]),
            $this->answer('reversedns', [['name' => 'dns-record', 'attributes' => [
                $this->attr('ptr-record', 'domain', 'dns.google'),
                $this->attr('queried-domain', 'domain', '8.8.8.8.in-addr.arpa'),
            ]]], [$this->echoed()]),
            $this->answer('circl_passivedns', [
                $this->pdns('old.example', 'A', '2023-10-08T00:00:00', '2024-02-01T00:00:00'),
                $this->pdns('new.example', 'A', '2026-11-01T00:00:00', '2026-12-01T00:00:00'),
                $this->pdns('new.example', 'NS', '2025-01-01T00:00:00', '2025-02-01T00:00:00'),
            ], [$this->echoed()]),
            ['module' => 'abuseipdb', 'type' => 'ip-dst', 'state' => 'error'],
        ];
    }

    private function build(array $runs, $subject = '8.8.8.8', array $order = [])
    {
        return ValueFindingsTool::build($runs, $subject, self::BY_TEMPLATE,
            $order ?: ['geolocation', 'network-ownership', 'resolution-timeline']);
    }

    private function rowsOf(array $out, $topic)
    {
        return array_values(array_filter($out['rows'], function ($row) use ($topic) {
            return $row['topic'] === $topic;
        }));
    }

    public function testOneOwnershipRowNamesBothModulesAndPicksTheFullerObject(): void
    {
        $rows = $this->rowsOf($this->build($this->eightEights()), 'shape:network-ownership');
        $this->assertCount(1, $rows);
        $row = $rows[0];
        $this->assertSame('15169', $row['key']['value']);
        $this->assertSame('AS', $row['key']['type']);
        $this->assertSame('AS15169', $row['key']['label']);
        $this->assertSame(['ipasn', 'mmdb_lookup'], $row['sources']);
        $this->assertSame(2, $row['objects']);
        $this->assertSame('ipasn', $row['pick']['module']);
        $this->assertSame([['value' => '8.8.8.0/24', 'type' => 'ip-src', 'relation' => 'subnet-announced']], $row['others']);
        $this->assertSame(strtotime('2026-11-29T12:00:00'), $row['last']);
        $this->assertArrayNotHasKey('first', $row);
    }

    public function testIdenticalObjectsFromOneModuleAreOneRow(): void
    {
        $rows = $this->rowsOf($this->build($this->eightEights()), 'shape:geolocation');
        $this->assertCount(1, $rows);
        $this->assertSame('United States', $rows[0]['key']['value']);
        $this->assertSame(['mmdb_lookup'], $rows[0]['sources']);
        $this->assertSame(2, $rows[0]['objects']);
        $this->assertArrayNotHasKey('others', $rows[0], 'free text is never a chip');
    }

    public function testTheValueItselfIsNeverARowOrAChip(): void
    {
        $out = $this->build($this->eightEights());
        foreach ($out['rows'] as $row) {
            $this->assertNotSame('8.8.8.8', $row['key']['value']);
            foreach ($row['others'] ?? [] as $other) {
                $this->assertNotSame('8.8.8.8', $other['value']);
            }
        }
        $whois = $this->rowsOf($out, 'shape:registration');
        $this->assertSame('Google LLC', $whois[0]['key']['value']);
        $this->assertSame([['relation' => 'creation-date', 'at' => strtotime('2023-12-28T17:24:33-05:00')]], $whois[0]['dates']);
    }

    public function testRecordTypeComesFromPassiveDnsOrTheRecordRelation(): void
    {
        $rows = $this->rowsOf($this->build($this->eightEights()), 'shape:resolution-timeline');
        $records = array_map(function ($row) {
            return $row['template'] . ' ' . ($row['record'] ?? '-') . ' ' . $row['key']['value'];
        }, $rows);
        $this->assertSame([
            'passive-dns A new.example',
            'passive-dns NS new.example',
            'passive-dns A old.example',
            'dns-record PTR dns.google',
        ], $records, 'one name under two record types is two rows; newest first, undated last');
        $this->assertSame([['value' => '8.8.8.8.in-addr.arpa', 'type' => 'domain', 'relation' => 'queried-domain']], $rows[3]['others']);
    }

    public function testTopicsFollowTheShapeOrderAndCountRows(): void
    {
        $out = $this->build($this->eightEights());
        $this->assertSame(
            ['shape:geolocation', 'shape:network-ownership', 'shape:resolution-timeline', 'shape:registration'],
            array_column($out['topics'], 'id')
        );
        $this->assertSame([1, 1, 4, 1], array_column($out['topics'], 'total'));
        $this->assertSame(7, $out['total']);
        $byModule = array_column($out['modules'], null, 'module');
        $this->assertArrayNotHasKey('abuseipdb', $byModule, 'a failed answer has no findings');
        $this->assertSame(3, $byModule['circl_passivedns']['rows']);
        $this->assertSame('ip-dst', $byModule['ipasn']['type']);
    }

    public function testUnclaimedTemplatesAndLooseValuesGetTheirOwnTopics(): void
    {
        $runs = [$this->answer('vulnerability_lookup', [
            ['name' => 'weakness', 'attributes' => [
                $this->attr('description', 'text', 'Deserialization of Untrusted Data'),
                $this->attr('id', 'weakness', 'CWE-502'),
            ]],
            ['name' => 'weakness', 'attributes' => [
                $this->attr('description', 'text', 'Deserialization of Untrusted Data'),
                $this->attr('id', 'weakness', 'CWE-502'),
            ]],
            ['name' => 'annotation', 'attributes' => [
                $this->attr('text', 'text', "Leaked chat logs\n\n" . str_repeat('word ', 200)),
            ]],
        ], [
            ['type' => 'vulnerability', 'value' => 'CVE-2021-44228', 'correlates' => true],
            ['type' => 'vulnerability', 'value' => 'CVE-2021-45046', 'correlates' => true],
            ['type' => 'comment', 'value' => 'a note', 'correlates' => false],
        ], 'vulnerability')];
        $out = $this->build($runs, 'CVE-2021-44228');
        $this->assertSame(
            ['template:annotation', 'template:weakness', 'type:vulnerability'],
            array_column($out['topics'], 'id')
        );
        $weakness = $this->rowsOf($out, 'template:weakness');
        $this->assertCount(1, $weakness);
        $this->assertSame('CWE-502', $weakness[0]['key']['value'], 'an indicator type names the row over free text');
        $loose = $this->rowsOf($out, 'type:vulnerability');
        $this->assertSame(['CVE-2021-45046'], array_column(array_column($loose, 'key'), 'value'));
        $this->assertSame('attribute', $loose[0]['kind']);
        $note = $this->rowsOf($out, 'template:annotation')[0]['key'];
        $this->assertStringNotContainsString("\n", $note['label']);
        $this->assertLessThanOrEqual(ValueFindingsTool::KEY_LABEL_CAP + 3, strlen($note['label']));
    }

    public function testAnObjectWithNothingCorrelatingIsNamedWeakly(): void
    {
        $runs = [$this->answer('hashlookup', [['name' => 'hashlookup', 'attributes' => [
            $this->attr('SHA-1', 'sha1', '851DFFA6CD611DC70C9A0D5B487FF00BC3853F30'),
            $this->attr('KnownMalicious', 'text', 'threatview.io', false),
        ]]], [], 'sha1')];
        $out = $this->build($runs, '851dffa6cd611dc70c9a0d5b487ff00bc3853f30');
        $this->assertCount(1, $out['rows']);
        $this->assertSame('threatview.io', $out['rows'][0]['key']['value']);
        $this->assertTrue($out['rows'][0]['key']['weak']);
    }

    public function testOtherValuesShipCappedWithTheRemainderCounted(): void
    {
        $attributes = [$this->attr('id', 'vulnerability', 'CVE-2021-4104')];
        for ($i = 0; $i < 12; $i++) {
            $attributes[] = $this->attr('references', 'link', 'https://example.org/' . $i);
        }
        $out = $this->build([$this->answer('vulnerability_lookup', [['name' => 'vulnerability', 'attributes' => $attributes]], [], 'vulnerability')], 'CVE-2021-44228');
        $row = $out['rows'][0];
        $this->assertCount(ValueFindingsTool::OTHERS_CAP, $row['others']);
        $this->assertSame(12 - ValueFindingsTool::OTHERS_CAP, $row['more']);
    }

    public function testPickFingerprintIsTheOneTheNewEventDialogReadsBack(): void
    {
        $runs = $this->eightEights();
        $out = $this->build($runs);
        $ptr = $this->rowsOf($out, 'shape:resolution-timeline')[3];
        $this->assertSame(
            ValueNewEventTool::fingerprint($runs[3]['objects'][0], 'object', 'reversedns'),
            $ptr['pick']['fp']
        );
        $index = ValueNewEventTool::index($runs[3], '8.8.8.8');
        $this->assertArrayHasKey($ptr['pick']['fp'], $index);
    }

    public function testSourcesOfNamesEveryObjectMergedIntoARow(): void
    {
        $runs = $this->eightEights();
        $row = $this->rowsOf($this->build($runs), 'shape:network-ownership')[0];
        $sources = ValueFindingsTool::sourcesOf($runs, '8.8.8.8', self::BY_TEMPLATE, $row['id']);
        $this->assertSame(['ipasn', 'mmdb_lookup'], array_column($sources, 'module'));
        $this->assertSame(['object', 'object'], array_column($sources, 'kind'));
        $this->assertSame($row['pick']['fp'], $sources[0]['fp']);
        $this->assertSame([], ValueFindingsTool::sourcesOf($runs, '8.8.8.8', self::BY_TEMPLATE, 'f000000000000'));
    }

    public function testAllKeepsEveryRowAndNamesEachTemplatesPair(): void
    {
        $all = ValueFindingsTool::all($this->eightEights(), '8.8.8.8', self::BY_TEMPLATE,
            ['geolocation', 'network-ownership', 'resolution-timeline']);
        $this->assertSame(7, count($all['rows']));
        $this->assertSame(['time_first', 'time_last'], $all['pairs']['passive-dns']);
        $this->assertSame(['first-seen', 'last-seen'], $all['pairs']['asn']);
        $this->assertArrayNotHasKey('whois', $all['pairs'], 'single dates are no pair');
        $this->assertSame(
            ['Geolocation', 'Network ownership', 'Resolution timeline', 'Registration'],
            array_column($all['topics'], 'label')
        );
        $this->assertSame($this->build($this->eightEights()), ValueFindingsTool::cap($all));
    }

    public function testAnObjectsOwnSeenDatesAreItsSpanWhenNoFieldPairs(): void
    {
        $runs = [$this->answer('feed', [
            ['name' => 'domain-ip', 'first_seen' => '2024-01-02T00:00:00Z',
                'last_seen' => '2024-03-04T00:00:00Z', 'attributes' => [
                    $this->attr('domain', 'domain', 'seen.example'),
                ]],
        ], [
            ['type' => 'domain', 'value' => 'loose.example', 'correlates' => true,
                'first_seen' => '2025-05-05T00:00:00Z'],
        ])];
        $all = ValueFindingsTool::all($runs, '8.8.8.8', self::BY_TEMPLATE);
        $byKey = array_column(array_map(function ($row) {
            return $row + ['k' => $row['key']['value']];
        }, $all['rows']), null, 'k');
        $this->assertSame(strtotime('2024-01-02T00:00:00Z'), $byKey['seen.example']['first']);
        $this->assertSame(strtotime('2024-03-04T00:00:00Z'), $byKey['seen.example']['last']);
        $this->assertSame(['first_seen', 'last_seen'], $all['pairs']['domain-ip']);
        $this->assertSame(strtotime('2025-05-05T00:00:00Z'), $byKey['loose.example']['first']);
        $this->assertArrayNotHasKey('last', $byKey['loose.example']);
    }

    public function testRowIdsAreStableAcrossBuilds(): void
    {
        $a = array_column($this->build($this->eightEights())['rows'], 'id');
        $b = array_column($this->build(array_reverse($this->eightEights()))['rows'], 'id');
        sort($a);
        sort($b);
        $this->assertSame($a, $b);
        $this->assertCount(count(array_unique($a)), $a);
    }

    private function suggested(array $out)
    {
        $marks = [];
        foreach ($out['rows'] as $row) {
            if (isset($row['suggest'])) {
                $marks[] = $row['suggest'] . ' ' . $row['key']['value'];
            }
        }
        return $marks;
    }

    public function testSuggestMarksSmallFactTopicsAndLiveLookups(): void
    {
        $out = ValueFindingsTool::suggest($this->build($this->eightEights()),
            ['network-ownership', 'geolocation']);
        $this->assertSame(
            ['fact United States', 'fact 15169', 'now dns.google'],
            $this->suggested($out),
            'registration states no fact here; dated passive DNS is history, not now'
        );
    }

    public function testSuggestSkipsAFactTopicHoldingAList(): void
    {
        $runs = [$this->answer('ipasn', array_map(function ($asn) {
            return ['name' => 'asn', 'attributes' => [$this->attr('asn', 'AS', $asn)]];
        }, ['1', '2', '3', '4']))];
        $out = ValueFindingsTool::suggest($this->build($runs), ['network-ownership']);
        $this->assertSame(4, $out['topics'][0]['total']);
        $this->assertSame([], $this->suggested($out));

        $runs[0]['objects'] = array_slice($runs[0]['objects'], 0, 3);
        $out = ValueFindingsTool::suggest($this->build($runs), ['network-ownership']);
        $this->assertSame(['fact 1', 'fact 2', 'fact 3'], $this->suggested($out));
    }
}
