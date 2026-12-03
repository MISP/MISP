<?php
/**
 * The Enrichment tab's readout: what answered and failed, whether the
 * sources agree, the shape of the resolutions and the plain readings,
 * built from answers run through the real findings, renderer and timeline
 * tools.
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
require_once __DIR__ . '/../Model/ValueRenderers/ValueRendererBase.php';
foreach (glob(__DIR__ . '/../Model/ValueRenderers/*Renderer.php') as $rendererFile) {
    require_once $rendererFile;
}
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueSignalLoader.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueRendererTool.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueEnrichmentTool.php';
require_once __DIR__ . '/../Lib/Tools/AnalystGraphDocumentTool.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueNewEventTool.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueFindingsTool.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueEnrichmentTimelineTool.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueEnrichmentReadoutTool.php';

use PHPUnit\Framework\TestCase;

class ValueEnrichmentReadoutToolTest extends TestCase
{
    const VALUE = '192.0.2.7';

    const ASKED = 1764547200; // 2025-12-01

    const DAY = 86400;

    private function object($name, array $relations)
    {
        $attributes = [];
        foreach ($relations as $relation => $values) {
            foreach ((array)$values as $value) {
                $attributes[] = ['relation' => $relation, 'type' => 'text',
                    'value' => $value, 'correlates' => true];
            }
        }
        return ['name' => $name, 'attributes' => $attributes];
    }

    private function asn($asn, $holder = null)
    {
        return $this->object('asn', array_filter([
            'asn' => $asn,
            'organization' => $holder,
        ]));
    }

    private function place($code, $country, $city = null)
    {
        return $this->object('geolocation', array_filter([
            'countrycode' => $code,
            'country' => $country,
            'city' => $city,
        ]));
    }

    private function pdns($name, $type, $first, $last)
    {
        return ['name' => 'passive-dns', 'attributes' => [
            ['relation' => 'rrname', 'type' => 'text', 'value' => $name,
                'correlates' => true],
            ['relation' => 'rdata', 'type' => 'text', 'value' => self::VALUE,
                'correlates' => true],
            ['relation' => 'rrtype', 'type' => 'text', 'value' => $type,
                'correlates' => false],
            ['relation' => 'time_first', 'type' => 'datetime',
                'value' => gmdate('c', $first), 'correlates' => false],
            ['relation' => 'time_last', 'type' => 'datetime',
                'value' => gmdate('c', $last), 'correlates' => false],
        ]];
    }

    private function answer($module, array $objects, $state = 'ok',
        $message = null, $at = self::ASKED
    ) {
        return ['module' => $module, 'type' => 'ip-dst', 'state' => $state,
            'ran_at' => $at, 'objects' => $objects, 'attributes' => [],
            'elements' => [], 'message' => $message];
    }

    private function catalogue(array $runs, array $never = [])
    {
        $rows = [];
        foreach ($runs as $run) {
            $rows[] = ['name' => $run['module'], 'stored' => [
                'state' => $run['state'],
                'age' => self::ASKED + 3600 - $run['ran_at'],
                'held' => true,
                'type' => 'ip-dst',
            ]];
        }
        foreach ($never as $name) {
            $rows[] = ['name' => $name, 'stored' => null];
        }
        return $rows;
    }

    private function build(array $runs, array $options = [])
    {
        $options += ['never' => [], 'ranked' => [], 'suffixes' => null,
            'counted' => null];
        $all = ValueFindingsTool::all(
            $runs,
            self::VALUE,
            ValueRendererTool::byTemplate(),
            ['network-ownership', 'geolocation', 'resolution-timeline',
                'registration', 'reputation']
        );
        $ok = array_values(array_filter($runs, function ($run) {
            return $run['state'] === 'ok';
        }));
        $shapes = [];
        $drawn = ValueRendererTool::drawFor($ok);
        foreach ($all['topics'] as $topic) {
            if (isset($drawn[$topic['name']])) {
                $shapes[] = $drawn[$topic['name']]
                    + ['topic' => $topic['id']];
            }
        }
        return ValueEnrichmentReadoutTool::build([
            'modules' => $this->catalogue($runs, $options['never']),
            'runs' => $runs,
            'shapes' => $shapes,
            'agreement' => ValueRendererTool::agreementFor($shapes),
            'ranked' => $options['ranked'],
            'known' => array_keys(ValueRendererTool::renderers()),
            'all' => $all,
            'timeline' => ValueEnrichmentTimelineTool::build(
                $all,
                $runs,
                null,
                self::ASKED + 3600
            ),
            'counted' => $options['counted'],
            'suffixes' => $options['suffixes'],
            'now' => self::ASKED + 3600,
        ]);
    }

    public function testHeadNamesFailuresWithTheModulesOwnMessage()
    {
        $long = str_repeat('é', 100) . ' refused';
        $out = $this->build([
            $this->answer('ipasn', [$this->asn('AS64500')]),
            $this->answer('quiet', [], 'silent'),
            $this->answer('abuse', [], 'error', '401 Authentication failed'),
            $this->answer('slow', [], 'timeout', $long),
        ], ['never' => ['shodan']]);
        $head = $out['head'];
        $this->assertSame(5, $head['listed']);
        $this->assertSame(1, $head['never']);
        $this->assertSame(['ipasn'], array_column($head['answered'], 'module'));
        $this->assertSame(['quiet'], array_column($head['silent'], 'module'));
        $this->assertSame(['abuse', 'slow'], array_column($head['failed'], 'module'));
        $this->assertSame('module error', $head['failed'][0]['word']);
        $this->assertSame('401 Authentication failed', $head['failed'][0]['message']);
        $this->assertSame('timed out', $head['failed'][1]['word']);
        $cut = $head['failed'][1]['message'];
        $this->assertSame(1, preg_match('//u', $cut), 'valid UTF-8');
        $this->assertSame(
            ValueEnrichmentReadoutTool::MESSAGE_CUT,
            preg_match_all('/./us', $cut)
        );
        $this->assertStringEndsWith('…', $cut);
    }

    public function testUnansweredIsWhatTheProfileRankedAndNothingDrew()
    {
        $out = $this->build(
            [$this->answer('ipasn', [$this->asn('AS64500')])],
            ['ranked' => ['reputation', 'network-ownership', 'no-such-shape']]
        );
        $this->assertSame(
            [['shape' => 'reputation', 'label' => 'Reputation']],
            $out['head']['unanswered']
        );
        $quiet = $this->build([$this->answer('ipasn', [$this->asn('AS64500')])]);
        $this->assertSame([], $quiet['head']['unanswered']);
    }

    public function testSourcesThatNameOneNetworkAgree()
    {
        $out = $this->build([
            $this->answer('ipasn', [$this->asn('AS64500', 'EXAMPLE')]),
            $this->answer('mmdb', [$this->asn('64500')]),
        ]);
        $network = $out['agreement']['network-ownership'];
        $this->assertSame('agree', $network['state']);
        $this->assertCount(1, $network['values']);
        $this->assertSame(['ipasn', 'mmdb'], $network['values'][0]['modules']);
        $this->assertSame('AS64500 (EXAMPLE)', $network['values'][0]['label']);
        $this->assertSame(
            'Announced by AS64500 (EXAMPLE).',
            $out['readings'][0]['text']
        );
    }

    public function testSourcesThatDisagreeAreShownSideBySide()
    {
        $out = $this->build([
            $this->answer('ipasn', [$this->asn('AS64500')]),
            $this->answer('mmdb', [$this->asn('AS64501')]),
        ]);
        $network = $out['agreement']['network-ownership'];
        $this->assertSame('split', $network['state']);
        $this->assertSame(['AS64500', 'AS64501'], array_column($network['values'], 'value'));
        $this->assertStringContainsString(
            'different networks: AS64500 (ipasn), AS64501 (mmdb)',
            $out['readings'][0]['text']
        );
    }

    public function testCountryAgreementIgnoresTheCity()
    {
        $out = $this->build([
            $this->answer('geo1', [$this->place('US', 'United States', 'Mountain View')]),
            $this->answer('geo2', [$this->place('us', 'United States', 'Ashburn')]),
        ]);
        $country = $out['agreement']['geolocation'];
        $this->assertSame('agree', $country['state']);
        $this->assertSame('US', $country['values'][0]['value']);
        $this->assertSame('Located in United States (US).', $out['readings'][0]['text']);
    }

    public function testOneSourceIsSingle()
    {
        $out = $this->build([$this->answer('ipasn', [$this->asn('AS64500')])]);
        $this->assertSame('single', $out['agreement']['network-ownership']['state']);
        $this->assertArrayNotHasKey('geolocation', $out['agreement']);
    }

    public function testAReputationSourceWithNoOpinionNeitherAgreesNorDisagrees()
    {
        $renderer = new ReputationRenderer();
        $agreement = $renderer->agreement(['verdicts' => [
            ['reading' => ReputationRenderer::TOWARD_THREAT, 'module' => 'a'],
            ['reading' => null, 'module' => 'b'],
        ]]);
        $this->assertSame('single', $agreement['state']);
        $split = $renderer->agreement(['verdicts' => [
            ['reading' => ReputationRenderer::TOWARD_THREAT, 'module' => 'a'],
            ['reading' => ReputationRenderer::TOWARD_BENIGN, 'module' => 'b'],
        ]]);
        $this->assertSame('split', $split['state']);
        $this->assertNull($renderer->agreement(['verdicts' => [
            ['reading' => null, 'module' => 'b'],
        ]]));
    }

    public function testRegistrationAgreesOnTheDay()
    {
        $renderer = new RegistrationRenderer();
        $day = gmmktime(0, 0, 0, 1, 2, 2024);
        $agree = $renderer->agreement(['records' => [
            ['created' => $day + 3600, 'module' => 'rdap'],
            ['created' => $day + 7200, 'module' => 'whois'],
        ]]);
        $this->assertSame('agree', $agree['state']);
        $this->assertSame('2024-01-02', $agree['values'][0]['label']);
        $split = $renderer->agreement(['records' => [
            ['created' => $day, 'module' => 'rdap'],
            ['created' => $day + 40 * self::DAY, 'module' => 'whois'],
        ]]);
        $this->assertSame('split', $split['state']);
    }

    public function testListShapesNameNoFact()
    {
        $this->assertNull((new ResolutionTimelineRenderer())->agreement([]));
        $this->assertNull((new CertificateSetRenderer())->agreement([]));
    }

    private function resolutions(array $names, $type = 'A', $last = null)
    {
        $last = $last ?? self::ASKED - self::DAY;
        $out = [];
        foreach ($names as $name) {
            $out[] = $this->pdns($name, $type, $last - 30 * self::DAY, $last);
        }
        return $out;
    }

    public function testShapeNamesTheTopDomainAgainstEveryRecordOfItsType()
    {
        $names = [];
        for ($i = 0; $i < 6; $i++) {
            $names[] = "h$i.pool.example.org";
        }
        for ($i = 0; $i < 14; $i++) {
            $names[] = "site$i.example$i.net";
        }
        $objects = $this->resolutions($names);
        $objects = array_merge($objects, $this->resolutions(['zone.example.com'], 'NS'));
        $shape = $this->build([$this->answer('pdns', $objects)])['shape'];
        $this->assertSame(21, $shape['records']);
        $this->assertSame(
            ['record' => 'A', 'n' => 20],
            $shape['types'][0]
        );
        $this->assertSame(
            ['domain' => 'example.org', 'n' => 6, 'of' => 20, 'record' => 'A'],
            $shape['top']
        );
        $this->assertTrue($shape['approx']);
        $this->assertStringContainsString(
            '6 of the 20 A records under example.org',
            $shape['line']
        );
    }

    public function testShapeNamesNoDomainBelowAQuarterOrFiveNames()
    {
        $names = ['a.one.org', 'b.one.org', 'c.one.org', 'd.one.org'];
        $shape = $this->build([$this->answer('pdns', $this->resolutions($names))])['shape'];
        $this->assertNull($shape['top'], 'four names are not enough');

        $names = [];
        for ($i = 0; $i < 5; $i++) {
            $names[] = "h$i.big.org";
        }
        for ($i = 0; $i < 16; $i++) {
            $names[] = "x.other$i.org";
        }
        $shape = $this->build([$this->answer('pdns', $this->resolutions($names))])['shape'];
        $this->assertNull($shape['top'], '5 of 21 is under a quarter');
    }

    public function testSuffixListReadsMultiLabelSuffixes()
    {
        $suffixes = ['uk' => true, 'co.uk' => true, 'org' => true,
            'eu.org' => true];
        $this->assertSame('example.co.uk',
            ValueEnrichmentReadoutTool::registrable('a.b.example.co.uk', $suffixes));
        $this->assertSame('x.eu.org',
            ValueEnrichmentReadoutTool::registrable('www.x.eu.org.', $suffixes));
        $this->assertNull(ValueEnrichmentReadoutTool::registrable('co.uk', $suffixes));
        $this->assertSame('co.uk',
            ValueEnrichmentReadoutTool::registrable('a.b.example.co.uk', null));
        $this->assertSame('example.zz',
            ValueEnrichmentReadoutTool::registrable('a.example.zz', $suffixes));

        $names = [];
        for ($i = 0; $i < 6; $i++) {
            $names[] = "h$i.shop.co.uk";
        }
        $shape = $this->build(
            [$this->answer('pdns', $this->resolutions($names))],
            ['suffixes' => $suffixes]
        )['shape'];
        $this->assertSame('shop.co.uk', $shape['top']['domain']);
        $this->assertArrayNotHasKey('approx', $shape);
        $this->assertStringNotContainsString('approximate', $shape['line']);
    }

    public function testReverseNamesAndArpaStayOutOfTheDomains()
    {
        $objects = array_merge(
            $this->resolutions(['dns.example.net'], 'PTR'),
            $this->resolutions(['7.2.0.192.in-addr.arpa'], 'PTR')
        );
        $out = $this->build([$this->answer('rdns', $objects)]);
        $this->assertSame(0, $out['shape']['domains']);
        $this->assertSame(['dns.example.net'], $out['shape']['reverse']);
        $names = $this->readingFor($out, 'shape:resolution-timeline');
        $this->assertStringContainsString('reverse name dns.example.net', $names);
    }

    public function testIsHostName()
    {
        $this->assertTrue(ValueEnrichmentReadoutTool::isHostName('a.example.org'));
        $this->assertTrue(ValueEnrichmentReadoutTool::isHostName('_dmarc.example.org.'));
        $this->assertFalse(ValueEnrichmentReadoutTool::isHostName('192.0.2.7'));
        $this->assertFalse(ValueEnrichmentReadoutTool::isHostName('v=spf1 include:x'));
        $this->assertFalse(ValueEnrichmentReadoutTool::isHostName('localhost'));
    }

    private function readingFor(array $out, $topic)
    {
        foreach ($out['readings'] as $reading) {
            if ($reading['topic'] === $topic) {
                return $reading['text'];
            }
        }
        return null;
    }

    public function testNamesSayHowLongTheyWereQuietAsTheTimelineDoes()
    {
        $last = self::ASKED - (int)(22.6 * self::DAY);
        $names = [];
        for ($i = 0; $i < 6; $i++) {
            $names[] = "h$i.nios.example";
        }
        $out = $this->build([$this->answer('pdns', $this->resolutions($names, 'A', $last))]);
        $this->assertStringContainsString(
            'the last was seen 23 days before it was asked',
            $this->readingFor($out, 'shape:resolution-timeline')
        );

        $out = $this->build([$this->answer('pdns',
            $this->resolutions($names, 'A', self::ASKED - 8 * self::DAY))]);
        $this->assertStringContainsString(
            'the last was seen 8 days before it was asked',
            $this->readingFor($out, 'shape:resolution-timeline')
        );

        $out = $this->build([$this->answer('pdns',
            $this->resolutions($names, 'A', self::ASKED - 3600))]);
        $this->assertStringContainsString(
            '6 still current when asked',
            $this->readingFor($out, 'shape:resolution-timeline')
        );
    }

    public function testReadingsFollowTheTopicsAndStopAtThree()
    {
        $out = $this->build([
            $this->answer('pdns', $this->resolutions(['a.example.org'])),
            $this->answer('ipasn', [$this->asn('AS64500')]),
            $this->answer('geo', [$this->place('LU', 'Luxembourg')]),
            $this->answer('rdap', [$this->object('whois', [
                'creation-date' => '2020-05-01',
                'registrar' => 'Example Registrar',
            ])]),
            $this->answer('rep', [$this->object('greynoise-ip', [
                'classification' => 'malicious',
            ])]),
        ]);
        $this->assertCount(ValueEnrichmentReadoutTool::READINGS_MAX, $out['readings']);
        $this->assertSame(
            ['shape:network-ownership', 'shape:resolution-timeline',
                'shape:registration'],
            array_column($out['readings'], 'topic')
        );
        $this->assertSame(
            'Announced by AS64500, located in Luxembourg (LU).',
            $out['readings'][0]['text']
        );
        $this->assertSame(['ipasn', 'geo'], $out['readings'][0]['sources']);
        $this->assertSame('Registered 2020-05-01.', $out['readings'][2]['text']);
        $this->assertSame(
            [['network-ownership', 'geolocation'], ['resolution-timeline'],
                ['registration']],
            array_column($out['readings'], 'shapes')
        );
    }

    public function testShapePartsMarkWhatTheReadingSays()
    {
        $names = [];
        for ($i = 0; $i < 6; $i++) {
            $names[] = "h$i.pool.example.org";
        }
        $objects = array_merge(
            $this->resolutions($names),
            $this->resolutions(['zone.example.com'], 'NS')
        );
        $shape = $this->build([$this->answer('pdns', $objects)])['shape'];
        $this->assertSame(
            ['count' => true, 'types' => false, 'top' => true,
                'approx' => false],
            array_column($shape['parts'], 'said', 'kind')
        );
        $this->assertSame(
            $shape['line'],
            implode('; ', array_column($shape['parts'], 'text'))
        );

        // A reading naming only a reverse name does not count the records.
        $shape = $this->build([$this->answer('rdns',
            $this->resolutions(['dns.example.net'], 'PTR'))])['shape'];
        $this->assertSame(
            ['count' => false],
            array_column($shape['parts'], 'said', 'kind')
        );
    }

    public function testNothingAnsweredReadsNothing()
    {
        $out = $this->build([
            $this->answer('abuse', [], 'error', 'refused'),
        ]);
        $this->assertSame([], $out['readings']);
        $this->assertSame([], $out['agreement']);
        $this->assertNull($out['shape']);
        $this->assertCount(1, $out['head']['failed']);
    }

    public function testCountedPassesThrough()
    {
        $lines = [['signal' => 'enrichment.answer', 'title' => 'a · malicious',
            'note' => 'graded B', 'state' => 'counted']];
        $out = $this->build([$this->answer('ipasn', [$this->asn('AS64500')])],
            ['counted' => $lines]);
        $this->assertSame($lines, $out['counted']);
        $this->assertNull($this->build([])['counted']);
    }
}
