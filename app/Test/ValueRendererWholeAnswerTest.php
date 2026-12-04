<?php
/**
 * Widgets read a module's whole stored answer: counts take every row, the
 * full drawings list at most LIST_CAP of them, a merged answer names every
 * source once, and a reader of a few shapes can draw only those.
 */
if (!defined('APP')) {
    define('APP', __DIR__ . '/../');
}
if (!class_exists('App')) {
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
if (!class_exists('MispAttribute')) {
    class MispAttribute
    {
        const NON_CORRELATING_TYPES = ['comment', 'text'];
    }
}
require_once __DIR__ . '/../Model/ValueRenderers/ValueRendererBase.php';
foreach (glob(__DIR__ . '/../Model/ValueRenderers/*Renderer.php') as $rendererFile) {
    require_once $rendererFile;
}
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueSignalLoader.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueRendererTool.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueEnrichmentTool.php';

use PHPUnit\Framework\TestCase;

class ValueRendererWholeAnswerTest extends TestCase
{
    private function object($name, array $relations, $module = 'm1')
    {
        $attributes = [];
        foreach ($relations as $relation => $values) {
            foreach ((array)$values as $value) {
                $attributes[] = ['relation' => $relation, 'value' => $value];
            }
        }
        return ['name' => $name, 'attributes' => $attributes,
            'module' => $module, 'ran_at' => 1];
    }

    private function passiveDns($n)
    {
        $out = [];
        for ($i = 0; $i < $n; $i++) {
            $out[] = $this->object('passive-dns', [
                'rrname' => '8.8.8.8',
                'rrtype' => 'A',
                'rdata' => 'host' . $i . '.example',
                'time_first' => '2024-01-01',
                'time_last' => sprintf('2024-%02d-01', 1 + $i % 12),
            ], 'circl_passivedns');
        }
        return $out;
    }

    public function testResolutionCountsReadEveryRowPastTheListCap(): void
    {
        $rows = ValueRendererBase::LIST_CAP + 50;
        $data = (new ResolutionTimelineRenderer())
            ->prepare($this->passiveDns($rows), []);
        $this->assertSame($rows, $data['distinct']);
        $this->assertCount($rows, $data['resolutions']);
        $this->assertSame('2024-12-01', date('Y-m-d', $data['last']));
    }

    public function testIdenticalGeolocationsAreOneRowNamingEverySource(): void
    {
        $place = ['country' => 'United States', 'countrycode' => 'US',
            'latitude' => '38', 'longitude' => '-97'];
        $data = (new GeolocationRenderer())->prepare([
            $this->object('geolocation', $place + ['text' => 'db one'], 'mmdb_lookup'),
            $this->object('geolocation', $place + ['text' => 'db two'], 'mmdb_lookup'),
            $this->object('geolocation', $place, 'ipinfo'),
        ], []);
        $this->assertCount(1, $data['points']);
        $this->assertSame(['mmdb_lookup', 'ipinfo'], $data['points'][0]['sources']);
        $this->assertSame(['mmdb_lookup', 'ipinfo'], $data['places'][0]['sources']);
    }

    public function testDifferentPointsStayApart(): void
    {
        $data = (new GeolocationRenderer())->prepare([
            $this->object('geolocation', ['country' => 'US', 'latitude' => '38', 'longitude' => '-97']),
            $this->object('geolocation', ['country' => 'US', 'latitude' => '37.4', 'longitude' => '-122']),
        ], []);
        $this->assertCount(2, $data['points']);
    }

    public function testOwnershipHeadlinesOnlyAStructuredHolder(): void
    {
        $renderer = new NetworkOwnershipRenderer();
        $text = 'ASNOrganization: GOOGLE. db_source: GeoOpen-Country-ASN.';
        $data = $renderer->prepare([
            $this->object('asn', ['asn' => '15169', 'description' => $text], 'mmdb_lookup'),
            $this->object('asn', ['asn' => 'AS15169', 'subnet-announced' => ['8.8.8.0/24', '8.8.8.0/24']], 'ipasn'),
        ], []);
        $this->assertCount(1, $data['systems']);
        $system = $data['systems'][0];
        $this->assertNull($system['holder']);
        $this->assertSame($text, $system['note']);
        $this->assertSame(['8.8.8.0/24'], $system['prefixes']);
        $this->assertSame(['mmdb_lookup', 'ipasn'], $system['sources']);

        $named = $renderer->prepare([$this->object('asn', [
            'asn' => '64500', 'organization' => 'Example Networks',
            'description' => 'EXAMPLE-NET',
        ])], []);
        $this->assertSame('Example Networks', $named['headline']['holder']);
        $this->assertSame('EXAMPLE-NET', $named['headline']['note']);
    }

    public function testAReaderOfAFewShapesDrawsOnlyThose(): void
    {
        $run = [
            'module' => 'circl_passivedns',
            'state' => 'ok',
            'objects' => array_merge(
                $this->passiveDns(3),
                [$this->object('asn', ['asn' => 'AS15169'])]
            ),
            'attributes' => [],
        ];
        $this->assertSame(
            ['network-ownership', 'resolution-timeline'],
            array_values(array_intersect(
                ['network-ownership', 'resolution-timeline'],
                array_keys(ValueRendererTool::drawFor([$run]))
            ))
        );
        $this->assertSame(
            ['network-ownership'],
            array_keys(ValueRendererTool::drawFor([$run], [], ['network-ownership']))
        );
        $this->assertSame([], ValueRendererTool::drawFor([$run], [], ['reputation']));
    }

    public function testAFailedStoredAnswerReadsAsFailed(): void
    {
        $this->assertSame('vp-e-dot-ok', ValueEnrichmentTool::storedLook('ok')['dot']);
        foreach (['error', 'refused', 'unreachable'] as $state) {
            $look = ValueEnrichmentTool::storedLook($state);
            $this->assertSame('vp-e-dot-err', $look['dot'], $state);
            $this->assertSame('is-warn', $look['cls'], $state);
        }
        $this->assertSame('vp-e-dot-timeout', ValueEnrichmentTool::storedLook('timeout')['dot']);
        $this->assertSame('vp-e-dot-none', ValueEnrichmentTool::storedLook('silent')['dot']);
        $this->assertSame('unknown', ValueEnrichmentTool::storedLook('nonsense')['label']);
    }
}
