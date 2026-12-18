<?php
/**
 * An empty strip slot asks the modules the profile selects that answer in
 * its shape; the page shows the panel when a ranked slot has one to ask.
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
require_once __DIR__ . '/TranslationStubs.php';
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

class ValueRendererSlotAskTest extends TestCase
{
    const ANSWERING = [
        'geolocation' => ['ipinfo', 'mmdb_lookup'],
        'network-ownership' => ['ipasn', 'mmdb_lookup'],
        'reputation' => ['greynoise'],
        'custom-shape' => [],
    ];

    private function slot($shape, $widget = null)
    {
        return ['shape' => $shape, 'widget' => $widget];
    }

    private function selected(array $names, $type = 'ip-src')
    {
        $out = [];
        foreach ($names as $name) {
            $out[] = ['name' => $name, 'type' => $type];
        }
        return $out;
    }

    private function asks(array $slots, array $selected, array $stored = [],
        array $busy = [], $canRun = true
    ) {
        $out = ValueRendererTool::slotAsks($slots, $selected, $stored, $busy,
            $canRun, self::ANSWERING);
        return array_column($out, null, 'shape');
    }

    public function testEveryShapeSomethingProducesNamesItsModules(): void
    {
        $answering = ValueRendererTool::answering();
        foreach (ValueRendererTool::renderers() as $id => $renderer) {
            if ($renderer->producer !== ValueRendererBase::PRODUCER_TODAY) {
                continue;
            }
            $this->assertNotEmpty($answering[$id], $id);
        }
        $this->assertContains('mmdb_lookup', $answering['geolocation']);
        $this->assertContains('ipasn', $answering['network-ownership']);
        $this->assertContains('circl_passivedns',
            $answering['resolution-timeline']);
    }

    public function testADeclaringModuleIsPlacedByItsObjects(): void
    {
        $answering = ValueRendererTool::answering([
            'mmdb_lookup' => ['objects' => ['asn']],
            'my_geo' => ['objects' => ['geolocation', 'no-such-template']],
            'shodan' => ['objects' => ['x509'], 'objects_dynamic' => true],
        ]);
        $this->assertNotContains('mmdb_lookup', $answering['geolocation']);
        $this->assertContains('mmdb_lookup', $answering['network-ownership']);
        $this->assertContains('my_geo', $answering['geolocation']);
        $this->assertContains('shodan', $answering['certificate-set']);
        $this->assertContains('shodan', $answering['port-service-set']);
        $this->assertContains('geoip_city', $answering['geolocation']);
    }

    public function testAnyDeclaredWhoisCanFillRegistration(): void
    {
        $answering = ValueRendererTool::answering([
            'virustotal' => ['objects' => ['whois']],
        ]);
        $this->assertContains('virustotal', $answering['registration']);
    }

    public function testAnEmptyDeclarationTakesTheModuleOutOfEveryShape(): void
    {
        $answering = ValueRendererTool::answering([
            'ipinfo' => ['objects' => []],
        ]);
        foreach ($answering as $modules) {
            $this->assertNotContains('ipinfo', $modules);
        }
    }

    public function testASelectedUnaskedModuleIsAskedWithItsType(): void
    {
        $slots = $this->asks(
            [$this->slot('geolocation'), $this->slot('network-ownership')],
            $this->selected(['mmdb_lookup', 'ipasn'])
        );
        $this->assertSame(
            [['module' => 'mmdb_lookup', 'type' => 'ip-src']],
            $slots['geolocation']['ask']
        );
        $this->assertSame(['mmdb_lookup', 'ipasn'],
            array_column($slots['network-ownership']['ask'], 'module'));
        $this->assertFalse($slots['geolocation']['unticked']);
    }

    public function testAModuleAlreadyAskedIsNamedRatherThanOffered(): void
    {
        $slots = $this->asks([$this->slot('geolocation')],
            $this->selected(['mmdb_lookup']),
            ['mmdb_lookup' => true, 'ipinfo' => true]);
        $this->assertSame([], $slots['geolocation']['ask']);
        $this->assertSame(['ipinfo', 'mmdb_lookup'],
            $slots['geolocation']['asked']);
    }

    public function testAModuleBeingAskedIsNeitherOfferedNorNamed(): void
    {
        $slots = $this->asks([$this->slot('geolocation')],
            $this->selected(['mmdb_lookup']), [], ['mmdb_lookup' => true]);
        $this->assertSame([], $slots['geolocation']['ask']);
        $this->assertSame([], $slots['geolocation']['asked']);
        $this->assertFalse($slots['geolocation']['unticked']);
    }

    public function testAShapeNoSelectedModuleAnswersSaysSo(): void
    {
        $slots = $this->asks(
            [$this->slot('reputation'), $this->slot('custom-shape')],
            $this->selected(['mmdb_lookup'])
        );
        $this->assertSame([], $slots['reputation']['ask']);
        $this->assertTrue($slots['reputation']['unticked']);
        // Nothing known to answer it: no claim about the profile either.
        $this->assertFalse($slots['custom-shape']['unticked']);
    }

    public function testAReaderWhoMayNotRunIsOfferedNothing(): void
    {
        $slots = $this->asks(
            [$this->slot('geolocation'), $this->slot('reputation')],
            $this->selected(['mmdb_lookup']), [], [], false
        );
        $this->assertSame([], $slots['geolocation']['ask']);
        $this->assertFalse($slots['reputation']['unticked']);
    }

    public function testADrawnSlotIsLeftAlone(): void
    {
        $slots = $this->asks([$this->slot('geolocation', ['data' => []])],
            $this->selected(['ipinfo']));
        $this->assertSame([], $slots['geolocation']['ask']);
        $this->assertSame([], $slots['geolocation']['asked']);
        $this->assertFalse($slots['geolocation']['unticked']);
    }

    private function plan(array $autoRun, array $shapes)
    {
        return ValueEnrichmentTool::planFor(['enrichment' => [
            'auto_run' => $autoRun,
            'shapes' => $shapes,
        ]]);
    }

    public function testARankedSlotATickedModuleAnswersIsAskable(): void
    {
        $plan = $this->plan(['ip-src' => ['mmdb_lookup' => 'ticked']],
            ['geolocation']);
        $this->assertTrue(ValueRendererTool::ranksAskable($plan, ['ip-src']));
        $this->assertFalse(ValueRendererTool::ranksAskable($plan, ['domain']));
    }

    public function testNeverAndUnrankedShapesAreNotAskable(): void
    {
        $never = $this->plan(['ip-src' => ['mmdb_lookup' => 'never']],
            ['geolocation']);
        $this->assertFalse(ValueRendererTool::ranksAskable($never, ['ip-src']));

        $unranked = $this->plan(['ip-src' => ['mmdb_lookup' => 'ticked']], []);
        $this->assertFalse(
            ValueRendererTool::ranksAskable($unranked, ['ip-src']));

        $elsewhere = $this->plan(['ip-src' => ['mmdb_lookup' => 'auto']],
            ['reputation']);
        $this->assertFalse(
            ValueRendererTool::ranksAskable($elsewhere, ['ip-src']));
    }
}
