<?php
/**
 * How each held enrichment answer counted, module by module.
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
require_once __DIR__ . '/../Model/ValueSignals/ValueSignalBase.php';
require_once __DIR__ . '/../Model/ValueRenderers/ValueRendererBase.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueSignalLoader.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueRendererTool.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueTrustTool.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueVerdictTool.php';
require_once __DIR__ . '/../Lib/Tools/AnalystProfile/AnalystProfileFormTool.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueEnrichmentBreakdownTool.php';

use PHPUnit\Framework\TestCase;

class ValueEnrichmentBreakdownToolTest extends TestCase
{
    const NOW = 1768435200; // 2026-01-15

    const DAY = 86400;

    private function input()
    {
        $hashlookup = array(
            'state' => 'ok',
            'module' => 'hashlookup',
            'type' => 'sha1',
            'ran_at' => self::NOW - 18 * self::DAY,
            'objects' => array(array('name' => 'hashlookup', 'attributes' => array(
                array('relation' => 'SHA-1', 'value' => '851DFFA6CD611DC70C9A0D5B487FF00BC3853F30'),
                array('relation' => 'KnownMalicious', 'value' => 'threatview.io'),
            ))),
        );
        $stored = function ($module, $type, $state, $message = null) {
            return array('module' => $module, 'type' => $type, 'state' => $state,
                'last_run' => self::NOW - 18 * self::DAY, 'message' => $message);
        };
        return array(
            'verdict' => array(
                'lean' => 'threat',
                'ledger' => array(array('signals' => array(
                    array('id' => 'enrichment.answer', 'module' => 'hashlookup', 'contribution' => 8),
                    array('id' => 'reporting.independent_orgs', 'contribution' => 7),
                ))),
                'lean_ledger' => array(
                    array('id' => 'enrichment.answer', 'module' => 'hashlookup', 'contribution' => 15),
                ),
                'not_counted' => array(),
            ),
            'context' => array(
                'value' => '851dffa6cd611dc70c9a0d5b487ff00bc3853f30',
                'now' => self::NOW,
                'occurrences' => array('oldest' => self::NOW - 400 * self::DAY),
                'enrichment' => array(
                    'runs' => array($hashlookup),
                    'trust' => array(
                        'grades' => array('hashlookup' => 'A'),
                        'factors' => array('hashlookup' => 1.25),
                        'in_force' => true,
                    ),
                ),
            ),
            'stored' => array(
                $stored('hashlookup', 'sha1', 'ok'),
                $stored('circl_passivedns', 'sha1', 'ok'),
                $stored('whois', 'sha1', 'error', 'no whois service'),
                $stored('abuseipdb', 'ip-dst', 'error', 'API key rejected (401). Check the key.'),
            ),
            'profile' => array('parameters' => array(
                'reference' => array('module_trust' => array('hashlookup' => 'A', 'virustotal' => 'B')),
                'signals' => array(array(
                    'id' => 'enrichment.answer',
                    'config' => array('window_hours' => 168, 'known_good_window_hours' => 8760),
                )),
            )),
            'eligible' => array('hashlookup', 'virustotal'),
            'now' => self::NOW,
        );
    }

    public function testEachModuleSaysWhatItMoved()
    {
        $out = ValueEnrichmentBreakdownTool::build($this->input());
        $first = $out['rows'][0];
        $this->assertSame('hashlookup', $first['module']);
        $this->assertSame('known bad', $first['said']);
        $this->assertSame('Known good or bad', $first['kind']);
        $this->assertSame('A', $first['grade']);
        $this->assertStringStartsWith('counts until', $first['window']);
        $this->assertSame(
            array(array('lean', 15, 'threat'), array('strength', 8, null)),
            array_map(function ($part) {
                return array($part['axis'], $part['points'], $part['argues']);
            }, $first['parts'])
        );
        $this->assertSame(array('lean' => 15, 'strength' => 8, 'argues' => 'threat'), $out['totals']);
        $this->assertSame(1, $out['counted']);
        $this->assertSame(2, $out['answered']);
        $this->assertSame(4, $out['asked']);
    }

    public function testAnswersThatCannotScoreAreSummedUp()
    {
        $out = ValueEnrichmentBreakdownTool::build($this->input());
        $this->assertSame(array('circl_passivedns'), $out['context_only']);
        $this->assertSame('whois', $out['failed'][0]['module']);
        $last = end($out['rows']);
        $this->assertSame('abuseipdb', $last['module']);
        $this->assertSame('Reputation', $last['kind']);
        $this->assertSame('API key rejected (401).', $last['said']);
        $this->assertStringContainsString('does not grade it', $last['reasons'][0]);
    }

    public function testAGradedModuleNobodyAskedIsNamed()
    {
        $out = ValueEnrichmentBreakdownTool::build($this->input());
        $this->assertSame(array(array('module' => 'virustotal', 'grade' => 'B')), $out['idle']);
    }

    public function testTheButtonCountsFromTheVerdictAlone()
    {
        $this->assertSame(1, ValueEnrichmentBreakdownTool::countedIn($this->input()['verdict']));
    }
}
