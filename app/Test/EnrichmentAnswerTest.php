<?php
/**
 * enrichment.answer: how long a stored answer counts, by module, kind or
 * the general window, and where a set-aside answer points the reader.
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
require_once __DIR__ . '/../Model/ValueSignals/EnrichmentAnswer.php';
require_once __DIR__ . '/../Model/ValueRenderers/ValueRendererBase.php';
require_once __DIR__ . '/../Model/ValueRenderers/ReputationRenderer.php';
require_once __DIR__ . '/../Model/ValueRenderers/FileVerdictRenderer.php';
require_once __DIR__ . '/../Model/ValueRenderers/KnownGoodRenderer.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueSignalLoader.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueRendererTool.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueTrustTool.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueChangersTool.php';

use PHPUnit\Framework\TestCase;

class EnrichmentAnswerTest extends TestCase
{
    const NOW = 1768435200; // 2026-01-15

    const DAY = 86400;

    private $signal;

    protected function setUp(): void
    {
        $this->signal = new EnrichmentAnswer();
    }

    private function answer($module, $name, array $attributes, $daysAgo,
        $type = 'sha1'
    ) {
        $rows = array();
        foreach ($attributes as $relation => $value) {
            $rows[] = array('relation' => $relation, 'value' => $value);
        }
        return array(
            'state' => 'ok',
            'module' => $module,
            'type' => $type,
            'ran_at' => self::NOW - (int)round($daysAgo * self::DAY),
            'objects' => array(array('name' => $name, 'attributes' => $rows)),
        );
    }

    private function knownGood($daysAgo)
    {
        return $this->answer('hashlookup', 'hashlookup', array(
            'SHA-1' => '851DFFA6CD611DC70C9A0D5B487FF00BC3853F30',
            'FileName' => 'libc.so.6',
        ), $daysAgo);
    }

    private function reputation($daysAgo)
    {
        return $this->answer('abuseipdb', 'abuseipdb', array(
            'abuse-confidence-score' => '90',
        ), $daysAgo);
    }

    private function fileVerdict($daysAgo, $type = 'sha256')
    {
        return $this->answer('virustotal', 'virustotal-report', array(
            'detection-ratio' => '54/72',
        ), $daysAgo, $type);
    }

    private function context(array $runs)
    {
        $factors = array();
        $grades = array();
        foreach ($runs as $run) {
            $factors[$run['module']] = 1.0;
            $grades[$run['module']] = 'C';
        }
        return array(
            'value' => '851dffa6cd611dc70c9a0d5b487ff00bc3853f30',
            'now' => self::NOW,
            'as_of' => '2026-01-15',
            'enrichment' => array(
                'runs' => $runs,
                'trust' => array(
                    'grades' => $grades,
                    'factors' => $factors,
                    'in_force' => true,
                ),
            ),
        );
    }

    private function evaluate(array $runs, array $windows)
    {
        return $this->signal->evaluate($this->context($runs), array(
            'points' => array('per_verdict' => 12, 'cap' => 24,
                'per_agreeing' => 6, 'agreeing_cap' => 12),
            'config' => $windows,
        ));
    }

    public function testTheGeneralWindowAloneActsAsBefore()
    {
        $out = $this->evaluate(array($this->knownGood(10)),
            array('window_hours' => 168));
        $this->assertSame(array(), $out['rows']);
        $note = $out['not_counted'][0];
        $this->assertSame('expired', $note['kind']);
        $this->assertSame(
            'Asked 10 days ago, which is past this profile\'s 168-hour'
                . ' window, so it no longer counts.',
            $note['note']
        );
        $this->assertSame(
            array('section' => 'signals', 'item' => 'enrichment.answer'),
            $note['setting']
        );
    }

    public function testAKindWindowOutlastsTheGeneralOne()
    {
        $out = $this->evaluate(array($this->knownGood(10)), array(
            'window_hours' => 168,
            'known_good_window_hours' => 8760,
        ));
        $this->assertSame(array(), $out['not_counted']);
        $this->assertSame(-12, $out['rows'][0]['contribution']);
    }

    public function testAnExpiredKindWindowNamesTheKind()
    {
        $out = $this->evaluate(array($this->knownGood(400)), array(
            'window_hours' => 168,
            'known_good_window_hours' => 8760,
        ));
        $this->assertSame(
            'Asked 13 months ago, which is past the 8760-hour window this'
                . ' profile sets for known-good and known-bad answers, so'
                . ' it no longer counts.',
            $out['not_counted'][0]['note']
        );
    }

    public function testAModuleWindowWinsOverItsKind()
    {
        $out = $this->evaluate(array($this->knownGood(2)), array(
            'window_hours' => 168,
            'known_good_window_hours' => 8760,
            'window_hours_by_module' => array('hashlookup' => 24),
        ));
        $this->assertSame(array(), $out['rows']);
        $this->assertStringContainsString(
            'past the 24-hour window this profile sets for hashlookup',
            $out['not_counted'][0]['note']
        );
    }

    public function testAKindWithoutItsOwnWindowFollowsTheGeneralOne()
    {
        $windows = array(
            'window_hours' => 168,
            'known_good_window_hours' => 8760,
        );
        $out = $this->evaluate(array($this->reputation(10)), $windows);
        $this->assertSame(array(), $out['rows']);
        $this->assertStringContainsString('this profile\'s 168-hour window',
            $out['not_counted'][0]['note']);

        $out = $this->evaluate(array($this->reputation(10)),
            $windows + array('reputation_window_hours' => 720));
        $this->assertSame(12, $out['rows'][0]['contribution']);
    }

    public function testEachKindReadsItsOwnWindow()
    {
        $out = $this->evaluate(
            array($this->fileVerdict(20), $this->reputation(20)),
            array(
                'window_hours' => 168,
                'file_verdict_window_hours' => 720,
            )
        );
        $this->assertCount(1, $out['rows']);
        $this->assertSame('virustotal', $out['rows'][0]['module']);
        $this->assertSame('abuseipdb', $out['not_counted'][0]['module']);
    }

    public function testAScanOfAnAddressAgesAsReputation()
    {
        $windows = array(
            'window_hours' => 168,
            'file_verdict_window_hours' => 720,
            'reputation_window_hours' => 168,
        );
        $out = $this->evaluate(array($this->fileVerdict(10)), $windows);
        $this->assertSame(12, $out['rows'][0]['contribution']);

        $out = $this->evaluate(array($this->fileVerdict(10, 'ip-dst')),
            $windows);
        $this->assertSame(array(), $out['rows']);
        $this->assertSame(
            'Asked 10 days ago, which is past the 168-hour window this'
                . ' profile sets for reputation answers, which a scan of a'
                . ' host or URL ages as, so it no longer counts.',
            $out['not_counted'][0]['note']
        );
        // Still read by its detections: the widget shape is unchanged.
        $this->assertSame('file-verdict', $out['not_counted'][0]['shape']);
    }

    public function testKindOf()
    {
        $this->assertSame('reputation',
            EnrichmentAnswer::kindOf('file-verdict', 'domain'));
        $this->assertSame('file-verdict',
            EnrichmentAnswer::kindOf('file-verdict', 'sha256'));
        $this->assertSame('file-verdict',
            EnrichmentAnswer::kindOf('file-verdict', null));
        $this->assertSame('known-good',
            EnrichmentAnswer::kindOf('known-good', 'ip-dst'));
    }

    public function testTheExplainedRoutingIsTheOneApplied()
    {
        foreach ($this->signal->tuning_by_kind['kinds'] as $kind) {
            if (!isset($kind['also'])) {
                continue;
            }
            $this->assertSame($kind['id'], EnrichmentAnswer::kindOf(
                $kind['also']['renderer'],
                EnrichmentAnswer::NETWORK_TYPES[0]
            ));
        }
    }

    public function testZeroNeverStopsCounting()
    {
        $out = $this->evaluate(array($this->knownGood(1000)), array(
            'window_hours' => 168,
            'known_good_window_hours' => 0,
        ));
        $this->assertSame(-12, $out['rows'][0]['contribution']);
    }

    public function testAnUngradedModulePointsAtTheModuleGrades()
    {
        $context = $this->context(array($this->knownGood(1)));
        $context['enrichment']['trust']['factors'] = array();
        $out = $this->signal->evaluate($context, array(
            'config' => array('window_hours' => 168),
        ));
        $this->assertSame('ungraded', $out['not_counted'][0]['kind']);
        $this->assertSame(
            array('section' => 'reference', 'item' => 'module_trust'),
            $out['not_counted'][0]['setting']
        );
    }

    public function testTheTuningTableAndTheEngineAgreeOnEachKind()
    {
        $renderers = ValueRendererTool::renderers();
        foreach ($this->signal->tuning_by_kind['kinds'] as $kind) {
            if (!isset($kind['renderer'])) {
                $this->assertSame('window_hours', $kind['window']);
                continue;
            }
            $this->assertArrayHasKey($kind['renderer'], $renderers);
            $this->assertNotEmpty($renderers[$kind['renderer']]->vendors);
            $this->assertSame(
                EnrichmentAnswer::KIND_WINDOWS[$kind['renderer']],
                $kind['window']
            );
        }
    }

    public function testOnlyModulesAnsweringInAGradedShapeScore()
    {
        $all = ValueTrustTool::scoringModules();
        $this->assertSame(array('known-good'), $all['hashlookup']);
        $this->assertSame(array('file-verdict'), $all['urlhaus']);
        $this->assertSame(array('reputation'), $all['abuseipdb']);
        $this->assertSame(array('registration'), $all['rdap']);
        $this->assertArrayNotHasKey('circl_passivedns', $all);
        $this->assertArrayNotHasKey('mmdb_lookup', $all);

        $verdicts = ValueTrustTool::scoringModules('enrichment.answer');
        $this->assertArrayHasKey('virustotal', $verdicts);
        $this->assertArrayNotHasKey('rdap', $verdicts);
    }

    public function testGradingReadsWhatModulesDeclare()
    {
        $scoring = ValueTrustTool::scoringModules(null, array(
            'my_reputation' => array('objects' => array('reputation')),
            'abuseipdb' => array('objects' => array()),
            'virustotal' => array('objects' => array('whois',
                'virustotal-report')),
        ));
        $this->assertSame(array('reputation'), $scoring['my_reputation']);
        $this->assertArrayNotHasKey('abuseipdb', $scoring);
        $this->assertSame(array('file-verdict'), $scoring['virustotal']);
        $this->assertSame(array('registration'), $scoring['rdap']);
    }

    public function testShippedProfilesGradeOnlyModulesThatScore()
    {
        $scoring = ValueTrustTool::scoringModules();
        $files = glob(__DIR__ . '/../files/analyst-profiles/*.json');
        $this->assertNotEmpty($files);
        foreach ($files as $file) {
            $profile = json_decode(file_get_contents($file), true);
            $grades = $profile['parameters']['reference']['module_trust']
                ?? array();
            foreach (array_keys($grades) as $module) {
                $this->assertArrayHasKey($module, $scoring,
                    basename($file) . " grades $module, which never scores");
            }
        }
    }

    public function testOnlyAGradedVerdictModuleIsOfferedAsAgreement()
    {
        $tool = new ValueChangersTool(new stdClass());
        $grades = new ReflectionMethod($tool, 'gradesAModule');
        $grades->setAccessible(true);
        $with = function (array $factors) use ($tool, $grades) {
            return $grades->invoke($tool,
                array('enrichment' => array('trust' => array(
                    'factors' => $factors,
                ))));
        };
        $this->assertFalse($with(array('circl_passivedns' => 1.25)));
        $this->assertFalse($with(array('rdap' => 1.0)));
        $this->assertFalse($with(array('hashlookup' => 0.0)));
        $this->assertTrue($with(array(
            'circl_passivedns' => 1.25,
            'hashlookup' => 1.0,
        )));
    }

    public function testWindowsAreValidated()
    {
        $this->assertSame(array(), $this->signal->validateEntry(array(
            'config' => array(
                'window_hours' => 168,
                'known_good_window_hours' => 8760,
                'window_hours_by_module' => array(),
            ),
        )));
        $this->assertSame(array(), $this->signal->validateEntry(array(
            'config' => array(
                'window_hours_by_module' => array('abuseipdb' => 72),
            ),
        )));
        $this->assertCount(1, $this->signal->validateEntry(array(
            'config' => array('reputation_window_hours' => -1),
        )));
        $this->assertCount(1, $this->signal->validateEntry(array(
            'config' => array('window_hours_by_module' => array(72)),
        )));
        $this->assertCount(1, $this->signal->validateEntry(array(
            'config' => array(
                'window_hours_by_module' => array('abuseipdb' => '72'),
            ),
        )));
    }
}
