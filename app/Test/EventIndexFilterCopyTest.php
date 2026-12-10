<?php
if (!function_exists('__')) {
    eval('function __($s, ...$args) { return $args ? vsprintf($s, $args) : $s; }');
}
require_once __DIR__ . '/../Lib/Tools/IndexFilterState.php';
require_once __DIR__ . '/../Lib/Tools/PullRules.php';
require_once __DIR__ . '/../Lib/Tools/EventIndexFilterCopy.php';

use PHPUnit\Framework\TestCase;

class EventIndexFilterCopyTest extends TestCase
{
    const NOW = 1765270800; // 2025-12-09 09:00 UTC

    const CIRCL = '55f6ea5e-2c60-40e5-964f-47a8950d210f';
    const ABUSE = '5cf66e53-b5f8-43e7-be9a-49880a3b4631';

    protected function setUp(): void
    {
        date_default_timezone_set('UTC');
    }

    private function filters(array $named)
    {
        return EventIndexFilterCopy::filtersOf(new IndexFilterState('/events/index', $named, 'search'));
    }

    private function dropped(array $copy)
    {
        return array_column($copy['dropped'], 'value', 'key');
    }

    public function testFiltersKeepListsAndDropThePrefixAndThePaging()
    {
        $filters = $this->filters([
            'searchorg' => '1|!7',
            'searchtimestamp' => ['2025-11-01', '2025-11-30T23:59:59'],
            'sort' => 'Event.id',
            'page' => '2',
        ]);
        $this->assertSame(['org' => '1|!7', 'timestamp' => ['2025-11-01', '2025-11-30T23:59:59']], $filters);
    }

    public function testApiBodyKeepsValuesAndTurnsTheEventDateIntoBounds()
    {
        $body = EventIndexFilterCopy::apiBody($this->filters([
            'searchorg' => '1|!7',
            'searchtag' => 'tlp:amber&osint:source-type="blog-post"',
            'searchdistribution' => '0|!3',
            'searchpublish_timestamp' => ['0', '2025-11-30T23:59:59'],
            'searchdate' => ['2025-01-01', '2025-03-31T23:59:59'],
            'searchhasproposal' => '1',
            'searchnotafilter' => 'x',
        ]), self::NOW);
        $this->assertSame([
            'org' => '1|!7',
            'tag' => 'tlp:amber&osint:source-type="blog-post"',
            'distribution' => '0|!3',
            'publish_timestamp' => ['0', '2025-11-30T23:59:59'],
            'hasproposal' => '1',
            'datefrom' => '2025-01-01',
            'dateuntil' => '2025-03-31',
        ], $body);
    }

    public function testApiBodyResolvesARelativeEventDateAndKeepsTheStricterBound()
    {
        $this->assertSame(
            ['datefrom' => '2025-12-02'],
            EventIndexFilterCopy::apiBody($this->filters(['searchdate' => '7d']), self::NOW)
        );
        $this->assertSame(
            ['datefrom' => '2025-06-01', 'dateuntil' => '2025-06-30'],
            EventIndexFilterCopy::apiBody($this->filters([
                'searchdatefrom' => '2025-06-01',
                'searchdateuntil' => '2025-07-31',
                'searchdate' => ['2025-05-01', '2025-06-30T23:59:59'],
            ]), self::NOW)
        );
        $this->assertSame([], EventIndexFilterCopy::apiBody($this->filters(['searchdate' => 'nonsense']), self::NOW));
    }

    public function testPullRulesNameOrgsByUuid()
    {
        $copy = EventIndexFilterCopy::pullRules(
            $this->filters(['searchorg' => '1|!7|' . strtoupper(self::ABUSE) . '|CIRCL|404']),
            ['1' => self::CIRCL, '7' => self::ABUSE, 'CIRCL' => self::CIRCL],
            [],
            self::NOW
        );
        $this->assertSame(['OR' => [self::CIRCL, self::ABUSE], 'NOT' => [self::ABUSE]], $copy['rules']['orgs']);
        $this->assertSame(['org' => '404'], $this->dropped($copy));
    }

    public function testPullRulesPutAnyOfTagsInTheTagRuleAndAllOfInUrlParams()
    {
        $anyOf = EventIndexFilterCopy::pullRules($this->filters(['searchtag' => 'tlp:red|!tlp:white|12']), [], ['12' => 'osint'], self::NOW);
        $this->assertSame(['OR' => ['tlp:red', 'osint'], 'NOT' => ['tlp:white']], $anyOf['rules']['tags']);
        $this->assertSame([], $anyOf['rules']['url_params']);

        $allOf = EventIndexFilterCopy::pullRules($this->filters(['searchtag' => 'tlp:red&12&!tlp:white']), [], ['12' => 'osint'], self::NOW);
        $this->assertSame(['OR' => [], 'NOT' => []], $allOf['rules']['tags']);
        $this->assertSame(['tags' => 'tlp:red&osint&!tlp:white'], $allOf['rules']['url_params']);
    }

    public function testPullRulesKeepTwoTagFiltersApart()
    {
        $bothAny = EventIndexFilterCopy::pullRules($this->filters(['searchtag' => 'a|b', 'searchtags' => 'c|!d']), [], [], self::NOW);
        $this->assertSame(['OR' => ['a', 'b'], 'NOT' => []], $bothAny['rules']['tags']);
        $this->assertSame(['tags' => 'c|!d'], $bothAny['rules']['url_params']);

        $allThenAny = EventIndexFilterCopy::pullRules($this->filters(['searchtag' => 'a&b', 'searchtags' => 'c']), [], [], self::NOW);
        $this->assertSame(['OR' => ['c'], 'NOT' => []], $allThenAny['rules']['tags']);
        $this->assertSame(['tags' => 'a&b'], $allThenAny['rules']['url_params']);

        $bothAll = EventIndexFilterCopy::pullRules($this->filters(['searchtag' => 'a&b', 'searchtags' => 'c&d']), [], [], self::NOW);
        $this->assertSame(['tags' => 'a&b&c&d'], $bothAll['rules']['url_params']);

        $unknown = EventIndexFilterCopy::pullRules($this->filters(['searchtag' => '99|a']), [], [], self::NOW);
        $this->assertSame(['OR' => ['a'], 'NOT' => []], $unknown['rules']['tags']);
        $this->assertSame(['tag' => '99'], $this->dropped($unknown));
    }

    public function testPullRulesDropWhatIsLocalOrForcedAndSayWhy()
    {
        $uuid = '5f1b6f2e-0b2c-4f0e-9d7e-0a1b2c3d4e5f';
        $copy = EventIndexFilterCopy::pullRules($this->filters([
            'searchsharinggroup' => '3',
            'searchdistribution' => '4',
            'searcheventid' => '12|' . $uuid . '|!' . $uuid,
            'searchemail' => 'admin@admin.test',
            'searchpublished' => '0',
            'searchminimal' => '1',
            'searchnotafilter' => 'x',
        ]), [], [], self::NOW);
        $this->assertSame(['distribution' => '4', 'eventid' => $uuid . '|!' . $uuid], $copy['rules']['url_params']);
        $this->assertSame([
            'sharinggroup' => '3',
            'eventid' => '12',
            'email' => 'admin@admin.test',
            'published' => '0',
            'minimal' => '1',
            'notafilter' => 'x',
        ], $this->dropped($copy));
        foreach ($copy['dropped'] as $entry) {
            $this->assertNotSame('', $entry['reason']);
        }
    }

    public function testPullRulesPassTheRestAsUrlParams()
    {
        $copy = EventIndexFilterCopy::pullRules($this->filters([
            'searchgalaxy' => 'misp-galaxy:threat-actor="Lazarus Group"|!misp-galaxy:tool="Mimikatz"',
            'searchtimestamp' => ['2025-11-01', '2025-11-30T23:59:59'],
            'searchpublish_timestamp' => '30d',
            'searchis_extension' => '1',
            'searchis_extended' => '0',
            'searchhasproposal' => '0',
            'searcheventinfo' => 'ransomware',
            'searchdate' => ['2025-01-01', '2025-03-31T23:59:59'],
        ]), [], [], self::NOW);
        $this->assertSame([
            'galaxy' => 'misp-galaxy:threat-actor="Lazarus Group"|!misp-galaxy:tool="Mimikatz"',
            'timestamp' => ['2025-11-01', '2025-11-30T23:59:59'],
            'publish_timestamp' => '30d',
            'is_extension' => '1',
            'is_extended' => '0',
            'hasproposal' => '0',
            'eventinfo' => 'ransomware',
            'datefrom' => '2025-01-01',
            'dateuntil' => '2025-03-31',
        ], $copy['rules']['url_params']);
        $this->assertSame([], $copy['dropped']);
        $this->assertTrue(EventIndexFilterCopy::hasRules($copy['rules']));
    }

    public function testPullRulesSayARelativeEventDateBecomesAFixedDay()
    {
        $copy = EventIndexFilterCopy::pullRules($this->filters(['searchdate' => '30d']), [], [], self::NOW);
        $this->assertSame(['datefrom' => '2025-11-09'], $copy['rules']['url_params']);
        $this->assertSame(['date' => '30d'], $this->dropped($copy));
    }

    public function testNothingToCarryOver()
    {
        $copy = EventIndexFilterCopy::pullRules($this->filters(['searchpublished' => '1', 'searchemail' => 'a@b.c']), [], [], self::NOW);
        $this->assertFalse(EventIndexFilterCopy::hasRules($copy['rules']));
        $this->assertCount(2, $copy['dropped']);
    }

    public function testReferencesToResolve()
    {
        $filters = $this->filters([
            'searchorg' => '1|!7|' . self::CIRCL . '|CIRCL',
            'searchtag' => '12&tlp:red',
            'searchtags' => '!13|14',
        ]);
        $this->assertSame(['1', '7', 'CIRCL'], EventIndexFilterCopy::orgRefs($filters));
        $this->assertSame(['12', '13', '14'], EventIndexFilterCopy::tagIds($filters));
    }
}
