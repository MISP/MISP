<?php
if (!function_exists('__')) {
    eval('function __($s, ...$args) { return $args ? vsprintf($s, $args) : $s; }');
}
if (!class_exists('JsonTool', false)) {
    require_once __DIR__ . '/../Lib/Tools/JsonTool.php';
}
require_once __DIR__ . '/../Lib/Tools/PullRules.php';

use PHPUnit\Framework\TestCase;

class PullRulesTest extends TestCase
{
    public function testUrlParamsRefusedOnlyWhenItWouldBreakThePull()
    {
        $this->assertNull(PullRules::urlParamsError(''));
        $this->assertNull(PullRules::urlParamsError(null));
        $this->assertNull(PullRules::urlParamsError("  \n"));
        $this->assertNull(PullRules::urlParamsError('{"timestamp": "30d"}'));
        $this->assertNull(PullRules::urlParamsError('{}'));
        $this->assertNull(PullRules::urlParamsError('0'));
        $this->assertNull(PullRules::urlParamsError('["timestamp"]'));
        $this->assertNull(PullRules::urlParamsError(['timestamp' => '30d']));
        $this->assertNotNull(PullRules::urlParamsError('{"timestamp": "30d"'));
        $this->assertNotNull(PullRules::urlParamsError('"30d"'));
        $this->assertNotNull(PullRules::urlParamsError('5'));
        $this->assertNotNull(PullRules::urlParamsError('null'));
        $this->assertNotNull(PullRules::urlParamsError('false'));
        $this->assertNotNull(PullRules::urlParamsError(12));
    }

    public function testPullRulesErrorReadsTheNestedUrlParams()
    {
        $this->assertNull(PullRules::pullRulesError(''));
        $this->assertNull(PullRules::pullRulesError('{"tags":{"OR":[],"NOT":[]},"url_params":""}'));
        $this->assertNull(PullRules::pullRulesError('{"tags":{"OR":["tlp:clear"]},"url_params":"{\"timestamp\":\"7d\"}"}'));
        $this->assertNotNull(PullRules::pullRulesError('{"url_params":"{\"timestamp\":"}'));
        $this->assertNotNull(PullRules::pullRulesError('{not json'));
    }

    public function testFiltersNewerThanTheRemoteAreUnsupported()
    {
        $supported = function ($version) {
            return array_column(PullRules::catalogue($version)['filters'], 'supported', 'id');
        };
        $old = $supported('2.5.54');
        $this->assertFalse($old['galaxy']);
        $this->assertFalse($old['firstpublished']);
        $this->assertTrue($old['timestamp']);
        $this->assertTrue($supported('3.0.0')['galaxy']);
        $this->assertTrue($supported(null)['galaxy']);
        $this->assertNotContains('galaxy', PullRules::readableKeys('2.5.54'));
        $this->assertContains('galaxy', PullRules::readableKeys('3.0.0'));
    }

    public function testEveryFilterIsReadByTheRemote()
    {
        $catalogue = PullRules::catalogue('3.0.0');
        foreach ($catalogue['filters'] as $filter) {
            foreach ((array)$filter['param'] as $param) {
                $this->assertContains($param, $catalogue['readable'], $filter['id']);
            }
        }
        foreach (array_keys($catalogue['reserved']) as $key) {
            if ($key !== 'date' && !in_array($key, ['page', 'limit', 'sort', 'direction', 'order'], true)) {
                $this->assertContains($key, $catalogue['everyReadable'], $key);
            }
        }
    }

    public function testHeavyConditionsWithOrWithoutPrefix()
    {
        $this->assertFalse(PullRules::isHeavy(['tag' => ['tlp:clear'], 'timestamp' => '7d']));
        $this->assertTrue(PullRules::isHeavy(['attribute' => 'evil.example']));
        $this->assertTrue(PullRules::isHeavy(['searchall' => 'x']));
        $this->assertFalse(PullRules::isHeavy(['value' => '']));
    }

    public function testSearchPutsPrefixMatchesFirst()
    {
        $rows = [['label' => 'tlp:clear'], ['label' => 'PAP:CLEAR'], ['label' => 'tlp:amber'], ['label' => 'type:OSINT']];
        $this->assertSame(['tlp:amber', 'tlp:clear'], array_column(PullRules::search($rows, 'label', 'TLP'), 'label'));
        $this->assertSame(['tlp:clear', 'PAP:CLEAR'], array_column(PullRules::search($rows, 'label', 'clear'), 'label'));
        $this->assertSame([], PullRules::search($rows, 'label', 't'));
        $this->assertCount(1, PullRules::search($rows, 'label', 'tlp', 1));
    }

    public function testClusterTagNamesParse()
    {
        $this->assertSame(['threat-actor', 'Lazarus Group'], PullRules::parseClusterTag('misp-galaxy:threat-actor="Lazarus Group"'));
        $this->assertNull(PullRules::parseClusterTag('tlp:clear'));
    }

    public function testPreviewRowKeepsEventTagsOnly()
    {
        $row = PullRules::previewRow([
            'Event' => ['uuid' => 'u', 'info' => 'Phish', 'date' => '2026-06-29', 'timestamp' => '10', 'distribution' => '3'],
            'Orgc' => ['name' => 'CIRCL', 'uuid' => 'o'],
            'EventTag' => [
                ['Tag' => ['name' => 'tlp:clear', 'colour' => '#fff', 'is_galaxy' => false]],
                ['Tag' => ['name' => 'misp-galaxy:threat-actor="X"', 'colour' => '#000', 'is_galaxy' => true]],
            ],
        ]);
        $this->assertSame('CIRCL', $row['Orgc']['name']);
        $this->assertSame(10, $row['timestamp']);
        $this->assertSame([['name' => 'tlp:clear', 'colour' => '#fff']], $row['Tag']);
    }
}
