<?php

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../Vendor/autoload.php';
if (!class_exists('Configure')) {
    class Configure
    {
        public static function read($key = null)
        {
            return $key === 'MISP.baseurl' ? 'http://misp.example' : null;
        }
    }
}
if (!class_exists('App')) {
    class App
    {
        public static function uses($class, $package)
        {
        }
    }
}
require_once __DIR__ . '/../Lib/Export/NidsExport.php';
require_once __DIR__ . '/../Lib/Export/NidsSuricataExport.php';

class NidsSuricataFileRulesTest extends TestCase
{
    private function rules($type, $value)
    {
        $item = [
            'Attribute' => ['id' => 5, 'type' => $type, 'value' => $value, 'timestamp' => 1700000000],
            'AttributeTag' => [],
            'Event' => ['id' => 7, 'threat_level_id' => 2, 'uuid' => 'u', 'EventTag' => []],
        ];
        $export = new NidsSuricataExport();
        $export->handler($item, ['scope' => 'Attribute', 'user' => ['nids_sid' => 4000000]]);
        return $export->rules;
    }

    public function testPatternsAreExportedAsRegularExpressions()
    {
        $rules = $this->rules('pattern-in-file', 'EVIL[0-9]+');
        $this->assertStringContainsString('"MISP e7 Pattern in File EVIL[0-9]+"; file.data; pcre:"/EVIL[0-9]+/"; ', $rules[0]);

        $rules = $this->rules('filename-pattern', 'evil_(a|b)\.exe');
        $this->assertStringContainsString('"MISP e7 Filename Pattern evil_(a|b)\\\\.exe"; file.name; pcre:"/evil_(a|b)\.exe/"; ', $rules[0]);
    }

    public function testPatternCannotEndTheOption()
    {
        $rules = $this->rules('pattern-in-file', "a\";b\\\"c\\\\\"d\n");
        $this->assertStringContainsString('file.data; pcre:"/a\x22\x3bb\x22c\\\\\x22d\x0a/"; ', $rules[0]);
        $this->assertStringNotContainsString("\n", $rules[0]);

        $rules = $this->rules('pattern-in-file', 'Security alert: (?:new|old) flow: x');
        $this->assertStringContainsString('file.data; pcre:"/Security alert\x3a (?:new|old) flow\x3a x/"; ', $rules[0]);
    }

    public function testPatternThatIsNotARegularExpressionGivesNoRule()
    {
        $this->assertSame([], $this->rules('filename-pattern', '*.exe'));
        $this->assertSame([], $this->rules('pattern-in-file', 'abc\\'));
    }

    public function testFilenameRuleLooksAtTheNameOfTheFile()
    {
        $rules = $this->rules('filename', 'evil.exe');
        $this->assertSame(1, preg_match('#file\.name; content:"evil\.exe"; endswith; pcre:"(/.*/)"; #', $rules[0], $m));
        // Suricata uses the path of the URL as the name when the server does not send one
        foreach (['evil.exe', '/files/evil.exe', 'dir\\evil.exe'] as $name) {
            $this->assertSame(1, preg_match($m[1], $name), $name);
        }
        foreach (['notevil.exe', 'evil.exe.txt', 'evilXexe'] as $name) {
            $this->assertSame(0, preg_match($m[1], $name), $name);
        }
    }
}
