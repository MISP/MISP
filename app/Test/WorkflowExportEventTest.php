<?php
/**
 * Export event workflow action: what is sent to the export module and what is stored back.
 *
 * Pure PHPUnit, no CakePHP bootstrap, no DB, no module service: only the static helpers run.
 */

require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

if (!defined('APP')) {
    define('APP', __DIR__ . '/../');
}
if (!function_exists('__')) {
    function __($text, ...$args)
    {
        return $args ? vsprintf($text, $args) : $text;
    }
}
if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package = null)
        {
        }
    }
}

require_once __DIR__ . '/../Model/WorkflowModules/action/Module_export_event.php';

class WorkflowExportEventTest extends TestCase
{
    private function roamingData(): array
    {
        $tlp = ['id' => 1, 'name' => 'tlp:green'];
        $ioc = ['id' => 2, 'name' => 'type:ioc'];
        $attribute = [
            'id' => 10, 'type' => 'ip-dst', 'value' => '198.51.100.1',
            'Tag' => [$ioc],
            '_allTags' => [$ioc, $tlp + ['inherited' => true]],
        ];
        $objectAttribute = [
            'id' => 11, 'type' => 'domain', 'value' => 'example.com', 'object_relation' => 'domain',
            'Tag' => [$ioc],
            '_allTags' => [$ioc],
        ];
        return [
            'Event' => [
                'id' => 1,
                'info' => 'Test event',
                'Orgc' => ['id' => 1, 'name' => 'ORGNAME'],
                'Tag' => [$tlp],
                'Galaxy' => [],
                'Attribute' => [$attribute],
                'Object' => [[
                    'id' => 5, 'name' => 'domain-ip',
                    'Attribute' => [$objectAttribute],
                ]],
                'EventReport' => [[
                    'id' => 3, 'name' => 'Report',
                    'Tag' => [$tlp],
                    '_allTags' => [$tlp],
                ]],
                '_AttributeFlattened' => [$attribute, $objectAttribute],
                '_blocklistDelta' => ['added' => 1],
            ],
            '_env' => ['baseurl' => 'https://misp.local'],
            '_exports' => ['previous' => ['data' => 'x']],
            '_unfilteredData' => ['Event' => ['id' => 1]],
            'enabledFilters' => ['label' => []],
            '__node_id_to_exec' => 4,
        ];
    }

    public function testStripKeepsOnlyTheEvent()
    {
        $stripped = Module_export_event::stripWorkflowKeys($this->roamingData());
        $this->assertSame(['Event'], array_keys($stripped));
        $event = $stripped['Event'];
        $this->assertArrayNotHasKey('_AttributeFlattened', $event);
        $this->assertArrayNotHasKey('_blocklistDelta', $event);
        $this->assertArrayNotHasKey('_allTags', $event['Attribute'][0]);
        $this->assertArrayNotHasKey('_allTags', $event['Object'][0]['Attribute'][0]);
        $this->assertArrayNotHasKey('_allTags', $event['EventReport'][0]);
        $this->assertSame('Test event', $event['info']);
        $this->assertSame('type:ioc', $event['Attribute'][0]['Tag'][0]['name']);
        $this->assertSame('example.com', $event['Object'][0]['Attribute'][0]['value']);
    }

    public function testFetchEventShapeMovesCollectionsBesideTheEvent()
    {
        $raw = Module_export_event::toFetchEventShape(
            Module_export_event::stripWorkflowKeys($this->roamingData())
        );
        foreach (['Orgc', 'Galaxy', 'Attribute', 'Object', 'EventReport'] as $key) {
            $this->assertArrayHasKey($key, $raw, $key);
            $this->assertArrayNotHasKey($key, $raw['Event'], $key);
        }
        $this->assertSame('ORGNAME', $raw['Orgc']['name']);
        $this->assertSame('198.51.100.1', $raw['Attribute'][0]['value']);
        $this->assertSame('Test event', $raw['Event']['info']);
    }

    public function testFetchEventShapeWrapsTagsBack()
    {
        $raw = Module_export_event::toFetchEventShape(
            Module_export_event::stripWorkflowKeys($this->roamingData())
        );
        $this->assertArrayNotHasKey('Tag', $raw['Event']);
        $this->assertSame([['Tag' => ['id' => 1, 'name' => 'tlp:green']]], $raw['EventTag']);

        $this->assertArrayNotHasKey('Tag', $raw['Attribute'][0]);
        $this->assertSame('type:ioc', $raw['Attribute'][0]['AttributeTag'][0]['Tag']['name']);

        $objectAttribute = $raw['Object'][0]['Attribute'][0];
        $this->assertArrayNotHasKey('Tag', $objectAttribute);
        $this->assertSame('type:ioc', $objectAttribute['AttributeTag'][0]['Tag']['name']);

        $this->assertArrayNotHasKey('Tag', $raw['EventReport'][0]);
        $this->assertSame('tlp:green', $raw['EventReport'][0]['EventReportTag'][0]['Tag']['name']);
    }

    public function testElementWithoutTagsGetsNoTagKey()
    {
        $raw = Module_export_event::toFetchEventShape(['Event' => [
            'id' => 1,
            'Attribute' => [['id' => 10, 'value' => 'a']],
        ]]);
        $this->assertSame([['id' => 10, 'value' => 'a']], $raw['Attribute']);
        $this->assertArrayNotHasKey('EventTag', $raw);
    }

    public function testTextOutputIsStoredDecoded()
    {
        $module = [
            'name' => 'cef_export',
            'mispattributes' => ['responseType' => 'text/plain', 'outputFileExtension' => 'cef'],
        ];
        $text = "CEF:0|MISP|1|ip-dst|é\n";
        $this->assertSame([
            'module' => 'cef_export',
            'content_type' => 'text/plain',
            'extension' => 'cef',
            'encoding' => 'text',
            'data' => $text,
        ], Module_export_event::buildEntry($module, base64_encode($text)));
    }

    public function testBinaryOutputStaysBase64()
    {
        $module = [
            'name' => 'pdfexport',
            'mispattributes' => ['responseType' => 'application/pdf', 'outputFileExtension' => 'pdf'],
        ];
        $bytes = "%PDF-1.4\n\xff\xfe\x00\x81";
        $entry = Module_export_event::buildEntry($module, base64_encode($bytes));
        $this->assertSame('base64', $entry['encoding']);
        $this->assertSame($bytes, base64_decode($entry['data']));
        $this->assertNotFalse(json_encode($entry));
    }

    public function testAnswerThatIsNotBase64IsKeptAsText()
    {
        $entry = Module_export_event::buildEntry(['name' => 'raw'], 'access-list 1 deny ip any host 198.51.100.1');
        $this->assertSame('text', $entry['encoding']);
        $this->assertSame('access-list 1 deny ip any host 198.51.100.1', $entry['data']);
        $this->assertSame('application/octet-stream', $entry['content_type']);
        $this->assertSame('', $entry['extension']);
    }

    /**
     * @dataProvider resultKeys
     */
    public function testResultKey($key, $valid)
    {
        $this->assertSame($valid, Module_export_event::isValidResultKey($key));
    }

    public function resultKeys(): array
    {
        return [
            ['cef_export', true],
            ['Defender2', true],
            ['my-key', false],
            ['a.b', false],
            ['', false],
            ["abc\n", false],
            [null, false],
        ];
    }
}
