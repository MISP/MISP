<?php
require_once __DIR__ . '/../Lib/Tools/JsonTool.php';
require_once __DIR__ . '/../Lib/Tools/JSONConverterTool.php';

use PHPUnit\Framework\TestCase;

class JSONConverterToolTest extends TestCase
{
    public function testCheckJsonIsValid(): void
    {
        $attribute = ['id' => 1, 'event_id' => 2, 'type' => 'ip-src', 'value' => '1.1.1.1'];
        $event = ['Event' => ['id' => 2, 'info' => 'Test event']];
        for ($i = 0; $i < 200; $i++) {
            $event['Attribute'][] = $attribute;
        }
        $this->check($event);
    }

    public function testCheckJsonIsValidWithError(): void
    {
        $attribute = ['id' => 1, 'event_id' => 2, 'type' => 'ip-src', 'value' => '1.1.1.1'];
        $event = ['Event' => ['id' => 2, 'info' => 'Test event'], 'errors' => 'chyba'];
        for ($i = 0; $i < 200; $i++) {
            $event['Attribute'][] = $attribute;
        }
        $this->check($event);
    }

    public function testCheckJsonIsValidSmall(): void
    {
        $attribute = ['id' => 1, 'event_id' => 2, 'type' => 'ip-src', 'value' => '1.1.1.1'];
        $event = ['Event' => ['id' => 2, 'info' => 'Test event'], 'errors' => 'chyba'];
        for ($i = 0; $i < 5; $i++) {
            $event['Attribute'][] = $attribute;
        }
        $this->check($event);
    }

    public function testCheckJsonIsValidUnicodeSlashes(): void
    {
        $attribute = ['id' => 1, 'event_id' => 2, 'type' => 'ip-src', 'value' => '1.1.1.1'];
        $event = ['Event' => ['id' => 2, 'info' => 'Test event ěšřžýáí \/'], 'errors' => 'chyba ě+š'];
        for ($i = 0; $i < 5; $i++) {
            $event['Attribute'][] = $attribute;
        }
        $this->check($event);
    }

    public function testStixConversionIsResponseMetadata(): void
    {
        $report = [
            'counts' => ['warnings' => 1, 'errors' => 0],
            'warnings' => ['Unknown "property"'],
        ];
        foreach ([1, 101] as $count) {
            $event = [
                'Event' => ['id' => 1, 'info' => 'Imported'],
                'Attribute' => array_fill(0, $count, ['type' => 'text', 'value' => 'test']),
                'stix_conversion' => $report,
                'errors' => ['Existing validation errors'],
            ];
            $this->check($event);
            $result = json_decode(JSONConverterTool::convert($event), true);
            $this->assertSame($report, $result['stix_conversion']);
            $this->assertArrayNotHasKey('stix_conversion', $result['Event']);
            $this->assertSame($event['errors'], $result['errors']);
        }
    }

    private function check(array $event): void
    {
        $json = '';
        foreach (JSONConverterTool::streamConvert($event) as $part) {
            $json .= $part;
        }

        // Check if result is the same without spaces
        $jsonStreamWithoutSpaces = preg_replace("/\s+/", "", $json);
        $jsonNormalWithoutSpaces = preg_replace("/\s+/", "", JSONConverterTool::convert($event));
        $this->assertEquals($jsonNormalWithoutSpaces, $jsonStreamWithoutSpaces);

        $this->assertTrue(JsonTool::isValid($json));
    }
}
