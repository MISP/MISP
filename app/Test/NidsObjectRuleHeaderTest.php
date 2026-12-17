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
require_once __DIR__ . '/../Lib/Export/NidsSnortExport.php';
require_once __DIR__ . '/../Lib/Export/NidsSuricataExport.php';

class NidsObjectRuleHeaderTest extends TestCase
{
    private const INJECTED = "tcp any any -> any any (sid:1; rev:1;)\npass ip any any -> any any (msg:\"x\"; sid:2; rev:1;)\n#";

    private function object($name, array $values)
    {
        $attributes = [];
        foreach ($values as $relation => $value) {
            $attributes[] = ['object_relation' => $relation, 'type' => 'text', 'value' => $value, 'id' => 1, 'to_ids' => true];
        }
        // 'value' only silences the Suricata exporter's read of it on objects
        return ['id' => 3, 'name' => $name, 'timestamp' => 1700000000, 'value' => '', 'Attribute' => $attributes];
    }

    private function snortAttribute($id)
    {
        return ['id' => $id, 'type' => 'snort', 'to_ids' => true, 'timestamp' => 1700000000,
            'value' => 'alert tcp any any -> any any (msg:"crafted"; sid:1; rev:1;)'];
    }

    private function export($class, array $objects, array $attributes = [], array $filters = [])
    {
        $data = [
            'Event' => ['id' => 7, 'threat_level_id' => 2, 'uuid' => '11111111-1111-1111-1111-111111111111'],
            'EventTag' => [],
            'Attribute' => $attributes,
            'Object' => $objects,
        ];
        $export = new $class();
        $export->handler($data, ['scope' => 'Event', 'filters' => $filters, 'user' => ['nids_sid' => 4000000]]);
        return $export->rules;
    }

    private function classes()
    {
        return [['NidsSnortExport'], ['NidsSuricataExport']];
    }

    /** @dataProvider classes */
    public function testInjectedProtocolWritesNoRule($class)
    {
        foreach (['network-connection' => 'layer4-protocol', 'ddos' => 'protocol'] as $name => $relation) {
            $rules = $this->export($class, [$this->object($name, [$relation => self::INJECTED])]);
            $this->assertSame([], $rules, $name);
        }
    }

    /** @dataProvider classes */
    public function testBadPortOrCidrWritesNoRule($class)
    {
        foreach ([['dst-port', '70000'], ['src-port', '80; sid:1'], ['ip-dst', '10.0.0.0/99'], ['ip-src', "1.2.3.4\nx"]] as $bad) {
            $rules = $this->export($class, [$this->object('network-connection', ['layer4-protocol' => 'tcp', $bad[0] => $bad[1]])]);
            $this->assertSame([], $rules, $bad[0] . '=' . $bad[1]);
        }
    }

    /** @dataProvider classes */
    public function testValidObjectKeepsItsHeader($class)
    {
        $rules = $this->export($class, [$this->object('network-connection', [
            'layer4-protocol' => 'TCP', 'ip-src' => '192.0.2.10', 'ip-dst' => '198.51.100.0/24', 'src-port' => '1024', 'dst-port' => '443',
        ])]);
        $this->assertCount(1, $rules);
        $this->assertStringStartsWith('alert tcp 192.0.2.10 1024 -> 198.51.100.0/24 443 (', $rules[0]);
    }

    /** @dataProvider classes */
    public function testMissingFieldsKeepTheirDefaults($class)
    {
        $rules = $this->export($class, [$this->object('network-connection', ['dst-port' => '53'])]);
        $this->assertCount(1, $rules);
        $this->assertStringStartsWith('alert ip $HOME_NET any -> $HOME_NET 53 (', $rules[0]);
        $rules = $this->export($class, [$this->object('ddos', ['protocol' => 'udp'])]);
        $this->assertStringStartsWith('alert udp $HOME_NET any -> $HOME_NET any (', $rules[0]);
    }

    /** @dataProvider classes */
    public function testExcludeCraftedDropsSnortAttributesInEventScope($class)
    {
        $inObject = $this->object('file', []);
        $inObject['Attribute'] = [$this->snortAttribute(11)];
        $attributes = [$this->snortAttribute(10)];
        $this->assertCount(2, $this->export($class, [$inObject], $attributes));
        $this->assertSame([], $this->export($class, [$inObject], $attributes, ['exclude_crafted' => 1]));
    }

    /** @dataProvider classes */
    public function testExcludeCraftedDropsSnortAttributeInAttributeScope($class)
    {
        $item = [
            'Attribute' => $this->snortAttribute(5),
            'AttributeTag' => [],
            'Event' => ['id' => 7, 'threat_level_id' => 2, 'uuid' => '11111111-1111-1111-1111-111111111111', 'EventTag' => []],
        ];
        foreach ([[], ['exclude_crafted' => 1]] as $filters) {
            $export = new $class();
            $export->handler($item, ['scope' => 'Attribute', 'filters' => $filters, 'user' => ['nids_sid' => 4000000]]);
            $this->assertCount($filters ? 0 : 1, $export->rules);
        }
    }
}
