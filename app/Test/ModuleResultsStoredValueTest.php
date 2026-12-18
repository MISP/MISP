<?php
/** Module results the event already holds are found by the value MISP stores, without CakePHP or a DB. */
require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

/**
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class ModuleResultsStoredValueTest extends TestCase
{
    const EXTENSION = '5e7a1d42-8c3f-4b8e-a1d9-2f6c0b9e4a20';
    const HELD_OBJECT = 'b1000000-0000-4000-8000-000000000055';
    const SENT_OBJECT = 'b1000000-0000-4000-8000-000000000999';

    protected function setUp(): void
    {
        require_once __DIR__ . '/ObjectReferenceExtendedEventStubs.php';
    }

    public function testAnObjectIsFoundByItsNormalisedValues()
    {
        $event = new ExtensionReferenceTestEvent();
        $event->row = ['Event' => ['id' => 20, 'uuid' => self::EXTENSION, 'orgc_id' => 1, 'extends_uuid' => '']];
        $event->Attribute = new class('Attribute') extends ExtensionReferenceTable {
            public function massageValue($type, $value)
            {
                return $type === 'AS' ? preg_replace('/^AS/i', '', $value) : $value;
            }
        };
        $event->Object = new ExtensionReferenceTable('Object', [
            ['id' => 55, 'uuid' => self::HELD_OBJECT, 'event_id' => 20, 'name' => 'asn', 'deleted' => 0],
        ]);
        $event->Object->Attribute = new class('Attribute') extends ExtensionReferenceTable {
            public function find($type, $options = [])
            {
                $value = $options['conditions']['OR'][0]['AND']['Attribute.value'] ?? null;
                return $value === '64500' ? [['Attribute' => ['object_id' => 55]]] : [];
            }
        };

        $outcome = null;
        $event->processModuleResultsData(['id' => 7, 'org_id' => 1], [
            'Object' => [[
                'uuid' => self::SENT_OBJECT,
                'name' => 'asn',
                'meta-category' => 'network',
                'Attribute' => [['object_relation' => 'asn', 'type' => 'AS', 'value' => 'AS64500']],
            ]],
        ], 20, '', false, false, false, $outcome);

        $this->assertSame([self::SENT_OBJECT => self::HELD_OBJECT], $outcome['recovered']);
        $this->assertSame([], $event->Object->saved);
    }
}
