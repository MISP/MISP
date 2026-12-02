<?php
/** Object references from an extension into the event it extends, without CakePHP or a DB. */
require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

/**
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class ObjectReferenceExtendedEventTest extends TestCase
{
    const BASE = '0c2b6d0e-4f9b-4a5e-9a39-7b1f3c1e0a10';
    const EXTENSION = '5e7a1d42-8c3f-4b8e-a1d9-2f6c0b9e4a20';
    const OTHER = '9a4f2c61-3e7b-4d5a-b8c2-6e1d0f3a7b30';
    const PLAIN = 'd2e8b4a7-1c6f-4e3b-9d5a-0b7c2f8e6a40';

    const BASE_ATTRIBUTE = 'a1000000-0000-4000-8000-000000000100';
    const OTHER_ATTRIBUTE = 'a1000000-0000-4000-8000-000000000300';
    const OWN_ATTRIBUTE = 'a1000000-0000-4000-8000-000000000200';
    const EXTENSION_OBJECT = 'b1000000-0000-4000-8000-000000000201';
    const PLAIN_OBJECT = 'b1000000-0000-4000-8000-000000000401';
    const NEW_OBJECT = 'b1000000-0000-4000-8000-000000000999';

    const USER = ['id' => 7, 'org_id' => 1];

    protected function setUp(): void
    {
        require_once __DIR__ . '/ObjectReferenceExtendedEventStubs.php';
    }

    public function testSyncKeepsAReferenceIntoTheExtendedEvent()
    {
        $references = $this->objectReference();
        $references->captureReference($this->reference(self::EXTENSION_OBJECT, self::BASE_ATTRIBUTE), 20);

        $this->assertCount(1, $references->saved);
        $this->assertSame(100, $references->saved[0]['referenced_id']);
        $this->assertSame(0, $references->saved[0]['referenced_type']);
        $this->assertSame(20, $references->saved[0]['event_id']);
    }

    public function testSyncKeepsAReferenceWithinTheEvent()
    {
        $references = $this->objectReference();
        $references->captureReference($this->reference(self::EXTENSION_OBJECT, self::OWN_ATTRIBUTE), 20);

        $this->assertCount(1, $references->saved);
        $this->assertSame(200, $references->saved[0]['referenced_id']);
    }

    public function testSyncDropsAReferenceIntoAnUnrelatedEvent()
    {
        $references = $this->objectReference();
        $result = $references->captureReference($this->reference(self::EXTENSION_OBJECT, self::OTHER_ATTRIBUTE), 20);

        $this->assertTrue($result);
        $this->assertSame([], $references->saved);
    }

    public function testSyncDropsAReferenceFromAnEventThatExtendsNothing()
    {
        $references = $this->objectReference();
        $references->captureReference($this->reference(self::PLAIN_OBJECT, self::BASE_ATTRIBUTE), 40);

        $this->assertSame([], $references->saved);
    }

    public function testAnExtensionMayReferenceTheEventItExtends()
    {
        $info = $this->objectReference()->getReferencedInfo(self::BASE_ATTRIBUTE, $this->extensionRow(), true, self::USER);

        $this->assertSame([100, self::BASE_ATTRIBUTE, 0], $info);
    }

    public function testALenientLookupSkipsATargetOutOfReach()
    {
        $info = $this->objectReference()->getReferencedInfo(self::OTHER_ATTRIBUTE, $this->extensionRow(), false, self::USER);

        $this->assertSame([0, 0, 0], $info);
    }

    public function testAStrictLookupRefusesATargetOutOfReach()
    {
        $this->expectException(NotFoundException::class);
        $this->objectReference()->getReferencedInfo(self::OTHER_ATTRIBUTE, $this->extensionRow(), true, self::USER);
    }

    public function testModuleResultsSavedInAnExtensionReferenceTheEventItExtends()
    {
        $references = $this->objectReference();
        $objects = $references->Object;
        $objects->ObjectReference = $references;
        $event = new ExtensionReferenceTestEvent();
        $event->row = $this->extensionRow();
        $event->Object = $objects;
        $event->Attribute = new ExtensionReferenceTable('Attribute');

        $event->processModuleResultsData(self::USER, [
            'Object' => [[
                'uuid' => self::NEW_OBJECT,
                'name' => 'dns-record',
                'meta-category' => 'network',
                'distribution' => 0,
                'Attribute' => [[
                    'uuid' => 'c1000000-0000-4000-8000-000000000001',
                    'object_relation' => 'a-record',
                    'type' => 'ip-dst',
                    'value' => '192.0.2.1',
                    'distribution' => 0,
                ]],
                'ObjectReference' => [[
                    'object_uuid' => self::NEW_OBJECT,
                    'referenced_uuid' => self::BASE_ATTRIBUTE,
                    'relationship_type' => 'related-to',
                ]],
            ]],
        ], 20, '', false, false, true);

        $this->assertCount(1, $references->saved);
        $this->assertSame(100, $references->saved[0]['referenced_id']);
        $this->assertSame(20, $references->saved[0]['event_id']);
    }

    private function objectReference()
    {
        $events = new ExtensionReferenceTable('Event', [
            ['id' => 10, 'uuid' => self::BASE, 'orgc_id' => 2, 'extends_uuid' => ''],
            ['id' => 20, 'uuid' => self::EXTENSION, 'orgc_id' => 1, 'extends_uuid' => self::BASE],
            ['id' => 30, 'uuid' => self::OTHER, 'orgc_id' => 3, 'extends_uuid' => ''],
            ['id' => 40, 'uuid' => self::PLAIN, 'orgc_id' => 1, 'extends_uuid' => ''],
        ]);
        $attributes = new ExtensionReferenceTable('Attribute', [
            ['id' => 100, 'uuid' => self::BASE_ATTRIBUTE, 'event_id' => 10, 'deleted' => 0],
            ['id' => 200, 'uuid' => self::OWN_ATTRIBUTE, 'event_id' => 20, 'deleted' => 0],
            ['id' => 300, 'uuid' => self::OTHER_ATTRIBUTE, 'event_id' => 30, 'deleted' => 0],
        ]);
        $objects = new ExtensionReferenceTable('Object', [
            ['id' => 201, 'uuid' => self::EXTENSION_OBJECT, 'event_id' => 20, 'deleted' => 0],
            ['id' => 401, 'uuid' => self::PLAIN_OBJECT, 'event_id' => 40, 'deleted' => 0],
        ]);
        $objects->Attribute = $attributes;
        $objects->Event = $events;
        $references = new ExtensionReferenceTestObjectReference();
        $references->Object = $objects;
        return $references;
    }

    private function reference($objectUuid, $referencedUuid)
    {
        return [
            'object_uuid' => $objectUuid,
            'referenced_uuid' => $referencedUuid,
            'relationship_type' => 'related-to',
        ];
    }

    private function extensionRow()
    {
        return ['Event' => ['id' => 20, 'uuid' => self::EXTENSION, 'orgc_id' => 1, 'extends_uuid' => self::BASE]];
    }
}
