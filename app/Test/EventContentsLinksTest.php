<?php
/**
 * The contents cell of an events index links to the event's tabs. A linked
 * server's events are previewed: their ids are not local ones.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/ViewTemplateHarness.php';
if (!class_exists('Hash', false)) {
    require_once __DIR__ . '/../Lib/cakephp/lib/Cake/Utility/Hash.php';
}

class EventContentsLinksTest extends TestCase
{
    public function testARemoteEventLinksToItsPreview()
    {
        $html = (new ViewTemplateHarness())->render(
            'Themed/Overmind/Elements/genericElementsBS5/IndexTable/Fields/event_contents.ctp',
            [
                'row' => ['Event' => ['id' => '7/../8', 'attribute_count' => 1, 'object_count' => 2]],
                'field' => ['data_path' => 'Event', 'url' => '/misp/servers/previewEvent/3/%id%'],
            ]
        );
        $this->assertStringContainsString('href="/misp/servers/previewEvent/3/7%2F..%2F8#tab-attributes"', $html);
        $this->assertStringContainsString('href="/misp/servers/previewEvent/3/7%2F..%2F8#tab-objects"', $html);
    }
}
