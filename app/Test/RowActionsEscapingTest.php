<?php
/**
 * An id, uuid or value that comes from a remote source reaches the inline
 * handlers of the row actions: each must pass it to the script as a JSON
 * string literal, so a quote in it cannot leave the string, and enter a URL as
 * one URL-encoded segment, so ../ in it cannot name another page.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/ViewTemplateHarness.php';
if (!class_exists('Hash', false)) {
    require_once __DIR__ . '/../Lib/cakephp/lib/Cake/Utility/Hash.php';
}

class RowActionsEscapingTest extends TestCase
{
    const TEMPLATE = 'Themed/Overmind/Elements/genericElementsBS5/IndexTable/Fields/row_actions.ctp';
    const REMOTE = "x');window.__t01=1;('";

    private function onclicks($row, array $action)
    {
        $view = new ViewTemplateHarness();
        $html = $view->render(self::TEMPLATE, [
            'row' => $row,
            'field' => ['data_path' => 'Event.uuid', 'actions' => [$action]],
            'baseurl' => '/misp',
            'isSiteAdmin' => true,
            'me' => [],
        ]);
        preg_match_all('/\sonclick="([^"]*)"/', $html, $matches);
        return array_map(function ($handler) {
            return html_entity_decode($handler, ENT_QUOTES | ENT_HTML5, 'UTF-8');
        }, $matches[1]);
    }

    private function assertJsonArguments($handler, $expectedFirst)
    {
        $this->assertSame(1, preg_match('/^event\.preventDefault\(\);\s*(\w[\w.]*)\((.*)\);?\s*$/s', $handler, $m), $handler);
        $args = json_decode('[' . $m[2] . ']', true);
        $this->assertIsArray($args, 'the arguments are not JSON literals: ' . $handler);
        $this->assertSame($expectedFirst, $args[0], $handler);
    }

    public function actionProvider()
    {
        $row = ['Event' => ['uuid' => self::REMOTE, 'published' => true]];
        $url = '/feeds/previewEvent/3/%id%';
        $expectedUrl = '/feeds/previewEvent/3/' . rawurlencode(self::REMOTE);
        $modal = ['type' => 'modal', 'label' => 'Fetch', 'icon' => 'eye', 'url' => $url];
        $toggle = [
            'type' => 'toggle', 'url' => '/events/%action%/%id%', 'state_path' => 'Event.published',
            'label_on' => 'Unpublish', 'label_off' => 'Publish', 'icon_on' => 'x', 'icon_off' => 'y',
        ];
        return [
            'modal' => [$row, $modal, $expectedUrl],
            'modal with a size' => [$row, $modal + ['size' => 'md'], $expectedUrl],
            'modal delete' => [$row, ['label' => __('Delete')] + $modal, $expectedUrl],
            'unpublish' => [$row, $toggle, '/events/unpublish/' . rawurlencode(self::REMOTE)],
            'publish' => [
                ['Event' => ['uuid' => self::REMOTE, 'published' => false]],
                $toggle,
                '/events/publish/' . rawurlencode(self::REMOTE),
            ],
            'js' => [
                $row,
                ['type' => 'js', 'label' => 'Run', 'icon' => 'x', 'onclick' => 'someFn(%id%);'],
                self::REMOTE,
            ],
            'copy' => [
                $row,
                ['type' => 'copy', 'label' => 'Copy', 'icon' => 'x', 'data_path' => 'Event.uuid'],
                self::REMOTE,
            ],
        ];
    }

    /**
     * @dataProvider actionProvider
     */
    public function testHandlerCarriesTheRemoteValueAsAStringLiteral(array $row, array $action, $expectedFirst)
    {
        $handlers = $this->onclicks($row, $action);
        $this->assertCount(1, $handlers);
        $this->assertJsonArguments($handlers[0], $expectedFirst);
    }

    public function idProvider()
    {
        return [
            'leaves its path' => ['../../previewEvent/3/7.json'],
            'ends the path' => ['7#tab-objects'],
            'starts a query' => ['7?x=1'],
            'plain id' => ['7'],
            'uuid' => ['5f2a4f4e-0000-4000-8000-000000000001'],
        ];
    }

    /**
     * @dataProvider idProvider
     */
    public function testAnIdStaysOneUrlSegment($id)
    {
        $row = ['Event' => ['uuid' => $id]];
        $expected = '/feeds/previewEvent/3/' . rawurlencode($id);
        $handlers = $this->onclicks($row, [
            'type' => 'modal', 'label' => 'Fetch', 'icon' => 'eye', 'url' => '/feeds/previewEvent/3/%id%',
        ]);
        $this->assertJsonArguments($handlers[0], $expected);
        $handlers = $this->onclicks($row, [
            'type' => 'modal', 'label' => 'Fetch', 'icon' => 'eye', 'url' => '/feeds/previewEvent/3/%uuid%',
            'url_params_data_paths' => ['uuid' => 'Event.uuid'],
        ]);
        $this->assertJsonArguments($handlers[0], $expected);
    }
}
