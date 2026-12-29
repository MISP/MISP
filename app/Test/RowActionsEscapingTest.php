<?php
/**
 * An id, uuid or value that comes from a remote source reaches the inline
 * handlers of the row actions: each must pass it to the script as a JSON
 * string literal, so a quote in it cannot leave the string.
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
        $expectedUrl = '/feeds/previewEvent/3/' . self::REMOTE;
        $modal = ['type' => 'modal', 'label' => 'Fetch', 'icon' => 'eye', 'url' => $url];
        $toggle = [
            'type' => 'toggle', 'url' => '/events/%action%/%id%', 'state_path' => 'Event.published',
            'label_on' => 'Unpublish', 'label_off' => 'Publish', 'icon_on' => 'x', 'icon_off' => 'y',
        ];
        return [
            'modal' => [$row, $modal, $expectedUrl],
            'modal with a size' => [$row, $modal + ['size' => 'md'], $expectedUrl],
            'modal delete' => [$row, ['label' => __('Delete')] + $modal, $expectedUrl],
            'unpublish' => [$row, $toggle, '/events/unpublish/' . self::REMOTE],
            'publish' => [
                ['Event' => ['uuid' => self::REMOTE, 'published' => false]],
                $toggle,
                '/events/publish/' . self::REMOTE,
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
}
