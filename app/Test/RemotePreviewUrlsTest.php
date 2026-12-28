<?php
/**
 * The server and feed previews build URLs from ids the remote source supplies.
 * Each must stay one URL-encoded segment: with ../ in it the page would fetch
 * another URL of this instance into itself.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/ViewTemplateHarness.php';
if (!class_exists('Hash', false)) {
    require_once __DIR__ . '/../Lib/cakephp/lib/Cake/Utility/Hash.php';
}

class RemotePreviewUrlsHarness extends ViewTemplateHarness
{
    public function set($name, $value = null)
    {
    }
}

class RemotePreviewUrlsForm
{
    public $urls = [];

    public function postLink($title, $url = null, $options = [], $confirm = false)
    {
        $this->urls[] = $url;
        return '';
    }
}

class RemotePreviewUrlsTest extends TestCase
{
    const VIEWS = '';

    public function idProvider()
    {
        return [
            'leaves its path' => ['../../previewEvent/3/7.json'],
            'ends the path' => ['7#tab-objects'],
            'plain id' => ['7'],
            'uuid' => ['5f2a4f4e-0000-4000-8000-000000000001'],
        ];
    }

    private function tabUrls($template, array $vars)
    {
        $view = new RemotePreviewUrlsHarness();
        $view->render(self::VIEWS . $template, $vars + ['baseurl' => '/misp', 'isSiteAdmin' => true, 'previewOverview' => []]);
        foreach ($view->elements as list($name, $data)) {
            if ($name === 'genericElementsBS5/Layout/view_layout') {
                $urls = [];
                foreach ($data['tabs'] as $tab) {
                    foreach ($tab['left'] ?? [] as $card) {
                        if (is_array($card) && isset($card['ajax'])) {
                            $urls[] = $card['ajax'];
                        }
                    }
                }
                return $urls;
            }
        }
        $this->fail('the page draws no tabs');
    }

    /**
     * @dataProvider idProvider
     */
    public function testServerPreviewTabs($id)
    {
        $urls = $this->tabUrls('Servers/preview_event.ctp', [
            'event' => ['Event' => ['id' => $id, 'info' => 'x']],
            'server' => ['Server' => ['id' => 3, 'name' => 'remote', 'url' => 'https://remote.example', 'pull' => true]],
        ]);
        $this->assertSame([
            '/misp/servers/previewEventObjects/3/' . rawurlencode($id),
            '/misp/servers/previewEventAttributes/3/' . rawurlencode($id),
        ], $urls);
    }

    /**
     * @dataProvider idProvider
     */
    public function testFeedPreviewTabs($id)
    {
        $urls = $this->tabUrls('Feeds/preview_event.ctp', [
            'event' => ['Event' => ['uuid' => $id, 'info' => 'x']],
            'feed' => ['Feed' => ['id' => 3, 'name' => 'remote', 'provider' => 'x', 'enabled' => true]],
        ]);
        $this->assertSame([
            '/misp/feeds/previewEventObjects/3/' . rawurlencode($id),
            '/misp/feeds/previewEventAttributes/3/' . rawurlencode($id),
        ], $urls);
    }

    /**
     * @dataProvider idProvider
     */
    public function testServerPreviewFetch($id)
    {
        $view = new RemotePreviewUrlsHarness();
        $view->helpers['Form'] = $form = new RemotePreviewUrlsForm();
        $view->render(self::VIEWS . 'Elements/Servers/View/preview_actions.ctp', [
            'baseurl' => '/misp',
            'server' => ['Server' => ['id' => 3]],
            'data' => ['Event' => ['id' => $id]],
        ]);
        $this->assertSame(['/misp/servers/pull/3/' . rawurlencode($id)], $form->urls);
    }

    /**
     * @dataProvider idProvider
     */
    public function testTaxiiObjectsPage($id)
    {
        $view = new RemotePreviewUrlsHarness();
        $html = $view->render(self::VIEWS . 'TaxiiServers/objects_index.ctp', [
            'baseurl' => '/misp',
            'id' => 3,
            'collection_id' => $id,
            'more' => true,
            'next' => $id,
            'data' => [['id' => 'indicator--1']],
        ]);
        $encoded = rawurlencode($id);
        $this->assertStringContainsString('href="/misp/taxiiServers/objectsIndex/3/' . $encoded . '/' . $encoded . '"', $html);
        $urls = [];
        array_walk_recursive($view->elements, function ($value, $key) use (&$urls) {
            if ($key === 'url' || $key === 'item_url') {
                $urls[] = $value;
            }
        });
        $this->assertContains('/misp/taxiiServers/objectView/3/' . $encoded . '/%id%', $urls);
        $this->assertContains('/taxiiServers/objectsIndex/3/' . $encoded, $urls);
    }

    public function testIndexLinks()
    {
        $id = '../../previewEvent/3/7.json';
        $columns = [
            'id' => ['Elements/genericElementsBS5/IndexTable/Fields/id.ctp', ['data_path' => 'Event.id']],
            'uuid' => ['Elements/genericElementsBS5/IndexTable/Fields/uuid.ctp', ['data_path' => 'Event.id']],
            'title' => ['Elements/genericElementsBS5/IndexTable/Fields/event_title.ctp', []],
        ];
        foreach ($columns as $name => list($template, $field)) {
            $html = (new RemotePreviewUrlsHarness())->render(self::VIEWS . $template, [
                'baseurl' => '/misp',
                'row' => ['Event' => ['id' => $id, 'info' => 'x']],
                'field' => $field + ['url' => '/misp/servers/previewEvent/3/%id%'],
            ]);
            $this->assertStringContainsString('href="/misp/servers/previewEvent/3/' . rawurlencode($id) . '"', $html, $name);
        }
    }
}
