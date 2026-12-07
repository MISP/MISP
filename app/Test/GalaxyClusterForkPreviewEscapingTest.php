<?php
/**
 * The fork form previews the forked cluster: an array field such as `authors`
 * is a JSON object whose keys the cluster's creator chooses, so the preview
 * escapes the whole JSON text, not just its values.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/ViewTemplateHarness.php';
require_once __DIR__ . '/../Lib/Tools/JsonTool.php';

class GalaxyClusterForkPreviewEscapingTest extends TestCase
{
    const KEY = '<b data-n29="1">k</b>';

    private function authors()
    {
        return [self::KEY => 'v<i>', 'n' => [self::KEY => 1], 'list' => ['a', 'b']];
    }

    /** @return array [preview html, page html] */
    private function render()
    {
        $view = new ViewTemplateHarness();
        $html = $view->render('GalaxyClusters/add.ctp', [
            'baseurl' => '',
            'action' => 'add',
            'galaxy_id' => 1,
            'distributionLevels' => [],
            'initialDistribution' => 0,
            'sharingGroups' => [],
            'forkedCluster' => ['GalaxyCluster' => ['id' => 5, 'value' => 'x', 'authors' => $this->authors()]],
            'forkedClusterMeta' => ['value' => 'x', 'authors' => $this->authors()],
        ]);
        $preview = null;
        array_walk_recursive($view->elements, function ($value) use (&$preview) {
            if (is_string($value) && strpos($value, 'fork_galaxy_preview') !== false) {
                $preview = $value;
            }
        });
        $this->assertNotNull($preview, 'no fork preview');
        return [$preview, $html];
    }

    public function testAuthorsKeysAreText()
    {
        [$preview] = $this->render();

        $this->assertStringNotContainsString('<b data-n29', $preview);
        $dom = new DOMDocument();
        @$dom->loadHTML('<?xml encoding="UTF-8"><body>' . $preview . '</body>');
        $xpath = new DOMXPath($dom);
        $this->assertSame(0, $xpath->query('//*[@data-n29]')->length);
        $json = $xpath->query('//div[@data-toggle="json"]')->item(0)->textContent;
        $this->assertSame($this->authors(), json_decode($json, true));
    }

    public function testForkedClusterScriptIsScriptSafe()
    {
        [, $html] = $this->render();

        $this->assertSame(1, preg_match('/var forkedCluster = (.*);$/m', $html, $match));
        $this->assertNotRegExp('/[<>&\']/', $match[1]);
        $this->assertSame($this->authors(), json_decode($match[1], true)['GalaxyCluster']['authors']);
    }
}
