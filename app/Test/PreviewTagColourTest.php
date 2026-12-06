<?php
/**
 * Tags in a remote server's or a feed's event preview are shown without
 * being saved, so Tag's colour validation never ran on them: what goes into
 * their style attribute must be a colour.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/ViewTemplateHarness.php';
require_once __DIR__ . '/../View/Helper/TextColourHelper.php';
require_once __DIR__ . '/../Lib/Tools/TagChipTool.php';
require_once __DIR__ . '/../View/Helper/TagChipHelper.php';

class PreviewTagColourTest extends TestCase
{
    const COLOUR = 'red;border:0';

    /** @var ViewTemplateHarness */
    private $view;

    protected function setUp(): void
    {
        $this->view = new ViewTemplateHarness();
        $this->view->helpers['TextColour'] = new TextColourHelper();
        Configure::write('MISP.tagging', true);
    }

    protected function tearDown(): void
    {
        Configure::write('MISP.tagging', null);
    }

    private function tagChip()
    {
        // The chip prints a tag's own colour only for a semantic namespace
        return new class extends TagChipHelper {
            public function semanticNamespaces()
            {
                return ['tlp'];
            }
        };
    }

    private function tag($colour)
    {
        return ['id' => 1, 'name' => 'tlp:clear', 'colour' => $colour];
    }

    private function event($colour)
    {
        return [
            'Event' => [
                'id' => 2,
                'uuid' => '5bd7f6e0-0000-4000-8000-000000000002',
                'info' => 'remote',
                'date' => '2026-11-16',
                'threat_level_id' => 1,
                'analysis' => 0,
                'distribution' => 1,
                'published' => 1,
                'timestamp' => 0,
            ],
            'Orgc' => ['name' => 'remote'],
            'Org' => ['name' => 'remote'],
            'Tag' => [$this->tag($colour)],
        ];
    }

    private function previewVars($colour)
    {
        return [
            'baseurl' => '',
            'event' => $this->event($colour),
            'eventDescriptions' => ['threat_level_id' => ['desc' => ''], 'analysis' => ['desc' => '']],
            'threatLevels' => [1 => 'High'],
            'analysisLevels' => [0 => 'Initial'],
            'distributionLevels' => [1 => 'This community only'],
            'feed' => ['Feed' => ['id' => 3, 'name' => 'feed', 'provider' => 'provider']],
            'server' => ['Server' => ['id' => 4, 'name' => 'server', 'url' => 'https://example.org']],
            'me' => ['Role' => ['perm_site_admin' => false]],
        ];
    }

    private function overview($colour)
    {
        $rows = array_fill_keys(['attribution', 'behaviour', 'classification', 'confidence', 'clusters', 'mitigation'], []);
        $rows['classification'][] = [
            'kind' => 'tag', 'level' => 'event', 'count' => 0, 'key' => 'tlp', 'tag' => ['Tag' => $this->tag($colour)],
        ];
        return ['context' => $rows, 'inObjects' => [], 'profileName' => null, 'profileId' => null, 'markings' => []];
    }

    /** The Context card the preview page hands its overview to, rendered as served. */
    private function tagsRow($template, $colour)
    {
        $vars = $this->previewVars($colour) + ['previewOverview' => $this->overview($colour)];
        $this->view->render($template, $vars);
        foreach ($this->view->elements as [$name, $data]) {
            foreach ($data['tabs'] ?? [] as $tab) {
                foreach ($tab['left'] ?? [] as $left) {
                    if (is_array($left) && ($left['element'] ?? '') === 'Events/View/overview_facts') {
                        $overview = $left['params']['overview'];
                        $this->assertSame($vars['previewOverview'], $overview);
                        return $this->view->render('Themed/Overmind/Elements/Events/View/overview_context.ctp', [
                            'baseurl' => '',
                            'event' => $vars['event'],
                            'rows' => $overview['context'],
                            'inObjects' => $overview['inObjects'],
                            'rolledUp' => true,
                            'profileName' => null,
                            'profileId' => null,
                            'readOnly' => true,
                        ]);
                    }
                }
            }
        }
        $this->fail("$template: the overview is not handed to the Context card");
    }

    public function previews()
    {
        return [
            'feed event' => ['Themed/Overmind/Feeds/preview_event.ctp'],
            'server event' => ['Themed/Overmind/Servers/preview_event.ctp'],
        ];
    }

    /**
     * @dataProvider previews
     */
    public function testEventTags($template)
    {
        $this->view->helpers['TagChip'] = $this->tagChip();
        $html = $this->tagsRow($template, self::COLOUR);
        $this->assertStringContainsString('hg-chip', $html);
        $this->assertStringNotContainsString('border:0', $html);
        $this->assertStringNotContainsString('--hg-c:', $html);

        $this->view->elements = [];
        $this->assertStringContainsString('--hg-c:#3300ff', $this->tagsRow($template, '#3300ff'));
    }

    public function sources()
    {
        return [
            'server' => ['server', ['Server' => ['id' => 4]]],
            'feed' => ['feed', ['Feed' => ['id' => 3]]],
        ];
    }

    /**
     * @dataProvider sources
     */
    public function testAttributeTags($key, $source)
    {
        $this->view->helpers['TagChip'] = $this->tagChip();
        $vars = [
            'baseurl' => '',
            'attributeId' => 5,
            'isAclTagger' => false,
            'tagAccess' => false,
            $key => $source,
        ];
        $html = $this->view->render('Themed/Overmind/Elements/ajaxAttributeTags.ctp',
            $vars + ['attributeTags' => [['Tag' => $this->tag(self::COLOUR)]]]);
        $this->assertStringContainsString('hg-chip', $html);
        $this->assertStringNotContainsString('border:0', $html);
        $this->assertStringNotContainsString('--hg-c:', $html);

        $html = $this->view->render('Themed/Overmind/Elements/ajaxAttributeTags.ctp',
            $vars + ['attributeTags' => [['Tag' => $this->tag('#3300ff')]]]);
        $this->assertStringContainsString('--hg-c:#3300ff', $html);
    }

    public function testOvermindBadge()
    {
        $this->view->helpers['TagChip'] = $this->tagChip();
        $render = function ($colour) {
            return $this->view->render('Themed/Overmind/Elements/genericElementsBS5/Badges/tag.ctp', [
                'tag' => $this->tag($colour),
                'local' => false,
                'hiddenClass' => '',
            ]);
        };

        $html = $render(self::COLOUR);
        $this->assertStringContainsString('hg-chip', $html);
        $this->assertStringNotContainsString('border:0', $html);
        $this->assertStringNotContainsString('--hg-c:', $html);
        $this->assertStringContainsString('--hg-c:#0088cc"', $render(''));
        $this->assertStringContainsString('--hg-c:#3300ff"', $render('#3300ff'));
    }
}
