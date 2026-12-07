<?php
/**
 * popoverStartup() (misp.js) renders a popover's data-content as HTML, so a
 * value printed there is escaped twice: the attribute is decoded once by the
 * browser, and what it decodes to must still be text to the popover.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/ViewTemplateHarness.php';

class FeedFreetextPreviewEscapingTest extends TestCase
{
    const FOREIGN = "x'\"<i>y</i>&amp;";

    /** @var ViewTemplateHarness */
    private $view;

    protected function setUp(): void
    {
        $this->view = new ViewTemplateHarness();
        $this->view->helpers['request'] = (object)['named' => []];
    }

    /** Each data-content of $html, as the popover receives it. */
    private function popoverContents($html)
    {
        preg_match_all('/data-content="([^"]*)"/', $html, $matches);
        return array_map(function ($content) {
            return html_entity_decode(
                $content,
                ENT_QUOTES | ENT_HTML5,
                'UTF-8'
            );
        }, $matches[1]);
    }

    private function renderFreetextIndex(array $infos)
    {
        $warnings = [];
        set_error_handler(function ($no, $message) use (&$warnings) {
            $warnings[] = $message;
            return true;
        });
        try {
            $html = $this->view->render('Feeds/freetext_index.ctp', [
                'feed' => [
                    'Feed' => [
                        'id' => 1,
                        'name' => 'feed',
                        'distribution' => 0,
                        'sharing_group_id' => 0,
                    ],
                ],
                'attributes' => [[
                    'category' => 'Network activity',
                    'default_type' => 'ip-src',
                    'value' => '192.0.2.1',
                    'to_ids' => true,
                    'correlations' => [12, 13],
                ]],
                'correlatingEventInfos' => $infos,
                'baseurl' => '',
                'distributionLevels' => [0 => 'Your organisation only'],
            ]);
        } finally {
            restore_error_handler();
        }
        $this->assertSame([], $warnings);
        return $html;
    }

    public function testCorrelatingEventInfoIsTextInThePopover()
    {
        $html = $this->renderFreetextIndex([
            12 => self::FOREIGN,
            13 => self::FOREIGN,
        ]);
        $this->assertSame(
            [h(self::FOREIGN), h(self::FOREIGN)],
            $this->popoverContents($html)
        );
        $this->assertStringContainsString('href="/events/view/12"', $html);
        $this->assertStringContainsString('href="/events/view/13"', $html);
    }

    public function testMissingEventInfoIsEmpty()
    {
        $html = $this->renderFreetextIndex([12 => 'known']);
        $this->assertSame(['known', ''], $this->popoverContents($html));
        $this->assertStringContainsString('href="/events/view/13"', $html);
    }

    public static function comparisonMatrices()
    {
        $feed = function ($id) {
            return ['Feed' => [
                'id' => $id,
                'name' => self::FOREIGN,
                'provider' => self::FOREIGN,
                'url' => self::FOREIGN,
                'is_misp_server' => false,
                'ComparedFeed' => [
                    [
                        'id' => 1,
                        'overlap_percentage' => 0,
                        'overlap_count' => 0,
                    ],
                    [
                        'id' => 2,
                        'overlap_percentage' => 40,
                        'overlap_count' => 4,
                    ],
                ],
            ]];
        };
        $server = function ($id) {
            return ['Server' => [
                'id' => $id,
                'name' => self::FOREIGN,
                'url' => self::FOREIGN,
                'events_count' => 10,
            ]];
        };
        $overlap = [
            1 => [1 => ['percentage' => 0, 'events' => 0]],
            2 => [1 => ['percentage' => 40, 'events' => 4]],
        ];
        $overlap[1][2] = $overlap[2][1];
        $overlap[2][2] = $overlap[1][1];
        return [
            'feeds' => ['Feeds/compare_feeds.ctp', [
                'feeds' => [$feed(1), $feed(2)],
                'isSiteAdmin' => true,
                'hostOrgUser' => true,
                'baseurl' => '',
            ]],
            'servers' => ['Servers/compare_servers.ctp', [
                'servers' => [$server(1), $server(2)],
                'overlap' => $overlap,
            ]],
        ];
    }

    /**
     * Other tests define a __() that treats "1% of" as a conversion; the
     * harness's own __() reads it as Cake does.
     *
     * @dataProvider comparisonMatrices
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testComparisonPopoversKeepNamesAsText($template, $vars)
    {
        $contents = $this->popoverContents(
            $this->view->render($template, $vars)
        );
        // Two header cells, two row headers and four overlap cells.
        $this->assertCount(8, $contents);
        foreach ($contents as $content) {
            $this->assertStringContainsString(h(self::FOREIGN), $content);
            $this->assertStringNotContainsString('<i>', $content);
        }
        $this->assertStringContainsString(
            "<span class='bold blue'>" . h(self::FOREIGN) . '</span>',
            $contents[0]
        );
    }
}
