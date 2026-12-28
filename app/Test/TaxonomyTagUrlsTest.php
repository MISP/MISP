<?php
/**
 * A taxonomy tag's name can hold a / (crowdsec:behavior="pop3/imap-bruteforce"),
 * which Apache refuses in a path: the Tags tab sends names and search terms in
 * the query string.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/ViewTemplateHarness.php';
if (!class_exists('Hash', false)) {
    require_once __DIR__ . '/../Lib/cakephp/lib/Cake/Utility/Hash.php';
}
require_once __DIR__ . '/../Lib/Tools/IndexFacetFilters.php';
require_once __DIR__ . '/../Lib/Tools/TaxonomyTagFilters.php';

class TaxonomyTagUrlsTest extends TestCase
{
    const VIEWS = '';
    const TAG = 'crowdsec:behavior="pop3/imap-bruteforce"';

    private function scaffold()
    {
        $view = new ViewTemplateHarness();
        $view->render(self::VIEWS . 'Elements/Taxonomies/View/taxonomies_tags.ctp', [
            'taxonomy' => ['id' => 3, 'enabled' => true],
            'id' => 3,
            'entries' => [],
            'baseurl' => '/misp',
            'isAclTagger' => true,
        ]);
        foreach ($view->elements as list($name, $data)) {
            if ($name === 'genericElementsBS5/IndexTable/scaffold') {
                return $data['scaffold_data']['data'];
            }
        }
        $this->fail('the tab draws no index');
    }

    public function testTagActionsSendTheNameInTheQuery()
    {
        $modals = [];
        foreach ($this->scaffold()['fields'] as $field) {
            foreach ($field['actions'] ?? [] as $action) {
                if (($action['type'] ?? '') === 'modal') {
                    unset($action['requirement']);
                    $modals[] = $action;
                }
            }
        }
        $this->assertCount(4, $modals);
        $html = (new ViewTemplateHarness())->render(self::VIEWS . 'Elements/genericElementsBS5/IndexTable/Fields/row_actions.ctp', [
            'row' => ['tag' => self::TAG, 'existing_tag' => ['id' => 5, 'Tag' => ['id' => 5]]],
            'field' => ['data_path' => 'existing_tag.Tag.id', 'actions' => $modals],
            'baseurl' => '/misp',
            'isSiteAdmin' => true,
            'me' => [],
        ]);
        preg_match_all('/openModal\(("[^"]*")/', html_entity_decode($html, ENT_QUOTES | ENT_HTML5, 'UTF-8'), $matches);
        $this->assertCount(4, $matches[1]);
        foreach ($matches[1] as $literal) {
            $url = json_decode($literal);
            list($path, $queryString) = explode('?', $url, 2) + [1 => ''];
            parse_str($queryString, $query);
            $this->assertSame(self::TAG, $query['name'] ?? null, $url);
            $this->assertStringNotContainsStringIgnoringCase('%2F', $path);
        }
    }

    public function testTheSearchTravelsInTheQuery()
    {
        $this->assertSame('query', $this->scaffold()['filter_bar']['transport'] ?? null);
    }
}
