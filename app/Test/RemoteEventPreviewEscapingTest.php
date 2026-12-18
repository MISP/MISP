<?php
/**
 * The feed and server event previews print remote JSON that nothing has
 * validated, uuids and ids included: each must come out escaped, and one
 * inside an inline handler must reach the script as a string literal, or be
 * int-cast. Each test renders an element the previews serve.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/ViewTemplateHarness.php';
if (!class_exists('Hash', false)) {
    require_once __DIR__ . '/../Lib/cakephp/lib/Cake/Utility/Hash.php';
}

class RemoteEventPreviewEscapingTest extends TestCase
{
    const REMOTE = "x'\"<i>y";

    /** @var ViewTemplateHarness */
    private $view;

    protected function setUp(): void
    {
        $this->view = new ViewTemplateHarness();
    }

    private function remoteAttribute($key)
    {
        return [
            $key => self::REMOTE,
            'type' => 'ip-src',
            'category' => 'Network activity',
            'value' => '192.0.2.1',
            'comment' => '',
            'to_ids' => false,
            'deleted' => false,
            'distribution' => 0,
            'object_relation' => null,
            'timestamp' => 0,
            'Tag' => [],
            'objectType' => 'attribute',
        ];
    }

    private function remoteObject($key)
    {
        return [
            $key => self::REMOTE,
            'name' => 'domain-ip',
            'meta-category' => 'network',
            'description' => '',
            'template_version' => 1,
            'template_uuid' => '43b3b146-77eb-4931-b4cc-b66c60f28734',
            'timestamp' => 0,
            'distribution' => 0,
            'Attribute' => [],
            'ObjectReference' => [[
                'id' => self::REMOTE,
                'uuid' => self::REMOTE,
                'relationship_type' => 'related-to',
                'referenced_id' => self::REMOTE,
                'referenced_uuid' => self::REMOTE,
                'Object' => ['uuid' => self::REMOTE, 'name' => 'file'],
            ]],
            'referenced_by' => ['object' => [[
                'id' => self::REMOTE,
                'uuid' => self::REMOTE,
                'relationship_type' => 'related-to',
                'meta-category' => 'file',
                'name' => 'file',
            ]]],
        ];
    }

    private function render($template, array $vars)
    {
        return $this->view->render($template, $vars + [
            'currentUri' => '/servers/previewEvent/1/2',
            'fieldCount' => 10,
            'distributionLevels' => [0 => 'Your organisation only'],
        ]);
    }

    private function assertEscaped($html)
    {
        $this->assertStringContainsString(h(self::REMOTE), $html);
        $this->assertStringNotContainsString('<i>', $html);
    }

    /** The inline handlers of $html, as the script will read them. */
    private function handlers($html)
    {
        preg_match_all('/\son[a-z]+="([^"]*)"/i', $html, $matches);
        return array_map(function ($handler) {
            return html_entity_decode($handler, ENT_QUOTES | ENT_HTML5, 'UTF-8');
        }, $matches[1]);
    }

    public function objectRowProvider()
    {
        return [
            'table cell' => ['Elements/Objects/index_object_cell.ctp', function ($object) {
                return ['object' => $object];
            }],
            'card' => ['Elements/Objects/index_card_tile.ctp', function ($object) {
                return ['row' => ['Object' => $object], 'sections' => []];
            }],
        ];
    }

    /**
     * An object row's id is int-cast where it names the row to expand: the
     * remote string is never printed, and no handler carries it.
     *
     * @dataProvider objectRowProvider
     */
    public function testObjectRowsCastTheRemoteIdToAnInt($template, $vars)
    {
        $html = $this->render($template, $vars($this->remoteObject('id')));
        $this->assertStringContainsString('data-oi-expand="0"', $html);
        $this->assertStringNotContainsString(self::REMOTE, $html);
        $this->assertStringNotContainsString(h(self::REMOTE), $html);
        $this->assertStringNotContainsString('<i>', $html);
        $this->assertSame([], $this->handlers($html));
    }

    /** A remote attribute's id and uuid reach no enrichment hover and no picture URL. */
    public function testRemoteAttributeValueUsesNoRemoteId()
    {
        $previous = Configure::read('Plugin.Enrichment_hover_enable');
        Configure::write('Plugin.Enrichment_hover_enable', true);
        try {
            $render = function ($id, $type, $remote) {
                return $this->render('Elements/genericElementsBS5/IndexTable/Fields/attribute_value.ctp', [
                    'row' => ['Attribute' => ['id' => $id, 'type' => $type, 'value' => 'a.png'] + $this->remoteAttribute('uuid')],
                    'field' => ['data_path' => 'Attribute', 'remote' => $remote],
                    'viewMode' => 'card',
                    'me' => ['Role' => ['perm_add' => 1]],
                    'baseurl' => '/misp',
                ]);
            };
            // A numeric id is what the hover and the picture would use.
            $this->assertStringContainsString('data-hover-enrichment-id="7"', $render('7', 'ip-src', false));
            foreach (['7', self::REMOTE] as $id) {
                foreach (['ip-src', 'attachment'] as $type) {
                    $html = $render($id, $type, true);
                    $this->assertStringNotContainsString(self::REMOTE, $html);
                    $this->assertStringNotContainsString(h(self::REMOTE), $html);
                    $this->assertStringNotContainsString('data-hover-enrichment-id', $html);
                    $this->assertStringNotContainsString('viewPicture', $html);
                }
            }
        } finally {
            Configure::write('Plugin.Enrichment_hover_enable', $previous);
        }
    }

    /** The remote object preview draws each object's foot (Objects/object_index_detail). */
    public function testOvermindObjectFootCopiesTheRemoteUuidAsAString()
    {
        $html = $this->render(
            'Elements/Objects/object_foot.ctp',
            ['object' => $this->remoteObject('uuid')]
        );
        $this->assertEscaped($html);
        $copies = array_values(array_filter($this->handlers($html), function ($handler) {
            return strpos($handler, 'copyValueToClipboard(') === 0;
        }));
        $this->assertCount(1, $copies);
        $this->assertStringStartsWith('copyValueToClipboard(' . json_encode(self::REMOTE) . ', ', $copies[0]);
    }

    public function analystDataProvider()
    {
        return [
            'none yet' => [[]],
            'with a note' => [['Note' => [['uuid' => 'n']]]],
        ];
    }

    /**
     * @dataProvider analystDataProvider
     */
    public function testOvermindPreviewAnalystDataOpensTheRemoteUuidAsAString(array $data)
    {
        $html = $this->render(
            'Elements/genericElementsBS5/IndexTable/Fields/analyst_data_badges.ctp',
            [
                'baseurl' => '/misp',
                'row' => $this->remoteAttribute('uuid') + $data,
                'field' => [
                    'note_path' => 'Note',
                    'opinion_path' => 'Opinion',
                    'relationship_path' => 'Relationship',
                    'relationship_inbound_path' => 'RelationshipInbound',
                    'uuid_path' => 'uuid',
                    'object_type' => 'Attribute',
                ],
            ]
        );
        $this->assertStringNotContainsString('<i>', $html);
        $url = '/misp/analystData/viewForObject/Attribute/' . rawurlencode(self::REMOTE);
        $this->assertSame(
            ['event.preventDefault(); event.stopPropagation(); openModal(' . json_encode($url) . ');'],
            $this->handlers($html)
        );
    }
}
