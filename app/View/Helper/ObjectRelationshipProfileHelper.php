<?php
App::uses('AppHelper', 'View/Helper');
App::uses('EventCardTool', 'Tools/EventOverview');

/**
 * The pieces the object relationships index draws in both its card
 * (ObjectRelationships/index_card) and its table: highlighted or not, from
 * the library or custom, its version, its formats and where it is used. Styled by
 * object-relationships-index.css (.ork-*), on the events index's card
 * tokens.
 */
class ObjectRelationshipProfileHelper extends AppHelper
{
    // Adding or editing a relationship stamps its version with the time.
    const STAMPED = 100000000;

    const USAGE = [
        'object_reference' => ['misp-icon misp-icon-object misp-simple text-object', '%s object reference', '%s object references'],
        'tag_relationship' => ['misp-icon misp-icon-tag misp-simple text-tag', '%s tag relationship', '%s tag relationships'],
        'analyst_relationship' => ['fas fa-diagram-project text-correlation', '%s analyst relationship', '%s analyst relationships'],
    ];

    /**
     * The table's name cell: the name, Custom when it is, the description
     * under it.
     */
    public function identity(array $relationship, array $library)
    {
        $description = trim((string)($relationship['description'] ?? ''));
        return sprintf(
            '<span class="ork-id"><span class="ork-id-line"><span class="ork-id-name">%s</span>%s</span>%s</span>',
            h($relationship['name'] ?? ''),
            $this->custom($relationship, $library),
            $description === '' ? '' : sprintf('<span class="ork-id-desc" title="%s">%s</span>', h($description), h($description))
        );
    }

    public function highlighted(array $relationship)
    {
        if (empty($relationship['highlighted'])) {
            return '';
        }
        return sprintf(
            '<span class="ork-state is-hl" title="%s"><i class="fas fa-highlighter" aria-hidden="true"></i>%s</span>',
            h(__('Offered first when picking a relationship')),
            h(__('Highlighted'))
        );
    }

    /**
     * @param array $relationship
     * @param array $library ObjectRelationship::library()
     * @return bool
     */
    public function isCustom(array $relationship, array $library)
    {
        return !isset($library['names'][(string)($relationship['name'] ?? '')]);
    }

    public function custom(array $relationship, array $library)
    {
        if (!$this->isCustom($relationship, $library)) {
            return '';
        }
        return sprintf(
            '<span class="ork-state is-custom" title="%s"><i class="fas fa-pen-ruler" aria-hidden="true"></i>%s</span>',
            h(__('Created on this instance, not shipped by the misp-objects library')),
            h(__('Custom'))
        );
    }

    /**
     * Where it comes from and which version it is: the library's version
     * number, or when it was last added or edited here.
     *
     * @param array $relationship
     * @param array $library ObjectRelationship::library()
     * @return string
     */
    public function origin(array $relationship, array $library)
    {
        $version = (int)($relationship['version'] ?? 0);
        $custom = $this->isCustom($relationship, $library);
        $source = $custom ? __('Custom') : __('misp-objects library');
        if ($version >= self::STAMPED) {
            return sprintf(
                '<span class="ork-origin" title="%s">%s · %s</span>',
                h(__('Last saved on %s', date('Y-m-d H:i', $version))),
                h($source),
                h(__('edited %s', EventCardTool::ago($version, time())))
            );
        }
        $out = sprintf('<span class="ork-origin">%s</span>', h($source))
            . $this->_View->element('genericElementsBS5/Badges/version', ['version' => $version]);
        $shipped = $library['version'] ?? null;
        if (!$custom && $shipped !== null && $shipped > $version) {
            $out .= sprintf(
                '<span class="ork-behind" title="%s"><i class="fas fa-arrow-up" aria-hidden="true"></i>%s</span>',
                h(__('Version %s is shipped; this instance has version %s. Updating the object templates loads it.', $shipped, $version)),
                h(__('v%s shipped', $shipped))
            );
        }
        return $out;
    }

    /**
     * @param array $relationship
     * @return string[]
     */
    public function formatList(array $relationship)
    {
        $formats = $relationship['format'] ?? [];
        if (!is_array($formats)) {
            $formats = JsonTool::decode((string)$formats, true) ?: [];
        }
        return array_values(array_filter(array_map('strval', $formats), 'strlen'));
    }

    /**
     * Its formats as chips; empty when it declares none.
     */
    public function formats(array $relationship)
    {
        $formats = $this->formatList($relationship);
        $chips = '';
        foreach ($formats as $format) {
            $chips .= '<span class="dk-chip is-mit"><span>' . h($format) . '</span></span>';
        }
        return $chips === '' ? '' : sprintf('<span class="ork-lane" title="%s">%s</span>', h(implode(', ', $formats)), $chips);
    }

    /**
     * One usage count in the table, as the events index draws its counts:
     * the number alone, a muted 0.
     *
     * @param array $relationship
     * @param string $kind object_reference|tag_relationship|analyst_relationship
     * @return string
     */
    public function usageCount(array $relationship, $kind)
    {
        [, $one, $many] = self::USAGE[$kind];
        $count = (int)($relationship['usage'][$kind] ?? 0);
        if (!$count) {
            return sprintf('<span class="ork-zero" title="%s">0</span>', h(__n($one, $many, 0, 0)));
        }
        return sprintf('<span title="%s">%s</span>', h(__n($one, $many, $count, number_format($count))), h(EventCardTool::compactCount($count)));
    }

    /**
     * The table heading of a usage count: its icon, its name as a tooltip.
     */
    public function usageHeader($kind)
    {
        return '<span class="ork-hicon"><i class="' . h(self::USAGE[$kind][0]) . '" aria-hidden="true"></i></span>';
    }

    /**
     * How many times one kind of record uses it.
     *
     * @param array $relationship with usage, as ObjectRelationshipsController::index() sets it
     * @param string $kind object_reference|tag_relationship|analyst_relationship
     * @return string
     */
    public function usage(array $relationship, $kind)
    {
        [$icon, $one, $many] = self::USAGE[$kind];
        $count = (int)($relationship['usage'][$kind] ?? 0);
        return sprintf(
            '<span class="dk-n ork-use%s" title="%s"><i class="%s" aria-hidden="true"></i><b>%s</b></span>',
            $count ? '' : ' is-zero',
            h(__n($one, $many, $count, $count)),
            h($icon),
            h(EventCardTool::compactCount($count))
        );
    }
}
