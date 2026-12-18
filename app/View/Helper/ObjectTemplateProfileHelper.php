<?php
App::uses('AppHelper', 'View/Helper');

/**
 * An object template's meta-category, and the pieces the object templates
 * index draws in both its card (ObjectTemplates/index_card) and its table:
 * active or not, where it comes from, its version against the library's,
 * its requirements and its attributes. Styled by object-templates-index.css
 * (.otk-*), on the events index's card tokens.
 */
class ObjectTemplateProfileHelper extends AppHelper
{
    const META_ICONS = [
        'climate' => 'fa-cloud-sun-rain',
        'detection' => 'fa-shield-halved',
        'file' => 'fa-file',
        'financial' => 'fa-building-columns',
        'followthemoney' => 'fa-money-bill-transfer',
        'health' => 'fa-heart-pulse',
        'internal' => 'fa-gear',
        'iot' => 'fa-microchip',
        'marine' => 'fa-anchor',
        'misc' => 'fa-shapes',
        'mobile' => 'fa-mobile-screen-button',
        'network' => 'fa-network-wired',
        'threat-hunting' => 'fa-crosshairs',
        'transport' => 'fa-truck',
        'vulnerability' => 'fa-bug',
    ];

    const META_LABELS = [
        'followthemoney' => 'Follow the money',
        'iot' => 'IoT',
    ];

    public function metaIcon($meta)
    {
        return 'fas ' . (self::META_ICONS[(string)$meta] ?? 'fa-cube');
    }

    public function metaLabel($meta)
    {
        $meta = (string)$meta;
        return self::META_LABELS[$meta] ?? ucfirst(str_replace(['-', '_'], ' ', $meta));
    }

    /**
     * Every known meta-category's icon and label, for a client that draws
     * them (the workspace's object popover).
     *
     * @return array<string, string[]> meta-category => [icon, label]
     */
    public function metaCategories()
    {
        $out = [];
        foreach (array_keys(self::META_ICONS) as $meta) {
            $out[$meta] = [$this->metaIcon($meta), $this->metaLabel($meta)];
        }
        return $out;
    }

    /**
     * The meta-category's icon and label (Elements/Objects/meta_category).
     */
    public function family($meta)
    {
        $meta = (string)$meta;
        if ($meta === '') {
            return '';
        }
        return sprintf(
            '<span class="ov-obj-family" title="%s"><i class="%s" aria-hidden="true"></i><span class="ov-obj-family-label">%s</span></span>',
            h(__('Meta-category: %s', $meta)),
            h($this->metaIcon($meta)),
            h($this->metaLabel($meta))
        );
    }

    /**
     * The template's tile: its meta-category's icon on the object colour.
     */
    public function tile(array $template)
    {
        $meta = (string)($template['meta-category'] ?? '');
        return sprintf(
            '<span class="otk-tile" title="%s"><i class="%s" aria-hidden="true"></i></span>',
            h(__('Meta-category: %s', $meta === '' ? __('none') : $meta)),
            h($this->metaIcon($meta))
        );
    }

    /**
     * The table's name cell: the name linked to the template, Custom when it
     * is, the description under it.
     */
    public function identity(array $template, $url)
    {
        $description = trim((string)($template['description'] ?? ''));
        return sprintf(
            '<span class="otk-id%s"><span class="otk-id-line"><a class="otk-id-name" href="%s">%s</a>%s</span>%s</span>',
            empty($template['active']) ? ' is-off' : '',
            h($url),
            h($template['name'] ?? ''),
            $this->custom($template),
            $description === '' ? '' : sprintf('<span class="otk-id-desc" title="%s">%s</span>', h($description), h($description))
        );
    }

    public function state(array $template)
    {
        if (!empty($template['active'])) {
            return sprintf(
                '<span class="otk-state is-on" title="%s"><i class="fas fa-power-off" aria-hidden="true"></i>%s</span>',
                h(__('Offered when adding an object')),
                h(__('Active'))
            );
        }
        return sprintf(
            '<span class="otk-state is-off" title="%s"><i class="fas fa-power-off" aria-hidden="true"></i>%s</span>',
            h(__('Not offered when adding an object')),
            h(__('Inactive'))
        );
    }

    public function custom(array $template)
    {
        if (!empty($template['fixed'])) {
            return '';
        }
        return sprintf(
            '<span class="otk-state is-custom" title="%s"><i class="fas fa-pen-ruler" aria-hidden="true"></i>%s</span>',
            h(__('Created on this instance, not installed from the misp-objects library')),
            h(__('Custom'))
        );
    }

    /**
     * Who provides it, drawn as every index draws an organisation: MISP for
     * a library template, its organisation for a custom one.
     *
     * @param array $row an ObjectTemplate row with its Organisation
     * @return string
     */
    public function source(array $row)
    {
        $template = $row['ObjectTemplate'] ?? [];
        if (!empty($template['fixed'])) {
            // No local record: the name finds the MISP logo, as for MISP's generic organisation
            $badge = [
                'org' => ['name' => 'MISP'],
                'orgTitle' => __('Shipped with MISP, from the misp-objects library'),
                'orgGrade' => false,
            ];
        } elseif (!empty($row['Organisation']['name'])) {
            $badge = [
                'org' => $row['Organisation'],
                'orgTitle' => __('Created by %s', $row['Organisation']['name']),
            ];
        } else {
            $badge = [
                'orgName' => __('This instance'),
                'orgTitle' => __('Created on this instance'),
            ];
        }
        return $this->_View->element('genericElementsBS5/Badges/organisation', $badge);
    }

    /**
     * Its version, then the library's when that one is newer.
     *
     * @param array $template
     * @param int|null $shipped
     * @return string
     */
    public function version(array $template, $shipped = null)
    {
        $installed = (int)($template['version'] ?? 0);
        $out = $this->_View->element('genericElementsBS5/Badges/version', [
            'version' => $installed,
            'title' => __('Version %s', $installed),
        ]);
        if ($shipped !== null && $shipped > $installed) {
            $out .= sprintf(
                '<span class="otk-behind" title="%s"><i class="fas fa-arrow-up" aria-hidden="true"></i>%s</span>',
                h(__('Version %s is shipped; this instance has version %s. Update Objects loads it.', $shipped, $installed)),
                h(__('v%s shipped', $shipped))
            );
        }
        return $out;
    }

    /**
     * @param array $template
     * @param string $group required|requiredOneOf
     * @return string[]
     */
    public function requirementList(array $template, $group)
    {
        $relations = (array)($template['requirements'][$group] ?? []);
        return array_values(array_filter(array_map('strval', $relations), 'strlen'));
    }

    /**
     * One requirement group as a lane of chips: every one of `required`
     * must be filled, at least one of `requiredOneOf`. The chips that do not
     * fit go behind a +N (events-index-cards.js), which opens every
     * requirement of the template from requirementsPopover().
     *
     * @param array $template
     * @param string $group required|requiredOneOf
     * @param string $class the lane's class: dk-ctx on a card, te-ctx in the table
     * @param string $tag the lane's element
     * @return string empty when the group is
     */
    public function requirementLane(array $template, $group, $class = 'te-ctx', $tag = 'div')
    {
        $relations = $this->requirementList($template, $group);
        if (empty($relations)) {
            return '';
        }
        return sprintf(
            '<%s class="%s" data-dk-lane="requirements" aria-label="%s">%s%s</%s>',
            $tag,
            h($class),
            h($this->groupLabel($group)),
            $this->requirementChips($relations, $group),
            sprintf(
                '<button type="button" class="dk-more" data-dk-lane="requirements" aria-haspopup="dialog" aria-expanded="false" aria-label="%s" hidden></button>',
                h(__('Requirements: show all'))
            ),
            $tag
        );
    }

    /**
     * Every requirement of the template, grouped, in the template the
     * popover of a requirement lane clones.
     */
    public function requirementsPopover(array $template)
    {
        $groups = '';
        foreach (['required', 'requiredOneOf'] as $group) {
            $relations = $this->requirementList($template, $group);
            if (empty($relations)) {
                continue;
            }
            $groups .= sprintf(
                '<div class="otk-pop-g"><span class="otk-pop-l">%s <small>%s</small></span><span class="otk-pop-gloss">%s</span><div class="otk-pop-chips">%s</div></div>',
                h($this->groupLabel($group)),
                count($relations),
                h($group === 'required' ? __('Every one of these must be filled') : __('One of these is enough')),
                $this->requirementChips($relations, $group)
            );
        }
        if ($groups === '') {
            return '';
        }
        return sprintf(
            '<template class="dk-ctx-tpl"><div class="dk-pop-in otk-pop"><div class="dk-pop-head"><b title="%s">%s</b>'
                . '<button type="button" class="dk-pop-x" data-dk-close aria-label="%s"><i class="fas fa-xmark"></i></button></div>'
                . '<section class="dk-pop-sec" data-dk-lane="requirements"><h4><i class="fas fa-list-check" aria-hidden="true"></i>%s</h4>%s</section></div></template>',
            h($template['name'] ?? ''),
            h($template['name'] ?? ''),
            h(__('Close')),
            h(__('Requirements')),
            $groups
        );
    }

    private function groupLabel($group)
    {
        return $group === 'required' ? __('Required') : __('One of');
    }

    private function requirementChips(array $relations, $group)
    {
        $tone = $group === 'required' ? 'is-required' : 'is-oneof';
        $chips = '';
        foreach ($relations as $relation) {
            $chips .= '<span class="dk-chip otk-req ' . $tone . '"><span>' . h($relation) . '</span></span>';
        }
        return $chips;
    }

    /**
     * The table's attribute count, as the events index draws its counts: the
     * number alone, linked to the element index, a muted 0.
     *
     * @param array $fact ObjectTemplate::indexFacts() for the template
     * @param string|null $url
     * @return string
     */
    public function attributeCount(array $fact, $url = null)
    {
        $count = (int)($fact['count'] ?? 0);
        if (!$count) {
            return sprintf('<span class="otk-zero" title="%s">0</span>', h(__('No attribute')));
        }
        $types = (int)($fact['types'] ?? 0);
        $title = __n('%s attribute', '%s attributes', $count, $count)
            . ($types ? ' · ' . __n('%s type', '%s types', $types, $types) : '');
        if (!$url) {
            return sprintf('<span title="%s">%s</span>', h($title), h(number_format($count)));
        }
        return sprintf('<a class="otk-count" href="%s" title="%s">%s</a>', h($url), h($title), h(number_format($count)));
    }

    /**
     * How many attributes it defines, linked to its element index.
     *
     * @param array $fact ObjectTemplate::indexFacts() for the template
     * @param string|null $url
     * @return string
     */
    public function attributes(array $fact, $url = null)
    {
        $count = (int)($fact['count'] ?? 0);
        $types = (int)($fact['types'] ?? 0);
        $title = __n('%s attribute', '%s attributes', $count, $count)
            . ($types ? ' · ' . __n('%s type', '%s types', $types, $types) : '');
        $inner = '<i class="misp-icon misp-icon-attribute misp-simple" aria-hidden="true"></i><b>' . h(number_format($count)) . '</b>';
        if ($count && $url) {
            return sprintf('<a class="dk-n otk-attrs" href="%s" title="%s">%s</a>', h($url), h($title), $inner);
        }
        return sprintf('<span class="dk-n otk-attrs%s" title="%s">%s</span>', $count ? '' : ' is-zero', h($title), $inner);
    }
}
