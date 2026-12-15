<?php
App::uses('AppHelper', 'View/Helper');

/**
 * The pieces the noticelists index draws in both its card
 * (Noticelists/index_card) and its table, from a noticelist and what
 * Noticelist::indexFacts() read of its rules. Styled by
 * noticelists-index.css (.nlk-*), on the events index's card tokens.
 * A rule's pieces are drawn by a noticelist's Notices tab, in both its
 * table and its card (Noticelists/notice_card), styled by
 * noticelist-view.css (.nlr-*).
 */
class NoticelistProfileHelper extends AppHelper
{
    public $helpers = ['Icon', 'TagChip'];

    /** The fields Noticelist::getTriggerData() raises notices on. */
    const FIELDS = ['category', 'type'];

    const AREAS = ['eu' => 'European Union'];

    /**
     * @param string $field category|type
     * @return array label, short label, icon, chip class
     */
    public function fieldInfo($field)
    {
        $fields = [
            'category' => [__('Categories'), __('Categories'), 'fas fa-folder', ''],
            'type' => [__('Attribute types'), __('Types'), 'misp-icon misp-icon-attribute misp-simple', 'is-mit'],
        ];
        return $fields[$field] ?? [Inflector::humanize($field), Inflector::humanize($field), 'fas fa-filter', ''];
    }

    public function state(array $noticelist)
    {
        if (!empty($noticelist['enabled'])) {
            return sprintf(
                '<span class="nlk-state is-on" title="%s"><i class="fas fa-power-off" aria-hidden="true"></i>%s</span>',
                h(__('Its notices are raised on matching attributes')),
                h(__('Enabled'))
            );
        }
        return sprintf(
            '<span class="nlk-state is-off" title="%s"><i class="fas fa-power-off" aria-hidden="true"></i>%s</span>',
            h(__('Its notices are not raised')),
            h(__('Disabled'))
        );
    }

    public function tile()
    {
        return '<span class="nlk-tile" aria-hidden="true"><i class="fas fa-bullhorn"></i></span>';
    }

    public function version(array $noticelist)
    {
        $version = (int)($noticelist['version'] ?? 0);
        return $this->_View->element('genericElementsBS5/Badges/version', [
            'version' => $version,
            'title' => __('Version %s', $version),
        ]);
    }

    /**
     * @return string[] its references, as the index decodes them
     */
    public function refList(array $noticelist)
    {
        $refs = $noticelist['ref'] ?? [];
        if (is_string($refs)) {
            $refs = json_decode($refs, true);
        }
        return array_values(array_filter(array_map('trim', array_map('strval', (array)$refs)), 'strlen'));
    }

    /**
     * One reference: its host, linked when it is a web address.
     */
    public function reference($ref, $class)
    {
        if (!preg_match('/^https?:\/\//i', $ref)) {
            return sprintf('<span class="%s" title="%s"><span>%s</span></span>', h($class), h($ref), h($ref));
        }
        return sprintf(
            '<a class="%s" href="%s" target="_blank" rel="noopener noreferrer" title="%s">'
                . '<i class="fas fa-arrow-up-right-from-square" aria-hidden="true"></i><span>%s</span></a>',
            h($class),
            h($ref),
            h($ref),
            h(parse_url($ref, PHP_URL_HOST) ?: $ref)
        );
    }

    /**
     * Its references as a lane of chips (card).
     */
    public function references(array $noticelist)
    {
        $chips = '';
        foreach ($this->refList($noticelist) as $ref) {
            $chips .= $this->reference($ref, 'dk-chip nlk-ref');
        }
        return $chips === '' ? '' : '<span class="nlk-lane">' . $chips . '</span>';
    }

    /**
     * The table's name cell: the name linked to the list and its references,
     * the expanded name under it.
     */
    public function identity(array $noticelist, $url)
    {
        $refs = '';
        foreach ($this->refList($noticelist) as $ref) {
            $refs .= $this->reference($ref, 'nlk-id-ref');
        }
        $expanded = trim((string)($noticelist['expanded_name'] ?? ''));
        return sprintf(
            '<span class="nlk-id"><span class="nlk-id-line"><a class="nlk-id-name" href="%s" title="%s">%s</a>%s</span>%s</span>',
            h($url),
            h($noticelist['name'] ?? ''),
            h($noticelist['name'] ?? ''),
            $refs,
            $expanded === '' ? '' : sprintf('<span class="nlk-id-desc" title="%s">%s</span>', h($expanded), h($expanded))
        );
    }

    /**
     * Where it applies: a flag and a code per area, Anywhere when none.
     */
    public function areas(array $noticelist)
    {
        $areas = $noticelist['geographical_area'] ?? [];
        if (is_string($areas)) {
            $areas = json_decode($areas, true);
        }
        $out = '';
        foreach (array_filter(array_map('strval', (array)$areas), 'strlen') as $area) {
            $name = self::AREAS[strtolower($area)] ?? strtoupper($area);
            $flag = $this->Icon->countryFlag($area, $name) ?: '<i class="fas fa-earth-europe" aria-hidden="true"></i>';
            $out .= sprintf('<span class="nlk-area" title="%s">%s<span>%s</span></span>', h(__('Applies in %s', $name)), $flag, h(strtoupper($area)));
        }
        if ($out === '') {
            return sprintf('<span class="nlk-area is-any" title="%s"><i class="fas fa-globe" aria-hidden="true"></i><span>%s</span></span>', h(__('No geographical area')), h(__('Anywhere')));
        }
        return '<span class="nlk-areas">' . $out . '</span>';
    }

    private function chips(array $items, $chipClass)
    {
        $chips = '';
        foreach ($items as $item) {
            $chips .= sprintf(
                '<span class="dk-chip%s" title="%s"><span>%s</span></span>',
                $chipClass === '' ? '' : ' ' . h($chipClass),
                h($item),
                h($item)
            );
        }
        return $chips;
    }

    /**
     * A lane of chips; those that do not fit go behind a +N
     * (events-index-cards.js), which opens contextPopover() on its section.
     */
    private function lane($lane, $label, $chips, $class, $tag)
    {
        return sprintf(
            '<%s class="%s" data-dk-lane="%s" aria-label="%s">%s'
                . '<button type="button" class="dk-more" data-dk-lane="%s" aria-haspopup="dialog" aria-expanded="false" aria-label="%s" hidden></button></%s>',
            $tag,
            h($class),
            h($lane),
            h($label),
            $chips,
            h($lane),
            h(__('%s: show all', $label)),
            $tag
        );
    }

    /**
     * The values of one field its rules fire on.
     *
     * @param array $fact as Noticelist::indexFacts() gives it
     * @param string $field category|type
     * @return string empty when no rule watches that field
     */
    public function fieldLane(array $fact, $field, $class = 'te-ctx', $tag = 'div')
    {
        $values = $fact['fields'][$field] ?? [];
        if (empty($values)) {
            return '';
        }
        [$label, , , $chipClass] = $this->fieldInfo($field);
        return $this->lane('f-' . $field, $label, $this->chips($values, $chipClass), $class, $tag);
    }

    /**
     * The table's lanes of the fields its rules fire on, each after its
     * field's icon.
     */
    public function fieldLanes(array $fact)
    {
        $out = '';
        foreach (self::FIELDS as $field) {
            $lane = $this->fieldLane($fact, $field);
            if ($lane === '') {
                continue;
            }
            [$label, , $icon] = $this->fieldInfo($field);
            $out .= sprintf('<div class="nlk-fl" title="%s"><i class="%s" aria-hidden="true"></i>%s</div>', h($label), h($icon), $lane);
        }
        return $out;
    }

    public function tagsLane(array $fact, $class = 'te-ctx', $tag = 'div')
    {
        if (empty($fact['tags'])) {
            return '';
        }
        return $this->lane('tags', __('Suggested tags'), $this->tagChips($fact['tags']), $class, $tag);
    }

    /**
     * The tags as the events index draws them: the predicate small, then the
     * value, edged in the tag's colour when the instance has it.
     *
     * @param array $tags name => colour|null
     */
    public function tagChips(array $tags)
    {
        $chips = '';
        foreach ($tags as $name => $colour) {
            $name = (string)$name;
            if (preg_match('/^[^:="\']+:([^=]+)=(["\'])(.*)\2$/s', $name, $m)) {
                [$small, $label] = [$m[1], $m[3]];
            } elseif (preg_match('/^([^:]+):(.+)$/s', $name, $m)) {
                [$small, $label] = [$m[1], $m[2]];
            } else {
                [$small, $label] = ['', $name];
            }
            $chips .= sprintf(
                '<span class="dk-chip is-tag"%s title="%s"><span>%s%s</span></span>',
                preg_match('/^#[0-9a-f]{3,8}$/i', (string)$colour) ? ' style="--tc:' . h($colour) . '"' : '',
                h($name),
                $small === '' ? '' : '<small>' . h($small) . '</small> ',
                h($label)
            );
        }
        return $chips;
    }

    /**
     * Everything its rules fire on and suggest, in the template the popover
     * of each lane clones.
     */
    public function contextPopover(array $noticelist, array $fact)
    {
        $sections = '';
        foreach (self::FIELDS as $field) {
            $values = $fact['fields'][$field] ?? [];
            if (empty($values)) {
                continue;
            }
            [$label, , $icon, $chipClass] = $this->fieldInfo($field);
            $sections .= $this->section('f-' . $field, $icon, $label, $this->chips($values, $chipClass), count($values));
        }
        if (!empty($fact['tags'])) {
            $sections .= $this->section('tags', 'fas fa-tags', __('Suggested tags'), $this->tagChips($fact['tags']), count($fact['tags']));
        }
        if ($sections === '') {
            return '';
        }
        return sprintf(
            '<template class="dk-ctx-tpl"><div class="dk-pop-in nlk-pop"><div class="dk-pop-head"><b title="%s">%s</b>'
                . '<button type="button" class="dk-pop-x" data-dk-close aria-label="%s"><i class="fas fa-xmark"></i></button></div>%s</div></template>',
            h($noticelist['name'] ?? ''),
            h($noticelist['name'] ?? ''),
            h(__('Close')),
            $sections
        );
    }

    private function section($lane, $icon, $label, $chips, $count)
    {
        return sprintf(
            '<section class="dk-pop-sec" data-dk-lane="%s"><h4><i class="%s" aria-hidden="true"></i>%s <small>%s</small></h4>'
                . '<div class="nlk-pop-chips">%s</div></section>',
            h($lane),
            h($icon),
            h($label),
            (int)$count,
            $chips
        );
    }

    /**
     * How many rules it has, linked to them (card footer).
     */
    public function rules(array $fact, $url = null)
    {
        $count = (int)($fact['rules'] ?? 0);
        $inner = '<i class="fas fa-bell" aria-hidden="true"></i><b>' . h($count) . '</b>';
        $title = __n('%s rule', '%s rules', $count, $count);
        if ($count && $url) {
            return sprintf('<a class="dk-n nlk-rules" href="%s" title="%s">%s</a>', h($url), h($title), $inner);
        }
        return sprintf('<span class="dk-n nlk-rules%s" title="%s">%s</span>', $count ? '' : ' is-zero', h($title), $inner);
    }

    /**
     * The table's rule count, as the events index draws its counts.
     */
    public function ruleCount(array $fact, $url = null)
    {
        $count = (int)($fact['rules'] ?? 0);
        if (!$count) {
            return sprintf('<span class="nlk-zero" title="%s">0</span>', h(__('No rule')));
        }
        $title = __n('%s rule', '%s rules', $count, $count);
        return $url
            ? sprintf('<a class="nlk-count" href="%s" title="%s">%s</a>', h($url), h($title), h($count))
            : sprintf('<span title="%s">%s</span>', h($title), h($count));
    }

    /**
     * The fields a rule names: those the attribute form checks, then the
     * others, muted.
     *
     * @param array $rule a row of NoticelistsController::notices()
     * @return string
     */
    public function ruleFields(array $rule)
    {
        $labels = [
            'category' => [__('Category'), 'fas fa-layer-group'],
            'type' => [__('Type'), 'fas fa-shapes'],
        ];
        $out = '';
        foreach ($rule['fields'] as $field => $checked) {
            if ($checked) {
                [$label, $icon] = $labels[$field] ?? [Inflector::humanize($field), 'fas fa-filter'];
                $out .= sprintf('<span class="nlr-field"><i class="%s" aria-hidden="true"></i>%s</span>', h($icon), h($label));
            } else {
                $out .= sprintf(
                    '<span class="nlr-field is-unchecked" title="%s"><i class="fas fa-eye-slash" aria-hidden="true"></i>%s</span>',
                    h(__('MISP does not check this field')),
                    h($field)
                );
            }
        }
        return '<span class="nlr-fields">' . $out . '</span>';
    }

    /**
     * The values a rule fires on; one this instance does not know never
     * matches, and shows what it was likely meant as.
     *
     * @param array $rule a row of NoticelistsController::notices()
     * @return string
     */
    public function ruleValues(array $rule)
    {
        $out = '';
        foreach ($rule['values'] as $value) {
            if ($value['known']) {
                $out .= sprintf('<span class="nlr-value">%s</span>', h($value['value']));
                continue;
            }
            $title = $value['near'] === null
                ? __('Nothing on this instance is called "%s": it never matches', $value['value'])
                : __('Nothing on this instance is called "%s": it never matches. It was likely meant as "%s".', $value['value'], $value['near']);
            $out .= sprintf(
                '<span class="nlr-value is-never" title="%s"><i class="fas fa-triangle-exclamation" aria-hidden="true"></i>%s%s</span>',
                h($title),
                h($value['value']),
                $value['near'] === null ? '' : '<small>→ ' . h($value['near']) . '</small>'
            );
        }
        return '<span class="nlr-values">' . $out . '</span>';
    }

    /**
     * Whether a rule's values all match, as a pill; empty when they do.
     */
    public function ruleIssue(array $rule)
    {
        $never = count(array_filter($rule['values'], function ($value) {
            return !$value['known'];
        }));
        if (!$never) {
            return '';
        }
        $title = $rule['shown']
            ? __n('%s of its values never matches', '%s of its values never match', $never, $never)
            : __('None of its values matches: the form never shows it');
        return sprintf(
            '<span class="nlr-issue%s" title="%s"><i class="fas fa-triangle-exclamation" aria-hidden="true"></i>%s</span>',
            $rule['shown'] ? '' : ' is-never',
            h($title),
            h($rule['shown'] ? __n('%s never matches', '%s never match', $never, $never) : __('Never shown'))
        );
    }

    /**
     * A rule's notice, as the form shows it: in English, else its first
     * language, named when it has several or is not in English.
     *
     * @param array $rule a row of NoticelistsController::notices()
     * @param string $class
     * @return string
     */
    public function ruleMessage(array $rule, $class = 'nlr-message')
    {
        $message = (string)$rule['message'];
        if ($message === '') {
            return sprintf('<span class="%s is-none">%s</span>', h($class), h(__('No notice text')));
        }
        $langs = array_keys($rule['messages']);
        $badge = '';
        if (count($langs) > 1 || $langs !== ['en']) {
            $badge = sprintf(
                '<span class="nlr-lang" title="%s">%s</span>',
                h(__('Written in %s', strtoupper(implode(', ', array_filter($langs, 'strlen'))))),
                h(strtoupper(implode(' · ', array_filter($langs, 'strlen'))) ?: '—')
            );
        }
        return sprintf('<p class="%s" title="%s">%s%s</p>', h($class), h($message), $badge, h($message));
    }

    /**
     * The tags a rule suggests, as MISP draws them.
     *
     * @param array $rule a row of NoticelistsController::notices()
     * @param bool $compact their values only, the full names as tooltips
     * @return string
     */
    public function ruleTags(array $rule, $compact = false)
    {
        if (empty($rule['tags'])) {
            return sprintf('<span class="nlr-none">%s</span>', h(__('No tag')));
        }
        $tags = [];
        foreach ($rule['tags'] as $name => $colour) {
            $tags[] = ['name' => $name, 'colour' => $colour];
        }
        $options = ['searchUrl' => '', 'class' => 'nlr-tags'];
        if ($compact) {
            $options += ['display' => 'leaf', 'group' => false];
        }
        return $this->TagChip->collection($tags, $options);
    }
}
