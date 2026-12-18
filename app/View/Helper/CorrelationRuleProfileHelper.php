<?php
App::uses('AppHelper', 'View/Helper');
App::uses('EventCardTool', 'Tools/EventOverview');

/**
 * What a correlation rule selects, as its index draws it in both its card
 * (CorrelationRules/index_card) and its table, and its modals list it
 * (CorrelationRules/rule_list). Styled by correlation-rules-index.css
 * (.crk-*), on the index card tokens.
 */
class CorrelationRuleProfileHelper extends AppHelper
{
    public $helpers = ['CorrelationExclusionProfile'];

    /**
     * @param string $type a selector_type
     * @return array icon (the add form's), label, what the rule does
     */
    public function typeInfo($type)
    {
        $types = [
            'orgc_id' => [
                'fas fa-building',
                __('Creator org'),
                __('Events created by these organisations do not correlate with one another.'),
            ],
            'org_id' => [
                'fas fa-users',
                __('Owner org'),
                __('Events these organisations own locally do not correlate with one another.'),
            ],
            'event_id' => [
                'misp-icon misp-icon-event misp-simple',
                __('Event'),
                __('These events do not correlate with one another.'),
            ],
            'event_info' => [
                'fas fa-align-left',
                __('Event info'),
                __('Events whose info matches one of these patterns do not correlate with one another.'),
            ],
        ];
        return $types[$type] ?? ['fas fa-circle-question', (string)$type, (string)$type];
    }

    /**
     * What it selects on, as its icon alone; the name and what it does in
     * the tooltip.
     */
    public function typeIcon(array $rule)
    {
        [$icon, $label, $gloss] = $this->typeInfo($rule['selector_type'] ?? '');
        return sprintf(
            '<i class="crk-type %s" title="%s" aria-label="%s"></i>',
            h($icon),
            h($label . ' — ' . $gloss),
            h($label)
        );
    }

    /**
     * Its comment, as every comment of the theme is drawn (Badges/comment).
     *
     * @param string|null $empty shown when there is no comment; null shows nothing
     */
    public function comment(array $rule, $empty = null, $class = '')
    {
        $comment = trim((string)($rule['comment'] ?? ''));
        if ($comment === '') {
            return $empty === null ? '' : '<span class="dk-none crk-nocomment">' . h($empty) . '</span>';
        }
        return $this->_View->element('genericElementsBS5/Badges/comment', ['comment' => $comment, 'class' => $class]);
    }

    /**
     * @return array
     */
    public function selectors(array $rule)
    {
        $list = $rule['selector_list'] ?? [];
        return is_array($list) ? array_values($list) : [];
    }

    /**
     * How many it selects, named after what they are.
     */
    public function count(array $rule)
    {
        $n = count($this->selectors($rule));
        switch ($rule['selector_type'] ?? '') {
            case 'orgc_id':
            case 'org_id':
                return __n('%s organisation', '%s organisations', $n, $n);
            case 'event_id':
                return __n('%s event', '%s events', $n, $n);
            default:
                return __n('%s pattern', '%s patterns', $n, $n);
        }
    }

    /**
     * One selector: an organisation as every index draws one, an event as
     * the attributes index does (its id and icon, its peek on hover), an
     * event info pattern with its wildcards set apart. The first two sit in
     * a bare chip, which the lane fits like any other.
     *
     * @param array $orgs id => Organisation (id, uuid, name) the page's rules select
     */
    public function chip($type, $value, array $orgs)
    {
        if ($type === 'orgc_id' || $type === 'org_id') {
            $id = (int)$value;
            $badge = isset($orgs[$id])
                ? $this->_View->element('genericElementsBS5/Badges/organisation', ['org' => $orgs[$id], 'orgSize' => 20])
                : $this->_View->element('genericElementsBS5/Badges/organisation', [
                    'org' => ['name' => '?'],
                    'orgName' => '#' . $id,
                    'orgTitle' => __('No organisation #%s on this instance', $id),
                    'orgSize' => 20,
                    'orgGrade' => false,
                ]);
            return '<span class="dk-chip crk-bare">' . $badge . '</span>';
        }
        if ($type === 'event_id') {
            return '<span class="dk-chip is-tid crk-bare">'
                . $this->_View->element('Events/peek_link', ['id' => (int)$value])
                . '</span>';
        }
        $value = (string)$value;
        [$kind, $term] = $this->CorrelationExclusionProfile->kind($value);
        $glosses = [
            'exact' => __('Event info exactly “%s”, case aside'),
            'startsWith' => __('Event info starting with “%s”, case aside'),
            'endsWith' => __('Event info ending with “%s”, case aside'),
            'contains' => __('Event info containing “%s”, case aside'),
        ];
        return sprintf(
            '<span class="dk-chip is-mit crk-pat" title="%s"><span>%s</span></span>',
            h(sprintf($glosses[$kind], $term)),
            str_replace('%', '<span class="crk-wild">%</span>', h($value))
        );
    }

    private function chips(array $rule, array $orgs)
    {
        $chips = '';
        foreach ($this->selectors($rule) as $value) {
            $chips .= $this->chip($rule['selector_type'] ?? '', $value, $orgs);
        }
        return $chips;
    }

    /**
     * Its selectors as a lane of chips; those that do not fit go behind a
     * +N (events-index-cards.js), which opens them all from popover().
     *
     * @param string $class the lane's class: dk-ctx on a card, te-ctx in the table
     * @param string $tag the lane's element
     * @return string empty when it selects nothing
     */
    public function lane(array $rule, array $orgs, $class = 'te-ctx', $tag = 'div')
    {
        $chips = $this->chips($rule, $orgs);
        if ($chips === '') {
            return '';
        }
        $type = $rule['selector_type'] ?? '';
        if ($type === 'orgc_id' || $type === 'org_id') {
            $class .= ' crk-lane-org';
        } elseif ($type === 'event_id') {
            $class .= ' crk-lane-ev';
        }
        return sprintf(
            '<%s class="%s" data-dk-lane="selectors" aria-label="%s">%s'
                . '<button type="button" class="dk-more" data-dk-lane="selectors" aria-haspopup="dialog" aria-expanded="false" aria-label="%s" hidden></button></%s>',
            $tag,
            h($class),
            h(__('Selectors')),
            $chips,
            h(__('Selectors: show all')),
            $tag
        );
    }

    /**
     * Every selector, in the template the popover of its lane clones.
     */
    public function popover(array $rule, array $orgs)
    {
        $chips = $this->chips($rule, $orgs);
        if ($chips === '') {
            return '';
        }
        [$icon] = $this->typeInfo($rule['selector_type'] ?? '');
        return sprintf(
            '<template class="dk-ctx-tpl"><div class="dk-pop-in crk-pop"><div class="dk-pop-head"><b title="%s">%s</b>'
                . '<button type="button" class="dk-pop-x" data-dk-close aria-label="%s"><i class="fas fa-xmark"></i></button></div>'
                . '<section class="dk-pop-sec" data-dk-lane="selectors"><h4><i class="%s" aria-hidden="true"></i>%s <small>%s</small></h4>'
                . '<div class="crk-pop-chips">%s</div></section></div></template>',
            h($rule['name'] ?? ''),
            h($rule['name'] ?? ''),
            h(__('Close')),
            h($icon),
            h(__('Selectors')),
            count($this->selectors($rule)),
            $chips
        );
    }

    /**
     * When it last changed, relative; both dates as the tooltip.
     */
    public function when(array $rule)
    {
        $created = (int)($rule['created'] ?? 0);
        $modified = (int)($rule['timestamp'] ?? 0);
        if (!$created && !$modified) {
            return '<span class="dk-none">' . h(__('No date')) . '</span>';
        }
        $edited = $modified > $created;
        $title = __('Created on %s', date('Y-m-d H:i:s', $created ?: $modified));
        if ($edited) {
            $title .= "\n" . __('Modified on %s', date('Y-m-d H:i:s', $modified));
        }
        $ago = EventCardTool::ago($edited ? $modified : ($created ?: $modified), time());
        return sprintf(
            '<span class="crk-when" title="%s"><i class="fa-regular fa-clock" aria-hidden="true"></i>%s</span>',
            h($title),
            h($edited ? __('Modified %s', $ago) : __('Created %s', $ago))
        );
    }
}
