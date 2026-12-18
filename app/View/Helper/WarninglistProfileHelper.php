<?php
App::uses('AppHelper', 'View/Helper');
App::uses('EventCardTool', 'Tools/EventOverview');
App::uses('WarninglistValueKind', 'Tools');

/**
 * How a warninglist matches and what a hit on it means (its page reads
 * these too), and the pieces the warninglists index draws in both its card
 * (Warninglists/index_card) and its table. Styled by warninglists-index.css
 * (.wlk-*), on the events index's card tokens. An entry's kind and detail
 * are drawn on the list's page (warninglist-view.css, .wle-*).
 */
class WarninglistProfileHelper extends AppHelper
{
    /**
     * How Warninglist::checkValue() compares an attribute value with a list
     * of this type.
     *
     * @param string $type
     * @return array icon, label, gloss
     */
    public function matchingInfo($type)
    {
        $matching = [
            'string' => ['fas fa-equals', __('Exact match'), __('The value must equal an entry')],
            'substring' => ['fas fa-magnifying-glass', __('Substring'), __('The value must contain an entry')],
            'hostname' => ['fas fa-sitemap', __('Hostname'), __('The host or one of its parent domains must be an entry')],
            'cidr' => ['fas fa-network-wired', __('CIDR'), __('The address must fall in one of the ranges')],
            'regex' => ['fas fa-code', __('Regular expression'), __('The value must match one of the patterns')],
        ];
        return $matching[(string)$type] ?? ['fas fa-question', (string)$type, ''];
    }

    /**
     * What a hit on a list of each category tells the analyst.
     *
     * @return array category => [icon, gloss]
     */
    public function categoryGlosses()
    {
        return [
            'false_positive' => ['fas fa-shield-halved', __('A hit flags the value as a likely false positive')],
            'known' => ['fas fa-fingerprint', __('A hit names the value as a known identifier')],
        ];
    }

    public function categoryLabel($category)
    {
        $labels = $this->_View->get('possibleCategories') ?: [];
        return $labels[(string)$category] ?? (string)$category;
    }

    /**
     * Its category, as an icon and a label, the gloss as a tooltip.
     */
    public function category(array $warninglist)
    {
        $key = (string)($warninglist['category'] ?? '');
        if ($key === '') {
            return '';
        }
        [$icon, $gloss] = $this->categoryGlosses()[$key] ?? ['fas fa-tag', ''];
        return sprintf(
            '<span class="wlk-cat is-%s" title="%s"><i class="%s" aria-hidden="true"></i>%s</span>',
            h(str_replace('_', '-', $key)),
            h($gloss),
            h($icon),
            h($this->categoryLabel($key))
        );
    }

    /**
     * How it matches, as an icon and a label, the gloss as a tooltip.
     */
    public function matching(array $warninglist)
    {
        [$icon, $label, $gloss] = $this->matchingInfo($warninglist['type'] ?? '');
        return sprintf(
            '<span class="wlk-match" title="%s"><i class="%s" aria-hidden="true"></i><span>%s</span></span>',
            h($gloss),
            h($icon),
            h($label)
        );
    }

    /**
     * The list's tile: how it matches, on the warninglist colour.
     */
    public function tile(array $warninglist)
    {
        [$icon, $label] = $this->matchingInfo($warninglist['type'] ?? '');
        return sprintf('<span class="wlk-tile" title="%s"><i class="%s" aria-hidden="true"></i></span>', h($label), h($icon));
    }

    public function state(array $warninglist)
    {
        if (!empty($warninglist['enabled'])) {
            return sprintf(
                '<span class="wlk-state is-on" title="%s"><i class="fas fa-power-off" aria-hidden="true"></i>%s</span>',
                h(__('Attribute values are checked against it')),
                h(__('Enabled'))
            );
        }
        return sprintf(
            '<span class="wlk-state is-off" title="%s"><i class="fas fa-power-off" aria-hidden="true"></i>%s</span>',
            h(__('Nothing is checked against it')),
            h(__('Disabled'))
        );
    }

    public function custom(array $warninglist)
    {
        if (!empty($warninglist['default'])) {
            return '';
        }
        return sprintf(
            '<span class="wlk-state is-custom" title="%s"><i class="fas fa-pen-ruler" aria-hidden="true"></i>%s</span>',
            h(__('Created on this instance, not shipped by the warninglist library')),
            h(__('Custom'))
        );
    }

    public function version(array $warninglist)
    {
        $version = (string)($warninglist['version'] ?? '');
        return $version === '' ? '' : $this->_View->element('genericElementsBS5/Badges/version', [
            'version' => $version,
            'title' => __('Version %s', $version),
        ]);
    }

    /**
     * The table's name cell: the name linked to the list, Custom when it is,
     * the description under it.
     */
    public function identity(array $warninglist, $url)
    {
        $description = trim((string)($warninglist['description'] ?? ''));
        return sprintf(
            '<span class="wlk-id"><span class="wlk-id-line"><a class="wlk-id-name" href="%s" title="%s">%s</a>%s</span>%s</span>',
            h($url),
            h($warninglist['name'] ?? ''),
            h($warninglist['name'] ?? ''),
            $this->custom($warninglist),
            $description === '' ? '' : sprintf('<span class="wlk-id-desc" title="%s">%s</span>', h($description), h($description))
        );
    }

    /**
     * @param array $warninglist with valid_attributes, as WarninglistsController::index() sets it
     * @return string[]
     */
    public function typeList(array $warninglist)
    {
        $types = $warninglist['valid_attributes'] ?? [];
        if (!is_array($types)) {
            $types = explode(',', (string)$types);
        }
        return array_values(array_filter(array_map('trim', $types), 'strlen'));
    }

    /**
     * The attribute types it checks as a lane of chips; those that do not
     * fit go behind a +N (events-index-cards.js), which opens them all from
     * typesPopover().
     *
     * @param array $warninglist
     * @param string $class the lane's class: dk-ctx on a card, te-ctx in the table
     * @param string $tag the lane's element
     * @return string empty when it checks none
     */
    public function typesLane(array $warninglist, $class = 'te-ctx', $tag = 'div')
    {
        $types = $this->typeList($warninglist);
        if (empty($types)) {
            return '';
        }
        $chips = '';
        foreach ($types as $type) {
            $chips .= '<span class="dk-chip is-mit"><span>' . h($type) . '</span></span>';
        }
        return sprintf(
            '<%s class="%s" data-dk-lane="types" aria-label="%s">%s'
                . '<button type="button" class="dk-more" data-dk-lane="types" aria-haspopup="dialog" aria-expanded="false" aria-label="%s" hidden></button></%s>',
            $tag,
            h($class),
            h(__('Checked on these attribute types')),
            $chips,
            h(__('Attribute types: show all')),
            $tag
        );
    }

    /**
     * Every attribute type it checks, in the template the popover of its
     * lane clones.
     */
    public function typesPopover(array $warninglist)
    {
        $types = $this->typeList($warninglist);
        if (empty($types)) {
            return '';
        }
        $chips = '';
        foreach ($types as $type) {
            $chips .= '<span class="dk-chip is-mit"><span>' . h($type) . '</span></span>';
        }
        return sprintf(
            '<template class="dk-ctx-tpl"><div class="dk-pop-in wlk-pop"><div class="dk-pop-head"><b title="%s">%s</b>'
                . '<button type="button" class="dk-pop-x" data-dk-close aria-label="%s"><i class="fas fa-xmark"></i></button></div>'
                . '<section class="dk-pop-sec" data-dk-lane="types"><h4><i class="misp-icon misp-icon-attribute misp-simple" aria-hidden="true"></i>%s <small>%s</small></h4>'
                . '<div class="wlk-pop-chips">%s</div></section></div></template>',
            h($warninglist['name'] ?? ''),
            h($warninglist['name'] ?? ''),
            h(__('Close')),
            h(__('Checked on these attribute types')),
            count($types),
            $chips
        );
    }

    /**
     * A few of its entries; the mask fades the last one out.
     *
     * @param string[] $sample
     * @return string
     */
    public function sample(array $sample)
    {
        $chips = '';
        foreach ($sample as $value) {
            $chips .= '<span class="dk-chip is-mit"><span>' . h($value) . '</span></span>';
        }
        return $chips === '' ? '' : sprintf('<span class="wlk-lane" title="%s">%s</span>', h(implode("\n", $sample)), $chips);
    }

    /**
     * What a value search hit in the list (8.8.8.8 → 8.8.8.0/24).
     *
     * @param array $matches [['value' => searched, 'matched' => entry], ...]
     * @param bool $showSearched several values were searched: say which one hit
     * @return string
     */
    public function matches(array $matches, $showSearched)
    {
        $chips = '';
        foreach ($matches as $match) {
            $chips .= sprintf(
                '<span class="dk-chip wlk-hit" title="%s">%s<span>%s</span></span>',
                h(__('%s matches the entry %s', $match['value'], $match['matched'])),
                $showSearched ? '<small>' . h($match['value']) . '</small><i class="fas fa-arrow-right" aria-hidden="true"></i>' : '',
                h($match['matched'])
            );
        }
        return $chips === '' ? '' : '<span class="wlk-hits">' . $chips . '</span>';
    }

    /**
     * How many entries it holds, linked to them (card footer).
     */
    public function entries(array $warninglist, $url = null)
    {
        $count = (int)($warninglist['warninglist_entry_count'] ?? 0);
        $inner = '<i class="fas fa-list" aria-hidden="true"></i><b>' . h(EventCardTool::compactCount($count)) . '</b>';
        $title = __n('%s entry', '%s entries', $count, number_format($count));
        if ($count && $url) {
            return sprintf('<a class="dk-n wlk-entries" href="%s" title="%s">%s</a>', h($url), h($title), $inner);
        }
        return sprintf('<span class="dk-n wlk-entries%s" title="%s">%s</span>', $count ? '' : ' is-zero', h($title), $inner);
    }

    /**
     * The table's entry count, as the events index draws its counts: the
     * number alone, linked to the entries, a muted 0.
     */
    public function entryCount(array $warninglist, $url = null)
    {
        $count = (int)($warninglist['warninglist_entry_count'] ?? 0);
        if (!$count) {
            return sprintf('<span class="wlk-zero" title="%s">0</span>', h(__('No entry')));
        }
        $title = __n('%s entry', '%s entries', $count, number_format($count));
        $text = h(EventCardTool::compactCount($count));
        return $url
            ? sprintf('<a class="wlk-count" href="%s" title="%s">%s</a>', h($url), h($title), $text)
            : sprintf('<span title="%s">%s</span>', h($title), $text);
    }

    /**
     * An entry's kind as a glyph in a tile, its name as a tooltip.
     *
     * @param string $kind WarninglistValueKind::of()
     * @return string
     */
    public function kindTile($kind)
    {
        return sprintf(
            '<span class="wle-kind is-%s" title="%s"><i class="%s" aria-hidden="true"></i><span class="visually-hidden">%s</span></span>',
            h($kind),
            h(WarninglistValueKind::label($kind)),
            h(WarninglistValueKind::icon($kind)),
            h(WarninglistValueKind::label($kind))
        );
    }

    /**
     * What an entry's shape tells: a range's size, a domain's top-level domain.
     *
     * @param string $value
     * @param string $kind WarninglistValueKind::of()
     * @param bool $long a range's size in words rather than as a short count
     * @return string empty when its shape tells nothing more
     */
    public function entryDetail($value, $kind, $long = false)
    {
        if ($kind === 'domain') {
            $tld = WarninglistValueKind::tld($value);
            return sprintf('<span class="wle-detail" title="%s">.%s</span>', h(__('Its top-level domain')), h($tld));
        }
        $prefix = WarninglistValueKind::prefix($value, $kind);
        if ($prefix === null) {
            return '';
        }
        if ($kind === 'ipv6') {
            // Too many addresses to write out: a power of two
            $bits = 128 - $prefix;
            $size = $bits === 0 ? '1' : '2<sup>' . $bits . '</sup>';
            return sprintf(
                '<span class="wle-detail" title="%s">/%s<small>%s</small></span>',
                h($bits === 0 ? __('1 address') : __('2^%s addresses', $bits)),
                h($prefix),
                $long ? ($bits === 0 ? h(__('1 address')) : str_replace('%s', $size, h(__('%s addresses')))) : $size
            );
        }
        $size = WarninglistValueKind::ipv4Size($prefix);
        $words = __n('%s address', '%s addresses', $size, number_format($size));
        return sprintf(
            '<span class="wle-detail" title="%s">/%s<small>%s</small></span>',
            h($words),
            h($prefix),
            h($long ? $words : EventCardTool::compactCount($size))
        );
    }

    /**
     * An entry's value, in full, with a button that copies it.
     *
     * @param string $value
     * @return string
     */
    public function entryValue($value)
    {
        return sprintf(
            '<span class="wle-value"><span class="wle-text">%s</span><button type="button" class="wle-copy" data-value="%s" onclick="copyValueToClipboard(this.dataset.value)" title="%s" aria-label="%s"><i class="far fa-copy" aria-hidden="true"></i></button></span>',
            h($value),
            h($value),
            h(__('Copy the value')),
            h(__('Copy the value'))
        );
    }
}
