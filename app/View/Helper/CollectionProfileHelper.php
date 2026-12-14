<?php
App::uses('AppHelper', 'View/Helper');
App::uses('CollectionType', 'Tools');
App::uses('EventCardTool', 'Tools/EventOverview');

/**
 * A collection as its index draws it: the publish state, shared by the
 * table's glyph (Fields/collection_state) and the card's pill, and the
 * card's own pieces (Collections/index_card). Styled by the shared parts
 * of index-cards.css and by collections-index.css (.cok-*).
 */
class CollectionProfileHelper extends AppHelper
{
    /** The member kinds, in CollectionInventory's order. */
    const KINDS = ['Event', 'Attribute', 'Object', 'StandaloneObject', 'GalaxyCluster', 'AttributeValue'];

    /**
     * @param array $collection Collection row, with the index's changes and _canPublish
     * @return array|null state (published|pending|unpublished), title, last
     *                    published (Y-m-d H:i, or ''); null when it is never shared
     */
    public function publishState(array $collection)
    {
        if ((int)($collection['distribution'] ?? 0) === 0) {
            return null;
        }
        $lastPublished = empty($collection['last_published']) ? '' : substr((string)$collection['last_published'], 0, 16);
        $changes = $collection['changes'] ?? ['added' => 0, 'removed' => 0];
        $count = (int)$changes['added'] + (int)$changes['removed'];
        $changedSince = $lastPublished !== '' && !empty($collection['modified'])
            && strtotime($collection['modified']) > strtotime($collection['last_published']);
        if (!empty($collection['published'])) {
            $state = 'published';
            $title = $lastPublished !== '' ? __('Published %s', $lastPublished) : __('Published');
        } elseif ($lastPublished !== '' && ($count > 0 || $changedSince)) {
            $state = 'pending';
            $title = __('Changes pending: published %s, changed since', $lastPublished);
        } else {
            $state = 'unpublished';
            $title = $lastPublished !== '' ? __('Unpublished · last published %s', $lastPublished) : __('Unpublished');
        }
        if ($count > 0) {
            $title .= ' · ' . (!empty($collection['_canPublish'])
                ? __n('%s change not yet shared', '%s changes not yet shared', $count, $count)
                : __n('%s change waiting for a publisher', '%s changes waiting for a publisher', $count, $count));
        }
        return ['state' => $state, 'title' => $title, 'last' => $lastPublished];
    }

    /**
     * The table's publish glyph, as the events index draws it.
     */
    public function stateGlyph(array $collection)
    {
        $state = $this->publishState($collection);
        if ($state === null) {
            $title = __('Your organisation only: nothing to publish');
            return sprintf('<span class="te-st te-faint" role="img" title="%s" aria-label="%s">—</span>', h($title), h($title));
        }
        $glyphs = [
            'published' => ['is-pub', 'fa-circle-check'],
            'pending' => ['is-pending', 'fa-clock-rotate-left'],
            'unpublished' => ['is-unpub', 'fa-floppy-disk'],
        ];
        [$class, $icon] = $glyphs[$state['state']];
        return sprintf(
            '<span class="te-st %s" role="img" title="%s" aria-label="%s"><i class="fas %s" aria-hidden="true"></i></span>',
            $class,
            h($state['title']),
            h($state['title']),
            $icon
        );
    }

    /**
     * The card's publish state, as the events card words it; nothing for a
     * collection its organisation keeps.
     */
    public function statePill(array $collection)
    {
        $state = $this->publishState($collection);
        if ($state === null) {
            return '';
        }
        if ($state['state'] === 'published') {
            $label = $state['last'] === '' ? __('Published') : __('Published %s', date('j M Y', strtotime($state['last'])));
            return sprintf('<span class="dk-state cok-state" title="%s">%s</span>', h($state['title']), h($label));
        }
        if ($state['state'] === 'pending') {
            return sprintf('<span class="dk-state cok-state is-pending" title="%s">%s</span>', h($state['title']), h(__('Changes pending')));
        }
        return sprintf('<span class="dk-state cok-state is-unpub" title="%s">%s</span>', h($state['title']), h(__('Unpublished')));
    }

    /**
     * Its type, with the glyph its page and form give it.
     */
    public function type(array $collection)
    {
        if (empty($collection['type'])) {
            return '';
        }
        $label = CollectionType::label($collection['type']);
        return sprintf(
            '<span class="cok-type" title="%s"><i class="%s" aria-hidden="true"></i>%s</span>',
            h(__('Collection type: %s', $label)),
            h(CollectionType::icon($collection['type'])),
            h($label)
        );
    }

    /**
     * How far the analysis went, toned as on its page.
     */
    public function analysis(array $collection)
    {
        $levels = [
            [__('Initial'), __('Raw intelligence'), 'var(--misp-tone-blue-solid, #0d6efd)'],
            [__('Ongoing'), __('Under investigation'), 'var(--misp-tone-orange-solid, #fd7e14)'],
            [__('Completed'), __('Verified & closed'), 'var(--misp-tone-green-solid, #198754)'],
        ];
        [$label, $gloss, $tone] = $levels[(int)($collection['analysis'] ?? 0)] ?? $levels[0];
        return sprintf(
            '<span class="cok-analysis" style="--cok-tone:%s" title="%s">%s</span>',
            $tone,
            h(__('Analysis: %s (%s)', $label, $gloss)),
            h($label)
        );
    }

    /**
     * @param string $type CollectionElement.element_type
     * @return array icon, colour (a --bs-* name), count phrase (one, many)
     */
    public function kindInfo($type)
    {
        $kinds = [
            'Event' => ['misp-icon misp-icon-event misp-simple', 'event', '%s event', '%s events'],
            'Attribute' => ['misp-icon misp-icon-attribute misp-simple', 'attribute', '%s attribute', '%s attributes'],
            'Object' => ['misp-icon misp-icon-object misp-simple', 'object', '%s object', '%s objects'],
            'StandaloneObject' => ['misp-icon misp-icon-object misp-simple', 'object', '%s standalone object', '%s standalone objects'],
            'GalaxyCluster' => ['misp-icon misp-icon-galaxy misp-simple', 'galaxy', '%s galaxy cluster', '%s galaxy clusters'],
            'AttributeValue' => ['misp-icon misp-icon-value-intelligence misp-simple', 'valueIntelligence', '%s value', '%s values'],
        ];
        return $kinds[$type] ?? ['fas fa-cube', 'secondary', '%s ' . $type, '%s ' . $type];
    }

    /**
     * What it holds, one chip per kind; its total alone above the index's
     * breakdown cap.
     */
    public function holds(array $collection)
    {
        $total = (int)($collection['element_count'] ?? 0);
        if ($total === 0) {
            return '<span class="dk-none">' . h(__('Nothing yet')) . '</span>';
        }
        if (!isset($collection['element_mix'])) {
            return sprintf(
                '<span class="dk-none" title="%s">%s</span>',
                h(__('Its page breaks this down by kind')),
                h(__('Too many to break down here'))
            );
        }
        $mix = $collection['element_mix'];
        $order = array_flip(self::KINDS);
        uksort($mix, function ($a, $b) use ($order) {
            return ($order[$a] ?? 99) <=> ($order[$b] ?? 99);
        });
        $chips = '';
        foreach ($mix as $type => $n) {
            [$icon, $colour, $one, $many] = $this->kindInfo($type);
            $chips .= sprintf(
                '<span class="cok-kind" style="--cok-k:var(--bs-%s)" title="%s"><i class="%s" aria-hidden="true"></i><b>%s</b></span>',
                h($colour),
                h(__n($one, $many, $n, number_format($n))),
                h($icon),
                h(EventCardTool::compactCount($n))
            );
        }
        return $chips;
    }
}
