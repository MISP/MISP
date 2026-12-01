<?php
App::uses('CollectionElement', 'Model');

/**
 * What a collection holds, for the General tab's Inventory card, built from
 * the view's elements once CollectionElement::attachTargets() has run. An
 * element whose target did not come back is one the user cannot read, and
 * is left out.
 */
class CollectionInventory
{
    const FACET_LIMIT = 6;
    const KIND_ORDER = ['Event', 'Attribute', 'Object', 'StandaloneObject', 'GalaxyCluster', 'AttributeValue'];

    /**
     * What the collection holds by kind, crossed with the events it comes
     * from: the General tab's Inventory card.
     *
     * @param array $elements Collection.CollectionElement, targets attached
     * @return array {total, hidden, kinds: [{key, label, icon, color, count,
     *               facets: [{label, count}], more}], sources: [{id, info,
     *               count, kinds: {type: n}}], outside: {count, kinds}}
     */
    public function contents(array $elements)
    {
        $kinds = [];
        $sources = [];
        $outside = ['count' => 0, 'kinds' => []];
        $total = 0;
        $hidden = 0;
        foreach ($elements as $element) {
            $type = $element['element_type'] ?? null;
            $facet = $this->facetOf($element);
            if ($facet === false) {
                $hidden++;
                continue;
            }
            if ($type === 'AttributeValue') {
                $facet = empty($element['AttributeValue']['held']) ? __('not in MISP yet') : __('in events');
            }
            $total++;
            if (!isset($kinds[$type])) {
                list($label, $icon, $color) = $this->typeLabel($type);
                $kinds[$type] = [
                    'key' => $type,
                    'label' => $label,
                    'icon' => $icon,
                    'color' => $color,
                    'count' => 0,
                    'facets' => [],
                ];
            }
            $kinds[$type]['count']++;
            if ($facet !== null) {
                $kinds[$type]['facets'][$facet] = ($kinds[$type]['facets'][$facet] ?? 0) + 1;
            }
            $event = CollectionElement::sourceEvent($element);
            if ($event === null) {
                $outside['count']++;
                $outside['kinds'][$type] = ($outside['kinds'][$type] ?? 0) + 1;
                continue;
            }
            $id = (int)$event['id'];
            if (!isset($sources[$id])) {
                $sources[$id] = ['id' => $id, 'info' => (string)($event['info'] ?? ''), 'count' => 0, 'kinds' => []];
            }
            $sources[$id]['count']++;
            $sources[$id]['kinds'][$type] = ($sources[$id]['kinds'][$type] ?? 0) + 1;
        }
        $order = array_flip(self::KIND_ORDER);
        uksort($kinds, function ($a, $b) use ($order) {
            return ($order[$a] ?? 99) <=> ($order[$b] ?? 99);
        });
        foreach ($kinds as $type => $kind) {
            arsort($kind['facets']);
            $facets = [];
            foreach ($kind['facets'] as $label => $count) {
                $facets[] = ['label' => (string)$label, 'count' => $count];
            }
            $kinds[$type]['facets'] = array_slice($facets, 0, self::FACET_LIMIT);
            $kinds[$type]['more'] = max(0, count($facets) - self::FACET_LIMIT);
        }
        uasort($sources, function ($a, $b) {
            return $b['count'] <=> $a['count'];
        });
        return [
            'total' => $total,
            'hidden' => $hidden,
            'kinds' => array_values($kinds),
            'sources' => array_values($sources),
            'outside' => $outside,
        ];
    }

    /**
     * @param array $element
     * @return string|null|false the facet label, null for a type without
     *                           facets, false when the target is unreadable
     */
    private function facetOf(array $element)
    {
        $type = $element['element_type'] ?? null;
        switch ($type) {
            case 'AttributeValue':
                return empty($element['AttributeValue']) ? false : null;
            case 'Event':
                return empty($element['Event']) ? false : null;
            case 'Attribute':
                return empty($element['Attribute']) ? false : $element['Attribute']['type'];
            case 'Object':
                return empty($element['Object']) ? false : $element['Object']['name'];
            case 'StandaloneObject':
                return empty($element['StandaloneObject']) ? false : $element['StandaloneObject']['name'];
            case 'GalaxyCluster':
                if (empty($element['GalaxyCluster'][0])) {
                    return false;
                }
                $cluster = $element['GalaxyCluster'][0];
                return $cluster['Galaxy']['name'] ?? $cluster['type'] ?? null;
        }
        return false;
    }

    private function typeLabel($type)
    {
        switch ($type) {
            case 'Event':
                return [__('Events'), 'misp-icon misp-icon-event misp-simple', 'event'];
            case 'Attribute':
                return [__('Attributes'), 'misp-icon misp-icon-attribute misp-simple', 'attribute'];
            case 'Object':
                return [__('Objects'), 'misp-icon misp-icon-object misp-simple', 'object'];
            case 'StandaloneObject':
                return [__('Standalone objects'), 'misp-icon misp-icon-object misp-simple', 'object'];
            case 'GalaxyCluster':
                return [__('Galaxy clusters'), 'misp-icon misp-icon-galaxy misp-simple', 'galaxy'];
            case 'AttributeValue':
                return [__('Values'), 'misp-icon misp-icon-value-intelligence misp-simple', 'valueIntelligence'];
        }
        return [$type, null, null];
    }
}
