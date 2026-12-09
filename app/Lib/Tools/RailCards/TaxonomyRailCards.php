<?php
App::uses('LazyRailCards', 'Tools/RailCards');

/**
 * Rail cards for a taxonomy. $taxonomy is Taxonomy::getTaxonomy($id), with
 * each entry's existing_tag resolved.
 */
class TaxonomyRailCards extends LazyRailCards
{
    const VALUE_SAMPLE = 6;
    const USAGE_LIMIT = 10;

    protected function railCardUrl()
    {
        return '/taxonomies/railCard/';
    }

    protected function lazyCards()
    {
        return [
            'taxonomy-usage' => ['list', __('Most used'), 'fas fa-ranking-star', 'usage'],
        ];
    }

    /**
     * The vocabulary (Taxonomies/Rail/vocabulary): its tags by whether they
     * exist on this instance, its values per predicate, and every predicate
     * with its first values, exclusivity and score.
     *
     * @param array $taxonomy Taxonomy::getTaxonomy(), entries resolved
     * @return array
     */
    public function vocabulary(array $taxonomy)
    {
        $t = $taxonomy['Taxonomy'];
        $Taxonomy = ClassRegistry::init('Taxonomy');
        $predicates = $Taxonomy->predicateList($t['id']);
        foreach ($predicates as $value => $predicate) {
            $predicates[$value] += ['count' => 0, 'created' => 0, 'hidden' => 0, 'values' => [], 'state' => null, 'tagId' => null];
        }
        $states = ['created' => 0, 'hidden' => 0, 'missing' => 0];
        $scores = [];
        $twoLevel = false;
        foreach ($Taxonomy->describeEntries($taxonomy, $predicates) as $entry) {
            if (!isset($predicates[$entry['predicate']])) {
                continue;
            }
            $state = $entry['state'];
            $states[$state]++;
            $p = &$predicates[$entry['predicate']];
            $p['count']++;
            if ($state !== 'missing') {
                $p[$state]++;
            }
            if ($entry['value'] === null) {
                $p['state'] = $state;
                $p['tagId'] = $state === 'missing' ? null : (int)$entry['existing_tag']['Tag']['id'];
            } else {
                $twoLevel = true;
                if (count($p['values']) < self::VALUE_SAMPLE) {
                    $p['values'][] = $entry['value_label'];
                }
            }
            if (isset($entry['numerical_value']) && is_numeric($entry['numerical_value'])) {
                $scores[] = $entry['numerical_value'] + 0;
                if ($entry['value'] === null) {
                    $p['score'] = $entry['numerical_value'] + 0;
                }
            }
            unset($p);
        }
        $exclusive = !empty($t['exclusive'])
            ? 'taxonomy'
            : count(array_filter(array_column($predicates, 'exclusive')));
        $total = count($taxonomy['entries']);
        return RailCard::element(
            'taxonomy-vocabulary',
            __('Vocabulary'),
            'fas fa-book',
            'Taxonomies/Rail/vocabulary',
            [
                'namespace' => $t['namespace'],
                'total' => $total,
                'states' => $states,
                'twoLevel' => $twoLevel,
                'exclusive' => $exclusive,
                'scores' => $scores ? [min($scores), max($scores)] : null,
                'predicates' => array_values($predicates),
            ],
            $total === 0,
            [
                'link' => ['label' => __('Tags'), 'href' => '#tab-tags'],
                'empty' => __('This taxonomy defines no tag.'),
            ]
        );
    }

    /**
     * The taxonomy's tags carried by the most events the user can see
     * (Taxonomies/Rail/usage).
     *
     * @param array $user
     * @param array $taxonomy
     * @return array
     */
    public function usage(array $user, array $taxonomy)
    {
        $namespace = $taxonomy['Taxonomy']['namespace'];
        $byTag = [];
        foreach ($taxonomy['entries'] as $entry) {
            if (!empty($entry['existing_tag'])) {
                $byTag[(int)$entry['existing_tag']['Tag']['id']] = $entry;
            }
        }
        $EventTag = ClassRegistry::init('EventTag');
        $counts = $EventTag->countForTags(array_keys($byTag), $user);
        $counts = array_filter(array_map('intval', $counts));
        arsort($counts);
        $top = array_slice($counts, 0, self::USAGE_LIMIT, true);
        $last = $EventTag->lastEventDateForTags(array_keys($top), $user);
        $rows = [];
        if (!empty($top)) {
            $Taxonomy = ClassRegistry::init('Taxonomy');
            $entries = $Taxonomy->describeEntries(
                ['Taxonomy' => $taxonomy['Taxonomy'], 'entries' => array_intersect_key($byTag, $top)],
                $Taxonomy->predicateList($taxonomy['Taxonomy']['id'])
            );
            foreach ($top as $tagId => $count) {
                $entry = $entries[$tagId];
                $rows[] = [
                    'tag_id' => (int)$tagId,
                    'name' => $entry['tag'],
                    'label' => $entry['value'] === null ? $entry['predicate'] : $entry['value_label'],
                    'expanded' => $entry['expanded'],
                    'predicate' => $entry['value'] === null ? null : $entry['predicate'],
                    'colour' => $entry['existing_tag']['Tag']['colour'] ?? null,
                    'count' => $count,
                    'last' => isset($last[$tagId]) ? strtotime($last[$tagId]) : null,
                ];
            }
        }
        list(, $title, $icon) = $this->head('taxonomy-usage');
        return RailCard::element(
            'taxonomy-usage',
            $title,
            $icon,
            'Taxonomies/Rail/usage',
            [
                'namespace' => $namespace,
                'tags' => count($taxonomy['entries']),
                'inUse' => count($counts),
                'events' => $EventTag->eventCountForTags(array_keys($counts), $user),
                'rows' => $rows,
            ],
            empty($rows),
            ['empty' => __('No event carries a tag from this taxonomy.'), 'lazy' => true]
        );
    }

    /**
     * The installed version against the one shipped in app/files/taxonomies.
     *
     * @param array $taxonomy
     * @param bool $mayUpdate
     * @return array
     */
    public function freshness(array $taxonomy, $mayUpdate)
    {
        $t = $taxonomy['Taxonomy'];
        $installed = (int)$t['version'];
        $shipped = ClassRegistry::init('Taxonomy')->shippedVersion($t['namespace']);
        $action = null;
        if ($shipped === null) {
            $state = 'muted';
            $headline = __('Not one of the taxonomies shipped with MISP.');
        } else if ($shipped > $installed) {
            $state = 'warn';
            $headline = __('Version %s is shipped; this instance has version %s.', $shipped, $installed);
            if ($mayUpdate) {
                $action = ['label' => __('Update taxonomies'), 'href' => '/taxonomies/update', 'method' => 'post'];
            }
        } else {
            $state = 'ok';
            $headline = __('Up to date with the shipped version.');
        }
        $items = [['label' => __('Installed'), 'value' => __('Version %s', $installed)]];
        if ($shipped !== null) {
            $items[] = [
                'label' => __('Shipped'),
                'value' => __('Version %s', $shipped),
                'tone' => $shipped > $installed ? 'warn' : null,
            ];
        }
        return RailCard::status('taxonomy-freshness', __('Freshness'), 'fas fa-rotate', $state, $headline, $items, $action);
    }
}
