<?php
App::uses('IndexFacetFilters', 'Tools');

/**
 * The Filters panel of the tags index (Overmind). A tags table can hold tens
 * of thousands of rows, so each facet value is an SQL predicate: it filters
 * the page and is counted in the database, the rows are never loaded.
 */
class TagIndexFilters extends IndexFacetFilters
{
    /** Facet => the values it accepts, null for any. */
    const FACETS = [
        'kind' => ['taxonomy', 'galaxy', 'namespace', 'free'],
        'visibility' => ['visible', 'hidden'],
        'export' => ['yes', 'no'],
        'scope' => ['global', 'local'],
        'restriction' => ['none', 'org', 'user'],
        'favouritesOnly' => ['1', '0'],
        'usage' => ['events', 'attributes', 'unused'],
    ];

    /**
     * @param Model $Tag
     * @param array $context namespaces: the taxonomies' namespaces;
     *              favourites: the reader's favourite tag ids; usage: whether
     *              the usage facet is offered (it reads every event, so it is
     *              only exact for a reader who sees them all)
     * @return array facet => value => SQL predicate on the Tag alias
     */
    public static function predicates(Model $Tag, array $context)
    {
        $db = $Tag->getDataSource();
        $namespaces = [];
        foreach ($context['namespaces'] ?? [] as $namespace) {
            $namespaces[] = $db->value(mb_strtolower((string)$namespace), 'string');
        }
        $namespaces = array_unique($namespaces);
        // A name's namespace: what comes before its first colon
        $inTaxonomy = empty($namespaces)
            ? '1 = 0'
            : "LOWER(SUBSTRING(Tag.name, 1, POSITION(':' IN Tag.name) - 1)) IN (" . implode(', ', $namespaces) . ')';
        $favourites = array_map('intval', $context['favourites'] ?? []);
        $inFavourites = empty($favourites) ? '1 = 0' : 'Tag.id IN (' . implode(', ', $favourites) . ')';
        $predicates = [
            'kind' => [
                'taxonomy' => "Tag.is_galaxy = 0 AND $inTaxonomy",
                'galaxy' => 'Tag.is_galaxy = 1',
                'namespace' => "Tag.is_galaxy = 0 AND Tag.name LIKE '%:%' AND NOT ($inTaxonomy)",
                'free' => "Tag.is_galaxy = 0 AND Tag.name NOT LIKE '%:%'",
            ],
            'visibility' => [
                'visible' => 'Tag.hide_tag = 0',
                'hidden' => 'Tag.hide_tag = 1',
            ],
            'export' => [
                'yes' => 'Tag.exportable = 1',
                'no' => 'Tag.exportable = 0',
            ],
            'scope' => [
                'global' => 'Tag.local_only = 0',
                'local' => 'Tag.local_only = 1',
            ],
            'restriction' => [
                'none' => 'Tag.org_id = 0 AND Tag.user_id = 0',
                'org' => 'Tag.org_id <> 0',
                'user' => 'Tag.user_id <> 0',
            ],
            'favouritesOnly' => [
                '1' => $inFavourites,
                '0' => "NOT ($inFavourites)",
            ],
        ];
        if (!empty($context['usage'])) {
            $eventTags = $db->fullTableName(ClassRegistry::init('EventTag'));
            $attributeTags = $db->fullTableName(ClassRegistry::init('AttributeTag'));
            $onEvents = "EXISTS (SELECT 1 FROM $eventTags etg WHERE etg.tag_id = Tag.id)";
            $onAttributes = "EXISTS (SELECT 1 FROM $attributeTags atg WHERE atg.tag_id = Tag.id)";
            $predicates['usage'] = [
                'events' => $onEvents,
                'attributes' => $onAttributes,
                'unused' => "NOT $onEvents AND NOT $onAttributes",
            ];
        }
        return $predicates;
    }

    /**
     * @param array $filters facet => value, as fromParams()
     * @param array $predicates as predicates()
     * @return string[] the conditions the filters set
     */
    public static function conditions(array $filters, array $predicates)
    {
        $conditions = [];
        foreach ($filters as $name => $value) {
            if (isset($predicates[$name][$value])) {
                $conditions[] = '(' . $predicates[$name][$value] . ')';
            }
        }
        return $conditions;
    }

    /**
     * Each facet's values with the tags they keep beside the other filters,
     * counted in one query for the facets not set and one per facet set.
     *
     * @param Model $Tag
     * @param array $base the conditions every count keeps (the search)
     * @param array $filters facet => value, as fromParams()
     * @param array $predicates as predicates()
     * @return array facet => value => tags, values keeping none left out
     */
    public static function counts(Model $Tag, array $base, array $filters, array $predicates)
    {
        $db = $Tag->getDataSource();
        $table = $db->fullTableName($Tag);
        $batches = [];
        foreach (array_keys($predicates) as $name) {
            $batches[isset($filters[$name]) ? $name : ''][] = $name;
        }
        $counts = array_fill_keys(array_keys($predicates), []);
        foreach ($batches as $left => $names) {
            $others = $filters;
            unset($others[$left]);
            $parts = self::conditions($others, $predicates);
            if (!empty($base)) {
                array_unshift($parts, $base);
            }
            $where = $db->conditions(empty($parts) ? [] : ['AND' => $parts], true, true, $Tag);
            $fields = $keys = [];
            foreach ($names as $name) {
                foreach ($predicates[$name] as $value => $sql) {
                    $alias = 'c' . count($fields);
                    $fields[] = "SUM(CASE WHEN $sql THEN 1 ELSE 0 END) AS $alias";
                    $keys[$alias] = [$name, (string)$value];
                }
            }
            $result = $db->fetchAll(sprintf('SELECT %s FROM %s AS Tag%s', implode(', ', $fields), $table, $where));
            $row = $result[0][0] ?? [];
            foreach ($keys as $alias => [$name, $value]) {
                $n = (int)($row[$alias] ?? 0);
                if ($n > 0 || ($filters[$name] ?? null) === $value) {
                    $counts[$name][$value] = $n;
                }
            }
        }
        return $counts;
    }
}
