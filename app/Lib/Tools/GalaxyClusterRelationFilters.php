<?php
App::uses('IndexFacetFilters', 'Tools');

/**
 * The Filters panel of the galaxy cluster relationships index (Overmind):
 * where a relationship comes from, and its type. The index can hold every
 * relationship of the galaxy library, so each facet filters in SQL and is
 * counted there, by GalaxyClusterRelation::indexCounts().
 */
class GalaxyClusterRelationFilters extends IndexFacetFilters
{
    const FACETS = [
        'context' => ['default', 'custom'],
        'type' => null,
    ];

    /**
     * @param array $filters facet => value, as fromParams()
     * @return array facet => its find condition
     */
    public static function conditions(array $filters)
    {
        $conditions = [];
        if (isset($filters['context'])) {
            $conditions['context'] = ['GalaxyClusterRelation.default' => $filters['context'] === 'default'];
        }
        if (isset($filters['type'])) {
            $conditions['type'] = ['GalaxyClusterRelation.referenced_galaxy_cluster_type' => $filters['type']];
        }
        return $conditions;
    }
}
