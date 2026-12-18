<?php
App::uses('IndexFacetFilters', 'Tools');

/**
 * The Filters panel of a galaxy's clusters index (Overmind): which facets it
 * offers, how their named parameters read, and which clusters each value
 * keeps beside the other filters.
 *
 * The rows come from GalaxyCluster::indexFilterRows(): cluster id => facet =>
 * the values the cluster carries (a cluster can both point to clusters and be
 * pointed to, so every facet is a list).
 */
class GalaxyClusterIndexFilters extends IndexFacetFilters
{
    /** Facet => the values it accepts, null for any. */
    const FACETS = [
        'origin' => ['library', 'local'],
        'published' => ['1', '0'],
        'orgc' => null,
        'distribution' => ['0', '1', '2', '3', '4'],
        'relations' => ['out', 'in', 'none'],
        'relationtype' => null,
        'relatedgalaxy' => null,
        'usage' => ['events', 'none'],
    ];
}
