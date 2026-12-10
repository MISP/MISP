<?php
App::uses('IndexFacetFilters', 'Tools');

/**
 * The Filters panel of the taxonomies index (Overmind). The rows come from
 * Taxonomy::indexFilterRows().
 */
class TaxonomyIndexFilters extends IndexFacetFilters
{
    /** Facet => the values it accepts, null for any. */
    const FACETS = [
        'enabled' => ['1', '0'],
        'required' => ['1', '0'],
        'highlighted' => ['1', '0'],
        'exclusive' => ['taxonomy', 'predicates', 'none'],
        'tags' => ['all', 'some', 'none'],
    ];
}
