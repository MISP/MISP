<?php
App::uses('IndexFacetFilters', 'Tools');

/**
 * The Filters panel of a taxonomy's Tags tab (Overmind). The rows are the
 * taxonomy's entries, read by TaxonomiesController::taxonomy_tags().
 */
class TaxonomyTagFilters extends IndexFacetFilters
{
    /** Facet => the values it accepts, null for any. */
    const FACETS = [
        'state' => ['created', 'hidden', 'missing'],
        'usage' => ['events', 'attributes', 'unused'],
        'predicate' => null,
    ];

    /**
     * @param array $entry Taxonomy::describeEntries(), with events and attributes
     * @return array facet => the values the entry carries
     */
    public static function row(array $entry)
    {
        $usage = [];
        if (!empty($entry['events'])) {
            $usage[] = 'events';
        }
        if (!empty($entry['attributes'])) {
            $usage[] = 'attributes';
        }
        return [
            'state' => [$entry['state']],
            'usage' => $usage ?: ['unused'],
            'predicate' => [$entry['predicate']],
        ];
    }
}
