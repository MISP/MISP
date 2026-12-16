<?php
App::uses('IndexFacetFilters', 'Tools');

/**
 * The Filters panel of the over-correlating values index (Overmind). The
 * table can hold every value the instance has ever blocked, so each facet
 * value is an SQL predicate: it filters the page and is counted in the
 * database, the rows are never loaded.
 */
class OverCorrelationFilters extends IndexFacetFilters
{
    /**
     * Facet => the values it accepts. `not_over_correlating` (under the limit
     * or not counted) is the API's older reading, accepted but not listed.
     */
    const FACETS = [
        'scope' => ['over_correlating', 'under_limit', 'not_counted', 'not_over_correlating'],
    ];

    /** The values the panel lists, in reading order. */
    const LISTED = ['over_correlating', 'under_limit', 'not_counted'];

    /**
     * @param Model $OverCorrelatingValue
     * @param int $limit the correlation limit
     * @return array facet => value => SQL predicate on the OverCorrelatingValue alias
     */
    public static function predicates(Model $OverCorrelatingValue, $limit)
    {
        $occurrence = $OverCorrelatingValue->getDataSource()->name('OverCorrelatingValue.occurrence');
        $limit = (int)$limit;
        return [
            'scope' => [
                'over_correlating' => "$occurrence >= $limit",
                'under_limit' => "$occurrence > 0 AND $occurrence < $limit",
                'not_counted' => "$occurrence = 0",
                'not_over_correlating' => "$occurrence < $limit",
            ],
        ];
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
}
