<?php
App::uses('IndexFacetFilters', 'Tools');

/**
 * The Filters panel of an object template's Elements tab (Overmind). The rows
 * are the template's elements, read by ObjectTemplateElementsController::viewElements().
 */
class ObjectTemplateElementFilters extends IndexFacetFilters
{
    /** Facet => the values it accepts, null for any. */
    const FACETS = [
        'requirement' => ['required', 'oneof', 'optional'],
        'type' => null,
        'flag' => ['multiple', 'nocorrelation', 'values', 'suggested'],
    ];

    /**
     * @param array $element a row of viewElements(), with its requirement
     * @return array facet => the values the element carries
     */
    public static function row(array $element)
    {
        $flags = [];
        if (!empty($element['multiple'])) {
            $flags[] = 'multiple';
        }
        if (!empty($element['disable_correlation'])) {
            $flags[] = 'nocorrelation';
        }
        if (!empty($element['values_list'])) {
            $flags[] = 'values';
        } else if (!empty($element['sane_default'])) {
            $flags[] = 'suggested';
        }
        return [
            'requirement' => [$element['requirement']],
            'type' => [(string)$element['type']],
            'flag' => $flags,
        ];
    }
}
