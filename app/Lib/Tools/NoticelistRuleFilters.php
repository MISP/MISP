<?php
App::uses('IndexFacetFilters', 'Tools');

/**
 * The Filters panel of a noticelist's Notices tab (Overmind). The rows are
 * its rules, read by NoticelistsController::notices().
 */
class NoticelistRuleFilters extends IndexFacetFilters
{
    /** Facet => the values it accepts, null for any. */
    const FACETS = [
        'field' => ['category', 'type'],
        'taxonomy' => null,
        'flag' => ['unmatched', 'untagged'],
    ];

    /**
     * @param array $rule a row of notices()
     * @return array facet => the values the rule carries
     */
    public static function row(array $rule)
    {
        $flags = [];
        if (in_array(false, array_column($rule['values'], 'known'), true)) {
            $flags[] = 'unmatched';
        }
        if (empty($rule['tags'])) {
            $flags[] = 'untagged';
        }
        $taxonomies = [];
        foreach (array_keys($rule['tags']) as $tag) {
            $taxonomies[] = strpos($tag, ':') === false ? '' : strstr($tag, ':', true);
        }
        return [
            'field' => $rule['checked'],
            'taxonomy' => array_values(array_unique(array_filter($taxonomies, 'strlen'))),
            'flag' => $flags,
        ];
    }
}
