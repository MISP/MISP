<?php
App::uses('AppHelper', 'View/Helper');
App::uses('OverCorrelationFilters', 'Tools');

/**
 * An over-correlating value as its index draws it in both its card
 * (Correlations/over_correlation_card) and its table. Every value listed is
 * blocked: correlating it found more attributes than the correlation limit.
 * Its occurrence count is only as fresh as the last regeneration. The parts
 * it shares with the other correlation indexes are CorrelationValue's.
 */
class OverCorrelationProfileHelper extends AppHelper
{
    public $helpers = ['CorrelationValue'];

    /**
     * @param array $value an OverCorrelatingValue row
     * @param int $limit the correlation limit
     * @return string over|under|uncounted
     */
    public function standing(array $value, $limit)
    {
        $count = (int)($value['occurrence'] ?? 0);
        if ($count === 0) {
            return 'uncounted';
        }
        return $count >= $limit ? 'over' : 'under';
    }

    /**
     * @param int $limit the correlation limit
     * @return array standing => [icon, label, title]
     */
    private function standings($limit)
    {
        return [
            'over' => ['fas fa-triangle-exclamation', __('Over the limit'), __('Last counted on more attributes than the correlation limit (%s).', $limit)],
            'under' => ['fas fa-arrow-down', __('Under the limit'), __('Last counted under the correlation limit (%s): unblocked the next time it correlates.', $limit)],
            'uncounted' => ['fas fa-hourglass', __('Not counted'), __('No attribute counted: regenerate the occurrence counts if they were never generated.')],
        ];
    }

    /**
     * Where its count stands against the limit, then whether the exclusion
     * list already keeps it out of correlation.
     */
    public function status(array $value, $limit)
    {
        $standing = $this->standing($value, $limit);
        [$icon, $label, $title] = $this->standings($limit)[$standing];
        return $this->CorrelationValue->pills([
            $this->CorrelationValue->pill($standing, $icon, $label, $title),
            empty($value['excluded']) ? '' : $this->CorrelationValue->excludedPill(),
        ]);
    }

    public function limitPill($limit)
    {
        return $this->CorrelationValue->headerPill(
            'fas fa-hexagon-nodes-bolt',
            __('Correlation limit'),
            number_format((int)$limit),
            __('A value that correlates with more attributes than the limit is blocked (MISP.correlation_limit).')
        );
    }

    /**
     * The filters panel's list of standings, with the values each keeps.
     *
     * @param array $counts value => values it keeps, as the controller counts them
     * @param string|null $set the standing filtered on
     * @return array|null the filter bar's dropdown child
     */
    public function scopeList(array $counts, $set)
    {
        $standings = $this->standings(0);
        $line = function ($standing) use ($standings) {
            [$icon, $label] = $standings[$standing];
            return sprintf('<i class="fa-fw %s crv-line is-%s" aria-hidden="true"></i><span>%s</span>', $icon, $standing, h($label));
        };
        return OverCorrelationFilters::panelList($counts, $set, [
            'name' => 'scope',
            'label' => __('Correlation limit'),
            'icon' => 'fas fa-hexagon-nodes-bolt',
            'always' => true,
            'labels' => [
                'over_correlating' => __('Over the limit'),
                'under_limit' => __('Under the limit'),
                'not_counted' => __('Not counted'),
                'not_over_correlating' => __('Under the limit or not counted'),
            ],
            'html' => [
                'over_correlating' => $line('over'),
                'under_limit' => $line('under'),
                'not_counted' => $line('uncounted'),
            ],
        ]);
    }

    private function countTitle($count)
    {
        return $count
            ? __n('Counted on %s attribute', 'Counted on %s attributes', $count, number_format($count))
            : __('Not counted');
    }

    /**
     * The table's count.
     */
    public function occurrences(array $value)
    {
        $count = (int)($value['occurrence'] ?? 0);
        return $this->CorrelationValue->count($count, $this->countTitle($count));
    }

    /**
     * The card's count.
     */
    public function occurrenceCount(array $value)
    {
        $count = (int)($value['occurrence'] ?? 0);
        return $this->CorrelationValue->cardCount(
            $count,
            __n('occurrence', 'occurrences', $count),
            $this->countTitle($count),
            'misp-icon misp-icon-attribute misp-simple'
        );
    }
}
