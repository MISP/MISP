<?php
App::uses('AppHelper', 'View/Helper');
App::uses('EventCardTool', 'Tools/EventOverview');
App::uses('OverCorrelationFilters', 'Tools');

/**
 * An over-correlating value as its index draws it in both its card
 * (Correlations/over_correlation_card) and its table. Every value listed is
 * blocked: correlating it found more attributes than the correlation limit.
 * Its occurrence count is only as fresh as the last regeneration. Styled by
 * over-correlations-index.css (.ocv-*), on the index card tokens.
 */
class OverCorrelationProfileHelper extends AppHelper
{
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
        $out = sprintf(
            '<span class="dk-status ocv-state is-%s" title="%s"><i class="%s" aria-hidden="true"></i>%s</span>',
            $standing,
            h($title),
            $icon,
            h($label)
        );
        if (!empty($value['excluded'])) {
            $out .= sprintf(
                '<span class="dk-status ocv-state is-excluded" title="%s"><i class="fas fa-ban" aria-hidden="true"></i>%s</span>',
                h(__('A correlation exclusion keeps it out of correlation.')),
                h(__('Excluded'))
            );
        }
        return '<span class="ocv-states">' . $out . '</span>';
    }

    /**
     * The limit the counts stand against, as a pill leading the header's
     * description line.
     */
    public function limitPill($limit)
    {
        return sprintf(
            '<span class="ocv-limit d-inline-flex align-items-center gap-2 border rounded bg-body-tertiary px-2 lh-base" title="%s">'
            . '<i class="fas fa-hexagon-nodes-bolt" aria-hidden="true"></i><span>%s</span><b>%s</b></span>',
            h(__('A value that correlates with more attributes than the limit is blocked (MISP.correlation_limit).')),
            h(__('Correlation limit')),
            h(number_format((int)$limit))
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
            return sprintf('<i class="fa-fw %s ocv-line is-%s" aria-hidden="true"></i><span>%s</span>', $icon, $standing, h($label));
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

    public function searchUrl(array $value, $baseurl)
    {
        return $baseurl . '/attributes/index?value=' . rawurlencode('"' . ($value['value'] ?? '') . '"');
    }

    /**
     * The value, linked to the attributes that carry it.
     */
    public function valueLink(array $value, $baseurl)
    {
        $text = (string)($value['value'] ?? '');
        if ($text === '') {
            return '<span class="dk-none">' . h(__('No value')) . '</span>';
        }
        return sprintf(
            '<a class="ocv-val" href="%s" title="%s">%s</a>',
            h($this->searchUrl($value, $baseurl)),
            h(__('Attributes with the value %s', $text)),
            h($text)
        );
    }

    private function countTitle($count)
    {
        return __n('Counted on %s attribute', 'Counted on %s attributes', $count, number_format($count));
    }

    /**
     * The table's count: the number alone, a muted 0.
     */
    public function occurrences(array $value)
    {
        $count = (int)($value['occurrence'] ?? 0);
        if (!$count) {
            return sprintf('<span class="ocv-zero" title="%s">0</span>', h(__('Not counted')));
        }
        return sprintf('<span title="%s">%s</span>', h($this->countTitle($count)), h(EventCardTool::compactCount($count)));
    }

    /**
     * The card's count, as the events index draws its counts.
     */
    public function occurrenceCount(array $value)
    {
        $count = (int)($value['occurrence'] ?? 0);
        return sprintf(
            '<span class="dk-n%s" title="%s"><i class="misp-icon misp-icon-attribute misp-simple" aria-hidden="true"></i><b>%s</b>%s</span>',
            $count ? '' : ' is-zero',
            h($count ? $this->countTitle($count) : __('Not counted')),
            h(EventCardTool::compactCount($count)),
            h(__n('occurrence', 'occurrences', $count))
        );
    }
}
