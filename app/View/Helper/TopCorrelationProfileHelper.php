<?php
App::uses('AppHelper', 'View/Helper');
App::uses('EventCardTool', 'Tools/EventOverview');

/**
 * A top correlation as its index draws it in both its card
 * (Correlations/top_correlation_card) and its table: a value with its
 * count against the first one's, and whether its correlations are
 * hidden. The count is of correlations, or of the attributes carrying the
 * value under the on-demand engine, as of the last ranking. The parts it
 * shares with the other correlation indexes are CorrelationValue's.
 */
class TopCorrelationProfileHelper extends AppHelper
{
    public $helpers = ['CorrelationValue'];

    /**
     * In place of the count line, when the search matches too many values to
     * rank them.
     */
    public function overflowNote($limit)
    {
        return sprintf(
            '<span class="text-warning-emphasis"><i class="fas fa-triangle-exclamation me-1" aria-hidden="true"></i>%s</span>',
            h(__('More than %s values match: narrow the search.', number_format($limit)))
        );
    }

    /**
     * Whether its correlations are hidden: blocked as over-correlating, or
     * excluded.
     */
    public function status(array $entry)
    {
        $cv = $this->CorrelationValue;
        return $cv->pills([
            empty($entry['blocked']) ? '' : $cv->pill(
                'blocked',
                'fas fa-hexagon-nodes-bolt',
                __('Blocked'),
                __('An over-correlating value: its correlations are hidden and it gains no new ones.')
            ),
            empty($entry['excluded']) ? '' : $cv->excludedPill(),
        ]);
    }

    /**
     * The name of what the counts count, for the table's column.
     */
    public function countName($onDemand)
    {
        return $onDemand ? __('Attributes') : __('Correlations');
    }

    private function countTitle($count, $onDemand)
    {
        return $onDemand
            ? __n('Carried by %s attribute', 'Carried by %s attributes', $count, number_format($count))
            : __n('%s correlation', '%s correlations', $count, number_format($count));
    }

    /**
     * Its count as a share of the first one's.
     */
    public function bar(array $entry, $first)
    {
        $count = (int)($entry['count'] ?? 0);
        $share = $first > 0 ? min(100, round(100 * $count / $first, 1)) : 0;
        return sprintf(
            '<span class="crv-bar" title="%s"><i style="width:%s%%"></i></span>',
            h(__('%s%% of the first value\'s count', $share)),
            $share
        );
    }

    /**
     * The table's count, then its share of the first one's.
     */
    public function share(array $entry, $first, $onDemand)
    {
        $count = (int)($entry['count'] ?? 0);
        return '<span class="crv-share">'
            . $this->CorrelationValue->count($count, $this->countTitle($count, $onDemand))
            . $this->bar($entry, $first)
            . '</span>';
    }

    /**
     * The card's count.
     */
    public function cardCount(array $entry, $onDemand)
    {
        $count = (int)($entry['count'] ?? 0);
        return $onDemand
            ? $this->CorrelationValue->cardCount($count, __n('attribute', 'attributes', $count), $this->countTitle($count, true), 'misp-icon misp-icon-attribute misp-simple')
            : $this->CorrelationValue->cardCount($count, __n('correlation', 'correlations', $count), $this->countTitle($count, false), 'fas fa-link text-correlation');
    }

    /**
     * When the ranking was last generated, for the header.
     *
     * @param int $rankedAt unix time, 0 when never
     */
    public function rankedPill($rankedAt)
    {
        $cv = $this->CorrelationValue;
        if (!$rankedAt) {
            return $cv->headerPill(
                'fas fa-clock-rotate-left',
                __('Never ranked'),
                '',
                __('Regenerate the ranking to list the top correlations.')
            );
        }
        return $cv->headerPill(
            'fas fa-clock-rotate-left',
            __('Ranked'),
            EventCardTool::ago($rankedAt, time()),
            __('Ranked on %s. The counts are those of that moment: regenerate the ranking to refresh them.', date('Y-m-d H:i:s', $rankedAt))
        );
    }
}
