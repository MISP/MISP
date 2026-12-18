<?php
App::uses('AppHelper', 'View/Helper');

/**
 * How a correlation exclusion matches a value, as Correlation's exclusion
 * matcher reads it (%x% contains, %x ends with, x% starts with, anything
 * else exact, case aside), and the pieces its index draws in both its card
 * (CorrelationExclusions/index_card) and its table. Styled by
 * correlation-exclusions-index.css (.cxk-*), on the events index's card
 * tokens.
 */
class CorrelationExclusionProfileHelper extends AppHelper
{
    /**
     * @param string $value
     * @return array kind (exact|startsWith|endsWith|contains), the term it looks for
     */
    public function kind($value)
    {
        $value = (string)$value;
        $first = substr($value, 0, 1);
        $last = substr($value, -1);
        if ($first === '%' && $last === '%') {
            return ['contains', substr($value, 1, -1)];
        }
        if ($first === '%') {
            return ['endsWith', substr($value, 1)];
        }
        if ($last === '%') {
            return ['startsWith', substr($value, 0, -1)];
        }
        return ['exact', $value];
    }

    /**
     * @param string $kind
     * @return array icon, label, what it excludes (sprintf, the term)
     */
    public function matchingInfo($kind)
    {
        $kinds = [
            'exact' => ['fas fa-equals', __('Exact'), __('Any value equal to %s')],
            'startsWith' => ['fas fa-align-left', __('Starts with'), __('Any value starting with %s')],
            'endsWith' => ['fas fa-align-right', __('Ends with'), __('Any value ending with %s')],
            'contains' => ['fas fa-magnifying-glass', __('Contains'), __('Any value containing %s')],
        ];
        return $kinds[$kind] ?? $kinds['exact'];
    }

    /**
     * How it matches, as an icon and a label; what it excludes in the tooltip.
     */
    public function matching(array $exclusion)
    {
        [$kind, $term] = $this->kind($exclusion['value'] ?? '');
        [$icon, $label, $gloss] = $this->matchingInfo($kind);
        return sprintf(
            '<span class="cxk-match is-%s" title="%s"><i class="%s" aria-hidden="true"></i><span>%s</span></span>',
            h($kind),
            h(sprintf($gloss, '"' . $term . '"') . ', ' . __('case aside')),
            h($icon),
            h($label)
        );
    }

    /**
     * The value, its wildcards muted.
     */
    public function valueCode(array $exclusion)
    {
        $value = (string)($exclusion['value'] ?? '');
        [$kind, $term] = $this->kind($value);
        $wild = '<span class="cxk-wild">%</span>';
        return sprintf(
            '<code class="cxk-val" title="%s">%s%s%s</code>',
            h($value),
            in_array($kind, ['endsWith', 'contains'], true) ? $wild : '',
            h($term),
            in_array($kind, ['startsWith', 'contains'], true) ? $wild : ''
        );
    }

    /**
     * The table's value cell: the value, its comment under it.
     */
    public function identity(array $exclusion)
    {
        $comment = trim((string)($exclusion['comment'] ?? ''));
        return sprintf(
            '<span class="cxk-id">%s%s</span>',
            $this->valueCode($exclusion),
            $comment === '' ? '' : sprintf('<span class="cxk-id-desc" title="%s">%s</span>', h($comment), h($comment))
        );
    }
}
