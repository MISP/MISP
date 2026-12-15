<?php
App::uses('AppHelper', 'View/Helper');
App::uses('EventCardTool', 'Tools/EventOverview');

/**
 * A correlating value as the correlation indexes draw it (over-correlating
 * values, top correlations): linked to the attributes carrying it, its
 * count, its status pills and the facts leading the page header. Styled by
 * correlation-values.css (.crv-*), on the index card tokens.
 */
class CorrelationValueHelper extends AppHelper
{
    public function searchUrl($value, $baseurl)
    {
        return $baseurl . '/attributes/index?value=' . rawurlencode('"' . (string)$value . '"');
    }

    /**
     * The value, linked to the attributes that carry it.
     */
    public function valueLink($value, $baseurl)
    {
        $text = (string)$value;
        if ($text === '') {
            return '<span class="dk-none">' . h(__('No value')) . '</span>';
        }
        return sprintf(
            '<a class="crv-val" href="%s" title="%s">%s</a>',
            h($this->searchUrl($text, $baseurl)),
            h(__('Attributes with the value %s', $text)),
            h($text)
        );
    }

    /**
     * @param string $tone a .crv-state modifier: over, under, uncounted, blocked, excluded
     */
    public function pill($tone, $icon, $label, $title)
    {
        return sprintf(
            '<span class="dk-status crv-state is-%s" title="%s"><i class="%s" aria-hidden="true"></i>%s</span>',
            $tone,
            h($title),
            $icon,
            h($label)
        );
    }

    public function excludedPill()
    {
        return $this->pill('excluded', 'fas fa-ban', __('Excluded'), __('A correlation exclusion keeps it out of correlation.'));
    }

    /**
     * Pills side by side, nothing when there are none.
     */
    public function pills(array $pills)
    {
        $pills = array_filter($pills);
        return empty($pills) ? '' : '<span class="crv-states">' . implode('', $pills) . '</span>';
    }

    /**
     * A fact of the page as a pill: icon, label, then a value in bold.
     *
     * @param string $value escaped here
     */
    public function headerPill($icon, $label, $value, $title)
    {
        return sprintf(
            '<span class="crv-fact d-inline-flex align-items-center gap-2 border rounded bg-body-tertiary px-2 lh-base" title="%s">'
            . '<i class="%s" aria-hidden="true"></i><span>%s</span>%s</span>',
            h($title),
            $icon,
            h($label),
            (string)$value === '' ? '' : '<b>' . h($value) . '</b>'
        );
    }

    /**
     * The header's description line: its fact pills, then its text.
     */
    public function headerLine(array $pills, $text)
    {
        return '<span class="d-inline-flex align-items-center gap-3 flex-wrap">'
            . implode('', $pills)
            . '<span>' . h($text) . '</span></span>';
    }

    /**
     * A table or list count: the number alone, compact, a muted 0.
     */
    public function count($count, $title)
    {
        $count = (int)$count;
        if (!$count) {
            return sprintf('<span class="crv-zero" title="%s">0</span>', h($title));
        }
        return sprintf('<span title="%s">%s</span>', h($title), h(EventCardTool::compactCount($count)));
    }

    /**
     * A card count, as the events index draws its counts.
     */
    public function cardCount($count, $noun, $title, $icon)
    {
        $count = (int)$count;
        return sprintf(
            '<span class="dk-n%s" title="%s"><i class="%s" aria-hidden="true"></i><b>%s</b>%s</span>',
            $count ? '' : ' is-zero',
            h($title),
            $icon,
            h(EventCardTool::compactCount($count)),
            h($noun)
        );
    }
}
