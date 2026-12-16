<?php
App::uses('AppHelper', 'View/Helper');

/**
 * An object template's attribute as its Elements tab draws it, in both its
 * card (ObjectTemplateElements/index_card) and its table: what an object
 * needs of it, its type, category and values, whether it repeats and
 * correlates. Rows are ObjectTemplateElementsController::viewElements()'s.
 * Styled by the shared parts of index-cards.css and object-template-view.css
 * (.ote-*).
 */
class TemplateElementHelper extends AppHelper
{
    /** Values shown before the rest are folded into a count. */
    const VALUES = 4;

    /** Categories shown before the rest are folded into a count. */
    const CATEGORIES = 2;

    /**
     * @param array $element
     * @param bool $quiet draw an optional attribute as nothing
     * @return string
     */
    public function need(array $element, $quiet = false)
    {
        $needs = [
            'required' => [__('Required'), __('Every object has it')],
            'oneof' => [__('One of'), __('An object has at least one of the attributes marked so')],
            'optional' => [__('Optional'), __('An object may leave it out')],
        ];
        $need = $element['requirement'] ?? 'optional';
        if ($quiet && $need === 'optional') {
            return '';
        }
        list($label, $title) = $needs[$need] ?? $needs['optional'];
        return sprintf('<span class="otc-need is-%s" title="%s">%s</span>', h($need), h($title), h($label));
    }

    /**
     * need() as a single glyph, for a narrow table column.
     *
     * @param array $element
     * @return string
     */
    public function needIcon(array $element)
    {
        $needs = [
            'required' => ['fas fa-asterisk', __('Required: every object has it')],
            'oneof' => ['fas fa-circle-half-stroke', __('One of: an object has at least one of the attributes marked so')],
            'optional' => ['fa-regular fa-circle', __('Optional: an object may leave it out')],
        ];
        $need = isset($needs[$element['requirement'] ?? null]) ? $element['requirement'] : 'optional';
        list($icon, $title) = $needs[$need];
        return sprintf(
            '<span class="ote-need-ico is-%s" title="%s"><i class="%s" aria-hidden="true"></i><span class="visually-hidden">%s</span></span>',
            h($need),
            h($title),
            h($icon),
            h($title)
        );
    }

    public function name(array $element)
    {
        $description = trim((string)($element['description'] ?? ''));
        return sprintf(
            '<span class="ote-name" title="%s">%s</span>%s',
            h($element['object_relation']),
            h($element['object_relation']),
            $description === '' ? '' : '<span class="ote-desc" title="' . h($description) . '">' . h($description) . '</span>'
        );
    }

    public function type(array $element)
    {
        return '<code class="ote-type" title="' . h(__('Attribute type')) . '">' . h($element['type']) . '</code>';
    }

    /**
     * The categories the template allows, or the type's default one.
     *
     * @param array $element
     * @return string
     */
    public function categories(array $element)
    {
        $categories = $element['categories'] ?? [];
        if (empty($categories)) {
            if (empty($element['default_category'])) {
                return '<span class="dk-none">—</span>';
            }
            return sprintf(
                '<span class="ote-default" title="%s">%s</span>',
                h(__('The template sets no category: the type\'s default')),
                h($element['default_category'])
            );
        }
        return $this->chips($categories, self::CATEGORIES, 'ote-chip', __('Categories the template allows'));
    }

    /**
     * The values the template allows, or the ones it suggests.
     *
     * @param array $element
     * @return string
     */
    public function values(array $element)
    {
        if (!empty($element['values_list'])) {
            return '<span class="ote-values" title="' . h(__('Only these values')) . '">'
                . '<i class="fas fa-lock" aria-hidden="true"></i>'
                . $this->chips($element['values_list'], self::VALUES, 'ote-chip is-value', implode(', ', $element['values_list']))
                . '</span>';
        }
        if (!empty($element['sane_default'])) {
            return '<span class="ote-values is-suggested" title="' . h(__('Suggested values; any other is accepted')) . '">'
                . '<i class="fas fa-lightbulb" aria-hidden="true"></i>'
                . $this->chips($element['sane_default'], self::VALUES, 'ote-chip is-value', implode(', ', $element['sane_default']))
                . '</span>';
        }
        return '<span class="dk-none" title="' . h(__('Any value')) . '">—</span>';
    }

    public function repeatable(array $element, $words = false)
    {
        if (!empty($element['multiple'])) {
            return $this->glyph('fas fa-clone', __('Repeatable'), __('Can appear more than once on one object'), 'is-on', $words);
        }
        return $this->glyph('fas fa-clone', __('Once'), __('At most once on one object'), 'is-off', $words);
    }

    public function correlation(array $element, $words = false)
    {
        if (!empty($element['disable_correlation'])) {
            return $this->glyph('fas fa-link-slash', __('Never correlated'), __('Not correlated with other attributes'), 'is-warn', $words);
        }
        return $this->glyph('fas fa-link', __('Correlated'), __('Correlated with other attributes'), 'is-off', $words);
    }

    public function priority(array $element)
    {
        $priority = (int)($element['ui-priority'] ?? 0);
        return sprintf(
            '<span class="ote-prio%s" title="%s">%s</span>',
            $priority > 0 ? '' : ' is-zero',
            h(__('UI priority: the object form offers the highest first')),
            h($priority)
        );
    }

    private function glyph($icon, $label, $title, $state, $words)
    {
        return sprintf(
            '<span class="ote-flag %s" title="%s"><i class="%s" aria-hidden="true"></i>%s</span>',
            h($state),
            h($title),
            h($icon),
            $words ? h($label) : '<span class="visually-hidden">' . h($label) . '</span>'
        );
    }

    private function chips(array $items, $limit, $class, $title)
    {
        $html = '';
        foreach (array_slice($items, 0, $limit) as $item) {
            $html .= '<span class="' . h($class) . '">' . h($item) . '</span>';
        }
        $more = count($items) - $limit;
        if ($more > 0) {
            $html .= '<span class="ote-chip is-more" title="' . h(implode(', ', array_slice($items, $limit))) . '">+' . h($more) . '</span>';
        }
        return '<span class="ote-chips" title="' . h($title) . '">' . $html . '</span>';
    }
}
