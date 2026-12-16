<?php
/*
 * Confirms excluding the correlating values selected on a correlation index.
 *
 *   $values      rows of value, count, skip (null when acted on)
 *   $model       the form's model, whose id field carries the selection
 *   $action      the CorrelationsController action posted to
 *   $eyebrow     the index the selection comes from
 *   $countTitle  what a count counts, with %s for the number
 */
$values = $values ?? [];
$count = count($values);
$actionable = count(array_filter($values, function ($value) {
    return ($value['skip'] ?? null) === null;
}));
$skipped = $count - $actionable;

if (!$count) {
    $message = __('None of the selected values are listed any more.');
} elseif (!$actionable) {
    $message = __n('This value cannot be excluded.', 'None of these values can be excluded.', $count);
} else {
    $message = __n('Exclude this value from correlation?', 'Exclude these %s values from correlation?', $actionable, $actionable);
}

echo $this->element('genericElements/assetLoader', [
    'css' => ['index-cards', 'correlation-values'],
]);
echo $this->element('genericElementsBS5/Modals/confirmation_form', [
    'model' => $model,
    'url' => $baseurl . '/correlations/' . $action,
    'eyebrow' => $eyebrow,
    'accent' => 'correlation',
    'title' => $actionable
        ? __n('Exclude a value from correlation', 'Exclude %s values from correlation', $actionable, $actionable)
        : __n('Exclude a value from correlation', 'Exclude values from correlation', max(1, $count)),
    'message' => $message,
    'bodyHtml' => $count
        ? $this->element('Correlations/value_list', ['values' => $values, 'countTitle' => $countTitle, 'accent' => 'correlation'])
            . ($skipped && $actionable ? $this->element('genericElementsBS5/Forms/field_hint', [
                'text' => __n('%s value is left out.', '%s values are left out.', $skipped, $skipped),
                'icon' => 'fas fa-circle-minus mt-1',
            ]) : '')
            . ($actionable ? $this->element('genericElementsBS5/Forms/field_hint', [
                'text' => __('An excluded value never correlates, whatever the limit. The correlations already built on it remain until the exclusions are cleaned up.'),
                'icon' => 'fas fa-ban mt-1',
            ]) : '')
        : '',
    'submitLabel' => __('Exclude'),
    'submitIcon' => 'ban',
    'canProceed' => $actionable > 0,
]);
