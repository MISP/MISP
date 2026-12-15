<?php
$values = $values ?? [];
$count = count($values);
$actionable = count(array_filter($values, function ($row) {
    return ($row['OverCorrelatingValue']['skip'] ?? null) === null;
}));
$skipped = $count - $actionable;

if (!$count) {
    $message = __('None of the selected values are blocked any more.');
} elseif (!$actionable) {
    $message = __n('This value cannot be excluded.', 'None of these values can be excluded.', $count);
} else {
    $message = __n('Exclude this value from correlation?', 'Exclude these %s values from correlation?', $actionable, $actionable);
}

echo $this->element('genericElements/assetLoader', [
    'css' => ['index-cards', 'over-correlations-index'],
]);
echo $this->element('genericElementsBS5/Modals/confirmation_form', [
    'model' => 'OverCorrelatingValue',
    'url' => $baseurl . '/correlations/excludeOverCorrelations',
    'eyebrow' => __('Over-correlating values'),
    'accent' => 'correlation',
    'title' => $actionable
        ? __n('Exclude a value from correlation', 'Exclude %s values from correlation', $actionable, $actionable)
        : __n('Exclude a value from correlation', 'Exclude values from correlation', max(1, $count)),
    'message' => $message,
    'bodyHtml' => $count
        ? $this->element('Correlations/over_correlation_list', ['values' => $values, 'accent' => 'correlation'])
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
