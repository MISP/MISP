<?php
$rules = $rules ?? [];
$count = count($rules);

echo $this->element('genericElements/assetLoader', [
    'css' => ['index-cards', 'correlation-rules-index'],
]);
echo $this->element('genericElementsBS5/Modals/confirmation_form', [
    'model' => 'CorrelationRule',
    'url' => $baseurl . '/correlationRules/deleteSelection',
    'eyebrow' => __('Correlation rules'),
    'accent' => 'danger',
    'title' => $count ? __n('Delete correlation rule', 'Delete %s correlation rules', $count, $count) : __('Delete correlation rules'),
    'message' => $count
        ? __n('Delete this correlation rule?', 'Delete these %s correlation rules?', $count, $count)
        : __('None of the selected rules exist any more.'),
    'bodyHtml' => $count
        ? $this->element('CorrelationRules/rule_list', ['rules' => $rules, 'accent' => 'danger'])
            . $this->element('genericElementsBS5/Forms/field_hint', [
                'text' => __n(
                    'The correlations it blocked or removed are not rebuilt on their own: regenerate the correlations to bring them back.',
                    'The correlations they blocked or removed are not rebuilt on their own: regenerate the correlations to bring them back.',
                    $count
                ),
                'icon' => 'fas fa-rotate mt-1',
            ])
        : '',
    'submitLabel' => __('Delete'),
    'submitIcon' => 'trash',
    'canProceed' => $count > 0,
]);
