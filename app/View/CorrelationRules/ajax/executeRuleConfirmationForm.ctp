<?php
$impact = (int)($impact ?? 0);
$onDemand = !empty($onDemand);
$rules = empty($rule) ? [] : [$rule];

if ($onDemand) {
    $message = __('The on-demand correlation engine applies the rules as it reads the correlations: there is nothing to execute.');
} else {
    $message = __('Apply this rule to the correlations already built?');
}
$warning = !$onDemand && $impact > 1
    ? __('The correlations between the %s events it selects are deleted.', $impact)
    : null;

$bodyHtml = '';
if (!empty($rules)) {
    $bodyHtml = $this->element('CorrelationRules/rule_list', ['rules' => $rules, 'accent' => 'correlation']);
    if (!$onDemand && $impact < 2) {
        $bodyHtml .= $this->element('genericElementsBS5/Forms/field_hint', [
            'text' => $impact === 1
                ? __('It selects a single event now: there is nothing to delete.')
                : __('It selects no event now: there is nothing to delete.'),
        ]);
    }
}

echo $this->element('genericElements/assetLoader', [
    'css' => ['index-cards', 'correlation-rules-index'],
]);
echo $this->element('genericElementsBS5/Modals/confirmation_form', [
    'model' => 'CorrelationRule',
    'url' => $baseurl . '/correlationRules/executeRule/' . (int)$id,
    'hiddenField' => false,
    'eyebrow' => __('Correlation rules'),
    'accent' => 'correlation',
    'title' => __('Execute correlation rule'),
    'message' => $message,
    'bodyHtml' => $bodyHtml,
    'warning' => $warning,
    'submitLabel' => __('Execute'),
    'submitIcon' => 'rocket',
    'canProceed' => !$onDemand,
]);
