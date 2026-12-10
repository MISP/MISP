<?php
$missing = (int)($defaults['missing'] ?? 0);
$shipped = (int)($defaults['shipped'] ?? 0);

if ($missing === 0) {
    $message = __('Every feed shipped with MISP is already on this instance.');
} else {
    $message = __n(
        'Add the one feed shipped with MISP that is not on this instance yet?',
        'Add the %s feeds shipped with MISP that are not on this instance yet?',
        $missing,
        number_format($missing)
    );
}

echo $this->element('genericElementsBS5/Modals/confirmation_form', [
    'title' => __('Load default feed metadata'),
    'description' => __n('%s feed ships with MISP', '%s feeds ship with MISP', $shipped, number_format($shipped)),
    'model' => 'Feed',
    'hiddenField' => false,
    'url' => $baseurl . '/feeds/loadDefaultFeeds',
    'message' => $message,
    'bodyHtml' => $missing === 0 ? '' : $this->element('genericElementsBS5/Forms/field_hint', [
        'text' => __('They are added disabled. The feeds already here are left untouched.'),
    ]),
    'submitLabel' => __('Load'),
    'submitIcon' => 'box-open',
    'canProceed' => $missing > 0,
]);
