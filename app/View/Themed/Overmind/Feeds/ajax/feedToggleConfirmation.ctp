<?php
$ids = json_decode($feedList, true) ?: [];
$count = count($ids);
$isAll = !empty($isAll);
$field = !empty($cache) ? __('caching') : __('pulling');

if (!empty($enable)) {
    $title = !empty($cache) ? __('Enable feed caching') : __('Enable feeds');
    if ($isAll && $count === 0) {
        $message = __('Every feed already has %s enabled.', $field);
    } elseif ($isAll) {
        $message = __n(
            'Enable %s for the one feed that does not have it yet?',
            'Enable %s for the %2$s feeds that do not have it yet?',
            $count,
            $field,
            $count
        );
    } else {
        $message = __n(
            'Enable %s for the selected feed?',
            'Enable %s for the %2$s selected feeds?',
            $count,
            $field,
            $count
        );
    }
    $submitClass = 'btn btn-success';
    $submitIcon = 'play';
} else {
    $title = !empty($cache) ? __('Disable feed caching') : __('Disable feeds');
    if ($isAll && $count === 0) {
        $message = __('No feed has %s enabled.', $field);
    } elseif ($isAll) {
        $message = __n(
            'Disable %s for the one feed that has it enabled?',
            'Disable %s for the %2$s feeds that have it enabled?',
            $count,
            $field,
            $count
        );
    } else {
        $message = __n(
            'Disable %s for the selected feed?',
            'Disable %s for the %2$s selected feeds?',
            $count,
            $field,
            $count
        );
    }
    $submitClass = 'btn btn-danger';
    $submitIcon = 'stop';
}

$hintHtml = '';
if (!empty($cache) && !empty($enable) && $count > 0) {
    $hintHtml = $this->element('genericElementsBS5/Forms/field_hint', [
        'text' => __('The caches themselves are built by "Cache all feeds".'),
    ]);
}

echo $this->element('genericElementsBS5/Modals/confirmation_form', [
    'title' => $title,
    'model' => 'Feed',
    'hiddenField' => false,
    'url' => $this->request->here(false),
    'message' => $message,
    'bodyHtml' => $hintHtml,
    'submitLabel' => !empty($cache)
        ? (!empty($enable) ? __('Enable caching') : __('Disable caching'))
        : (!empty($enable) ? __('Enable') : __('Disable')),
    'submitClass' => $submitClass,
    'submitIcon' => $submitIcon,
    'canProceed' => $count > 0,
]);
