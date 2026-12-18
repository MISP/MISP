<?php
/*
 * What the next run of a blueprint does to its sharing group, as one pill
 * ($blueprintFacts, see blueprint_name).
 */
$id = (int)($row['SharingGroupBlueprint']['id'] ?? 0);
$facts = ($blueprintFacts ?? [])[$id] ?? null;
if ($facts === null) {
    return;
}
$wanted = $facts['selects']['count'] ?? null;
if ($facts['selects'] === null) {
    $pill = ['danger', 'fas fa-triangle-exclamation', __('Fails'), __('Its rules cannot be evaluated')];
} elseif ($facts['group'] === 'missing') {
    $pill = ['danger', 'fas fa-link-slash', __('Fails'), __('Its sharing group no longer exists: detach it first')];
} elseif ($facts['group'] === 'none') {
    $pill = ['info', 'fas fa-plus', __('Creates it'), __n('Creates the sharing group with %s organisation', 'Creates the sharing group with %s organisations', $wanted, $wanted)];
} elseif ($facts['add'] + $facts['remove'] === 0) {
    $pill = ['success', 'fas fa-check', __('In step'), __('Its sharing group already holds what the rules select')];
} else {
    $pill = [
        'warning',
        'fas fa-arrows-rotate',
        trim(($facts['add'] ? '+' . $facts['add'] : '') . ' ' . ($facts['remove'] ? '−' . $facts['remove'] : '')),
        __('%s to add, %s to remove', $facts['add'], $facts['remove']),
    ];
}
list($tone, $icon, $text, $title) = $pill;
?>
<span class="badge rounded-pill fw-semibold sgbi-run bg-<?= h($tone) ?>-subtle text-<?= h($tone) ?>-emphasis border border-<?= h($tone) ?>-subtle" title="<?= h($title) ?>"><i class="<?= h($icon) ?> me-1" aria-hidden="true"></i><?= h($text) ?></span>
