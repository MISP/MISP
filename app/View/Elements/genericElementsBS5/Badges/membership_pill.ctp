<?php
/*
 * One pill of an organisation's standing in a member list: where it is from,
 * or a role it holds there.
 *
 *   $origin  string  'local' or 'remote': the origin pill, nothing else needed
 *   $icon    string  full class attribute of the glyph
 *   $text    string
 *   $tone    string  'success', 'primary' or 'neutral' (default)
 *   $title   string  tooltip
 */
if (!empty($origin)) {
    $local = $origin === 'local';
    $icon = $local ? 'fas fa-house' : 'fas fa-globe';
    $text = $local ? __('Local') : __('Remote');
    $tone = $local ? 'success' : 'neutral';
}
$classes = [
    'success' => 'text-bg-success',
    'primary' => 'bg-primary-subtle text-primary-emphasis border border-primary-subtle',
    'neutral' => 'border bg-body text-body-secondary',
];
?>
<span class="badge rounded-pill fw-normal flex-shrink-0 <?= $classes[$tone ?? 'neutral'] ?? $classes['neutral'] ?>"<?= empty($title) ? '' : ' title="' . h($title) . '"' ?>><i class="<?= h($icon) ?> me-1"></i><?= h($text) ?></span>
