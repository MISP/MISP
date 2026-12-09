<?php
/**
 * One `time` child of the filter bar: several "since" filters behind one
 * button, each a row of presets or a custom date range (index-filters.js).
 * A `choices` child is the same rows without dates: each filter takes one of
 * its own presets, or nothing.
 *
 * - name    : the button's own name, for `data-ifp-open`
 * - label   : button label
 * - icon    : classes of the button's icon
 * - fields  : [{name, label, aliases, presets, note}], each filter it sets,
 *             unprefixed; an alias is read like the name and dropped when it
 *             is set; `presets` replaces the child's for that row, `note`
 *             follows the row's label
 * - presets : [{value, label, title}], time deltas the filters take
 * - note    : a line under the button, outside the popover
 *
 * A range goes in the URL as the `[from, to]` list the index reads; in the
 * query string that is `from||to`.
 *
 * @var array $child
 * @var IndexFilterState $state
 * @var bool $deferred whether the bar waits for Apply (its hint says so)
 */
$fields = [];
$count = 0;
foreach ($child['fields'] as $field) {
    $value = null;
    foreach (array_merge([$field['name']], $field['aliases'] ?? []) as $key) {
        $value = $state->getList($key) ?? $state->get($key);
        if (is_string($value) && strpos($value, '||') !== false) {
            $value = explode('||', $value, 2);
        }
        if ($value !== null) {
            break;
        }
    }
    if ($value !== null) {
        $count++;
    }
    $fields[] = [
        'name' => $field['name'],
        'label' => $field['label'],
        'aliases' => $field['aliases'] ?? [],
        'presets' => $field['presets'] ?? null,
        'note' => $field['note'] ?? null,
        'value' => $value,
    ];
}
$choices = ($child['type'] ?? 'time') === 'choices';
$config = [
    'kind' => $choices ? 'choices' : 'time',
    'name' => $child['name'],
    'label' => $child['label'],
    'fields' => $fields,
    'presets' => $child['presets'] ?? [],
    'strings' => [
        'any' => __('Any'),
        'anyTitle' => __('No limit'),
        'custom' => __('Custom'),
        'customTitle' => __('Pick dates'),
        'from' => __('From'),
        'to' => __('To'),
        'hint' => trim((count($fields) > 2 ? __('All rows apply together.') . ' '
            : (count($fields) > 1 ? __('Both rows apply together.') . ' ' : ''))
            . (empty($deferred) ? __('Applies when you close the picker.') : __('Kept until you apply the filters.'))),
    ],
];
?>
<?php if (!empty($child['note'])): ?><div class="ifp-picktop"><?php endif; ?>
<div class="ifp-picker flex-shrink-0" data-ifp-swap="picker-<?= h($child['name']) ?>" data-ifp-picker="<?= h(json_encode($config, JSON_UNESCAPED_UNICODE)) ?>">
    <button type="button" class="btn btn-sm btn-outline-secondary ifp-btn<?= $count ? ' is-set' : '' ?>" aria-expanded="false" aria-haspopup="dialog" data-tour="index-picker-<?= h($child['name']) ?>">
        <?php if (!empty($child['icon'])): ?>
            <i class="<?= h($child['icon']) ?>" aria-hidden="true"></i>
        <?php endif; ?>
        <span class="ifp-btn-label"><?= h($child['label']) ?></span>
        <?php if ($count): ?>
            <span class="badge rounded-pill bg-primary" aria-label="<?= h(__n('%s set', '%s set', $count, $count)) ?>"><?= h($count) ?></span>
        <?php endif; ?>
        <i class="fas fa-chevron-down ifp-caret" aria-hidden="true"></i>
    </button>
    <div class="ifp-pop ifp-pop-time<?= $choices ? ' ifp-pop-choices' : '' ?>" role="dialog" tabindex="-1" aria-label="<?= h($child['label']) ?>" hidden></div>
</div>
<?php if (!empty($child['note'])): ?>
    <div class="ifp-pick-note"><?= h($child['note']) ?></div>
</div>
<?php endif; ?>
