<?php
/*
 * Fields and sections of an event template, counted as the view's Structure
 * tab counts them: text blocks are layout, not something the reporter fills.
 */
$structure = Hash::get($row, $field['data_path']);
$structure = is_array($structure) ? $structure : [];

$sectionCount = 0;
$fieldCount = 0;
foreach ($structure as $el) {
    $type = is_array($el) ? ($el['type'] ?? '') : '';
    if ($type === 'section') {
        $sectionCount++;
    } elseif ($type !== '' && $type !== 'text_block') {
        $fieldCount++;
    }
}
?>
<div class="d-flex flex-column text-nowrap" style="line-height:1.35;">
    <span class="fw-semibold<?= $fieldCount === 0 ? ' text-body-secondary' : '' ?>">
        <i class="fas fa-list-check fa-fw me-1 text-body-secondary"></i><?= h(__n('%s field', '%s fields', $fieldCount, $fieldCount)) ?>
    </span>
    <span class="text-body-secondary" style="font-size:.8rem;">
        <i class="fas fa-layer-group fa-fw me-1"></i><?= h(__n('%s section', '%s sections', $sectionCount, $sectionCount)) ?>
    </span>
</div>
