<?php
App::uses('AnalystData', 'Model');
/*
 * A collection member drawn by its kind (AnalystData/target_ref), with why it
 * is in the collection and, for a module's answer, where it came from.
 *
 * Reads the unwrapped row CollectionElementsController::index() serves:
 * element_type, its address, `_target`, description and origin.
 */
$type = (string)($row['element_type'] ?? '');
$address = (string)($row[AnalystData::addressColumn($type, 'element')] ?? '');
$origin = is_array($row['origin'] ?? null) ? $row['origin'] : null;
$from = null;
if (!empty($origin['module'])) {
    $from = !empty($origin['value'])
        ? __('from %s on %s', $origin['module'], $origin['value'])
        : __('from %s', $origin['module']);
    if (!empty($origin['ran_at'])) {
        $from .= __(', %s', gmdate('Y-m-d', (int)$origin['ran_at']));
    }
}

$note = '';
if (trim((string)($row['description'] ?? '')) !== '' || $from !== null) {
    $note = '<span class="cv-member-why">'
        . $this->element('genericElementsBS5/Badges/comment', ['comment' => $row['description'] ?? '', 'inline' => true])
        . ($from === null ? '' : '<span class="cv-member-from"><i class="fas fa-puzzle-piece"></i>' . h($from) . '</span>')
        . '</span>';
}
?>
<div class="cv-member">
    <?= $this->element('AnalystData/target_ref', [
        'type' => $type,
        'address' => $address,
        'target' => $row['_target'] ?? null,
        'note' => $note,
        'compact' => true,
    ]) ?>
</div>
