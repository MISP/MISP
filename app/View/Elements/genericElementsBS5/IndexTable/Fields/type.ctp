<?php
/*
 * type.ctp
 *
 * Expected:
 * $data_path => item.type'
 *
 * Optional:
 * $edit => function ($row, 'type'): the attribute's id when the table changes
 *          its type in place, 0 otherwise (not on cards)
 */

$type = Hash::extract($row, $field['data_path']);

if (empty($type) || $type[0] === "") {
    return;
}

$isCard = isset($viewMode) && $viewMode === 'card';
$edit = !$isCard && isset($field['edit']) && is_callable($field['edit'])
    ? (int)$field['edit']($row, 'type')
    : 0;

echo $this->element(
    'genericElementsBS5/Badges/type',
    [
        'type' => $type[0],
        'edit' => $edit,
    ]
);
?>
