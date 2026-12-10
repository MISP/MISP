<?php
/*
 * category.ctp
 *
 * Expected:
 * $data_path => item.category'
 *
 * Optional:
 * $edit => function ($row, 'category'): the attribute's id when the table
 *          changes its category in place, 0 otherwise (not on cards)
 */

$category = Hash::extract($row, $field['data_path']);

if (empty($category)) {
    return;
}

$isCard = isset($viewMode) && $viewMode === 'card';
$edit = !$isCard && isset($field['edit']) && is_callable($field['edit'])
    ? (int)$field['edit']($row, 'category')
    : 0;

echo $this->element(
    'genericElementsBS5/Badges/category',
    [
        'category' => $category[0],
        'full' => $isCard,
        'edit' => $edit,
    ]
);
?>
