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
 * $relation_path => path to an object's attribute's object_relation, named
 *          after the category as the objects index names it (not on cards,
 *          which have a slot of their own for it)
 */

$category = Hash::extract($row, $field['data_path']);

if (empty($category)) {
    return;
}

$isCard = isset($viewMode) && $viewMode === 'card';
$edit = !$isCard && isset($field['edit']) && is_callable($field['edit'])
    ? (int)$field['edit']($row, 'category')
    : 0;

$relation = !$isCard && !empty($field['relation_path'])
    ? (string)Hash::get($row, $field['relation_path'])
    : '';
if ($relation === '') {
    echo $this->element(
        'genericElementsBS5/Badges/category',
        [
            'category' => $category[0],
            'full' => $isCard,
            'edit' => $edit,
        ]
    );
    return;
}
?>
<div class="d-flex align-items-center gap-1">
    <?= $this->element('genericElementsBS5/Badges/category', [
        'category' => $category[0],
        'edit' => $edit,
    ]) ?>
    <?= $this->element('genericElementsBS5/Badges/object_relation', ['relation' => $relation]) ?>
</div>
