<?php
/**
 * A returned object's attributes, as the indexes draw attributes: the value
 * with its "in MISP" mark, category and relation, type, IDS.
 *
 * @var array $attributes Shaped attributes, `known` filled where it was asked
 */
$title = __(
    'MISP already holds this value somewhere you can see it.'
    . ' Check before adding it again.'
);
?>
<table class="table table-hover align-middle mb-0 ix-table vp-e-table">
    <thead><tr>
        <th><?= h(__('Value')) ?></th>
        <th><?= h(__('Category')) ?></th>
        <th><?= h(__('Type')) ?></th>
        <th class="text-center"><?= h(__('IDS')) ?></th>
    </tr></thead>
    <tbody>
        <?php foreach ($attributes as $attribute): ?>
            <tr>
                <td class="text-break"><?= $this->element('genericElementsBS5/IndexTable/Fields/attribute_value', array(
                    'row' => array('Attribute' => $attribute),
                    'field' => array('data_path' => 'Attribute', 'remote' => true, 'show_distribution' => false),
                )) ?><?php if (!empty($attribute['known'])): ?><span class="vp-e-known vp-e-known-mark"
                    title="<?= h($title) ?>"><?= h(__('in MISP')) ?><span class="visually-hidden"> — <?= h(__('already')) ?></span></span><?php endif; ?></td>
                <td>
                    <div class="d-flex align-items-center gap-1">
                        <?= $this->element('genericElementsBS5/Badges/category', array(
                            'category' => $attribute['category'] ?? '',
                            'full' => (string)($attribute['relation'] ?? '') !== '',
                        )) ?>
                        <?= $this->element('genericElementsBS5/Badges/object_relation', array('relation' => $attribute['relation'] ?? '')) ?>
                    </div>
                </td>
                <td><?= $this->element('genericElementsBS5/Badges/type', array('type' => $attribute['type'] ?? '')) ?></td>
                <td class="text-center"><?= $this->element('genericElementsBS5/IndexTable/Fields/ids', array(
                    'row' => $attribute,
                    'field' => array('data_path' => 'to_ids', 'readonly' => true),
                )) ?></td>
            </tr>
        <?php endforeach; ?>
    </tbody>
</table>
