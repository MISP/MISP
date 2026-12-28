<?php
$event = Hash::get($row, $field['data_path']);
$attrCount = (int)Hash::get($event, 'attribute_count', 0);
$objCount = (int)Hash::get($event, 'object_count', 0);
$corrCount = (int)Hash::get($event, 'correlation_count', 0);
// `url` (%id%) points the links elsewhere than the local event, for a remote one
$contentsUrl = empty($field['url'])
    ? $this->Html->url(['action' => 'view2', $event['id']])
    : h(str_replace('%id%', rawurlencode((string)$event['id']), $field['url']));

?>

<div class="d-flex flex-column flex-wrap gap-2">

    <?php if ($attrCount !== 0): ?>
        <a class="d-inline-flex align-items-center fw-bold text-nowrap text-decoration-none text-attribute" href="<?= $contentsUrl ?>#tab-attributes">
            <span class="misp-icon misp-icon-attribute misp-simple misp-icon-md me-1"></span>
            <span><?= h($attrCount) ?> <?= $attrCount > 1 ? __('Attributes') : __('Attribute') ?></span>
        </a>
    <?php endif; ?>

    <?php if ($objCount !== 0): ?>
        <a class="d-inline-flex align-items-center fw-bold text-nowrap text-decoration-none text-object" href="<?= $contentsUrl ?>#tab-objects">
            <span class="misp-icon misp-icon-object misp-simple misp-icon-md me-1"></span>
            <span><?= h($objCount) ?> <?= $objCount > 1 ? __('Objects') : __('Object') ?></span>
        </a>
    <?php endif; ?>

    <?php if ($corrCount !== 0): ?>
        <a class="d-inline-flex align-items-center fw-bold text-nowrap text-decoration-none text-correlation" href="<?= $contentsUrl ?>#tab-correlation">
            <i class="fas fa-link me-1"></i>
            <span><?= h($corrCount) ?> Correlations</span>
        </a>
    <?php endif; ?>

</div>