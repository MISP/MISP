<?php
/*
 * When a collection member was added and, where the user may see it, by
 * whom (`_adder`, set by CollectionElementsController::index()).
 */
$created = $row['created'] ?? null;
$stamp = empty($created) ? false : strtotime((string)$created);
$adder = $row['_adder'] ?? null;
$isCard = isset($viewMode) && $viewMode === 'card';
?>
<div class="cv-added">
    <?php if ($stamp === false): ?>
        <span class="text-body-secondary">&mdash;</span>
    <?php else: ?>
        <span class="cv-added-when" title="<?= h(date('Y-m-d H:i:s', $stamp)) ?>">
            <?= $isCard ? h(__('Added %s', date('Y-m-d', $stamp))) : h(date('Y-m-d', $stamp)) ?>
        </span>
    <?php endif; ?>
    <?php if (!empty($adder)): ?>
        <span class="cv-added-who" title="<?= h($adder) ?>"><?= h(__('by %s', $adder)) ?></span>
    <?php endif; ?>
</div>
