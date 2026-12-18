<?php
/*
 * A sharing group blueprint's name, linked to its view, over its rules in
 * words: how many conditions, and the filters they use. $blueprintFacts and
 * $filterLabels come from SharingGroupBlueprintsController::index().
 */
$b = $row['SharingGroupBlueprint'] ?? [];
$id = (int)($b['id'] ?? 0);
$facts = ($blueprintFacts ?? [])[$id] ?? null;
$labels = $filterLabels ?? [];
$isCard = isset($viewMode) && $viewMode === 'card';

// org_id, org_uuid and org_name all read "Organisation": one mention each.
$uses = [];
foreach (array_keys($facts['filters'] ?? []) as $key) {
    $look = $labels[$key] ?? ['label' => $key, 'icon' => 'fas fa-circle-question'];
    $uses[$look['label']] = $look['icon'];
}
$conditions = (int)($facts['conditions'] ?? 0);
?>
<div class="sgbi-name<?= $isCard ? ' is-card' : '' ?>">
    <?php if (!$isCard): ?>
        <a class="sgbi-name-link" href="<?= h($baseurl . '/sharing_group_blueprints/view/' . $id) ?>"><?= h($b['name'] ?? '') ?></a>
    <?php endif; ?>
    <div class="sgbi-rules">
        <?php if ($conditions === 0): ?>
            <span class="sgbi-rules-none"><?= __('No rule yet') ?></span>
        <?php else: ?>
            <span class="sgbi-rules-count"><i class="fas fa-sitemap" aria-hidden="true"></i><?= h(__n('%s condition on', '%s conditions on', $conditions, $conditions)) ?></span>
            <?php foreach ($uses as $label => $icon): ?>
                <span class="sgbi-filter"><i class="<?= h($icon) ?>" aria-hidden="true"></i><?= h($label) ?></span>
            <?php endforeach; ?>
        <?php endif; ?>
    </div>
</div>
