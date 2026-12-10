<?php
$tag = Hash::extract($row, $field['data_path']);

if (empty($tag)) {
    // A taxonomy entry whose tag does not exist yet, dimmed
    if (!empty($field['uncreated']) && !empty($row['tag'])) {
        echo '<span class="opacity-50">' . $this->TagChip->chip([
            'name' => $row['tag'],
            'colour' => $row['colour'] ?? null,
            'numerical_value' => $row['numerical_value'] ?? null,
        ], ['searchUrl' => '']) . '</span>';
    }
    return;
}

$showFavourite = false;
if (empty($row['tag'])) {
    $showFavourite = true;
}

$badge = $this->element('genericElementsBS5/Badges/tag', [
        'tag' => $tag,
        'local' => $tag['local_only'] ?? false,
        'hiddenClass' => null,
        'showFavourite' => $showFavourite,
        'href' => $viewUrl ?? null,
    ]);
// `rename`: a URL with %id% the chip is renamed through on a double-click (js/tag-rename.js)
if (!empty($field['rename']) && !empty($tag['id'])) {
    printf(
        '<span class="tg-rename" data-tag-rename="%s" data-tag-name="%s" title="%s">%s</span>',
        h(str_replace('%id%', (int)$tag['id'], $field['rename'])),
        h($tag['name'] ?? ''),
        h(__('Double-click to rename')),
        $badge
    );
} else {
    echo $badge;
}

// `source` false leaves out the taxonomy line, for a card that tells it itself
$taxonomy = ($field['source'] ?? true) ? Hash::extract($row, $field['data_path'] . '.Taxonomy') : [];

if (empty($taxonomy) || empty($taxonomy['namespace'])) {
    return;
}

$namespace = h($taxonomy['namespace']);
$canViewTaxonomy = !empty($taxonomy['id']) && $this->Acl->canAccess('taxonomies', 'view');
?>

<div class="ms-4 mt-1">
    <?php if ($canViewTaxonomy): ?>
        <a class="text-decoration-none d-flex align-items-center small "
            href="<?= $baseurl ?>/taxonomies/view/<?= (int)$taxonomy['id'] ?>"
            title="<?= __('View the %s taxonomy', $namespace) ?>"
            aria-label="<?= __('View the %s taxonomy', $namespace) ?>">
            <span class="misp-icon misp-icon-taxonomy misp-simple me-1"></span>
            <?= $namespace ?>
        </a>
    <?php else: ?>
        <p class="text-reset text-decoration-none d-flex align-items-center small "
            href="<?= $baseurl ?>/taxonomies/view/<?= (int)$taxonomy['id'] ?>">
            <span class="misp-icon misp-icon-taxonomy misp-simple me-1"></span>
            <?= $namespace ?>
        </p>
    <?php endif; ?>
</div>