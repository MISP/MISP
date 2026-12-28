<?php
$values = Hash::get($row, $field['data_path']);

if (empty($values)) {
    return;
}

$values = is_array($values) ? $values : [$values];
$urlTemplate = $field['url'] ?? '';
?>

<div class="d-flex flex-wrap gap-2">
    <?php foreach ($values as $id):
        // A Closure builds the link from the row, for a URL that is not the id.
        $currentUrl = $urlTemplate instanceof Closure
            ? (string)$urlTemplate($row)
            : str_replace('%id%', rawurlencode((string)$id), $urlTemplate);
    ?>
        <?php if ($currentUrl === ''): ?>
            <span class="idx-id fw-semibold mb-0"><?= sprintf('#%s', h($id)) ?></span>
        <?php else: ?>
            <a class="text-decoration-underline fw-semibold mb-0 text-dark" href="<?= h($currentUrl) ?>">
                <?= sprintf('#%s', h($id)) ?>
            </a>
        <?php endif; ?>
    <?php endforeach; ?>
</div>