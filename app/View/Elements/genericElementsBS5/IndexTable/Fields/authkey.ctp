<?php
/*
 * An auth key in a table cell, headed as its card heads it: a key tile, the
 * key masked (struck through once expired), Read only when it is, its
 * comment under it. Drawn by the AuthKeyProfile helper (authkeys-index.css).
 *
 * Expected:
 *   $field['data_path'] => path to the AuthKey array (e.g. 'AuthKey')
 */
$key = Hash::get($row, $field['data_path']);
if (empty($key)) {
    return;
}
$ak = $this->AuthKeyProfile;
$life = $ak->lifetime($key);
$comment = trim((string)($key['comment'] ?? ''));
?>
<div class="akk-key-cell <?= h($life['state']) ?>">
    <span class="akk-glyph" aria-hidden="true"><i class="fas fa-key"></i></span>
    <div class="akk-key-t">
        <span class="akk-key-line">
            <?php if (!empty($viewUrl)): ?>
                <a class="akk-key" href="<?= h($viewUrl) ?>"><?= $ak->masked($key) ?></a>
            <?php else: ?>
                <span class="akk-key"><?= $ak->masked($key) ?></span>
            <?php endif; ?>
            <?php if (!empty($key['read_only'])): ?>
                <span class="akk-state is-ro" title="<?= h(__('Can query, cannot change anything')) ?>"><i class="fas fa-lock" aria-hidden="true"></i><?= h(__('Read only')) ?></span>
            <?php endif; ?>
        </span>
        <?= $this->element('genericElementsBS5/Badges/comment', ['comment' => $comment, 'column' => true, 'class' => 'akk-comment']) ?>
    </div>
</div>
