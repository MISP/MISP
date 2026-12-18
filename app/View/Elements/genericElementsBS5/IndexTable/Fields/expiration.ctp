<?php
/*
 * An auth key's lifetime in a table cell, as its card draws it: how much of it
 * has run, then when it ends. Drawn by the AuthKeyProfile helper
 * (authkeys-index.css).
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
?>
<div class="akk-life akk-life-cell <?= h($life['state']) ?>">
    <?= $ak->lifeBar($life) ?>
    <?= $ak->lifeEnd($life) ?>
</div>
