<?php
/*
 * The feed overlap analysis, opened from the feeds index header.
 */
?>
<?= $this->element('genericElementsBS5/Forms/modal_header', [
    'eyebrow' => __('Feeds'),
    'title' => __('Feed overlap analysis'),
    'titleIcon' => 'fas fa-table-cells',
    'description' => __('How many cached values the feeds and MISP servers have in common.'),
    'close' => true,
]) ?>

<div class="px-4 py-4">
    <?= $this->element('Feeds/overlap', ['comparison' => $comparison]) ?>
</div>

<?= $this->element('genericElementsBS5/Forms/modal_footer', [
    'hint' => __('Compared on the cached values: cache the feeds again to bring it up to date.'),
    'cancel' => ['label' => __('Close'), 'icon' => ''],
    'submit' => false,
    'bleed' => true,
]) ?>
