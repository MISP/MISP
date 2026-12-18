<?php
/**
 * Beside a widget's name: whether the modules it draws agree on its
 * headline fact. One source says nothing here.
 *
 * @var array $agreement One entry of the readout's `agreement`
 */
if (empty($agreement) || $agreement['state'] === 'single') {
    return;
}
$split = $agreement['state'] === 'split';
$said = array();
foreach ($agreement['values'] as $value) {
    $said[] = sprintf(
        __('%1$s (%2$s)'),
        $value['label'],
        implode(', ', $value['modules'])
    );
}
?>
<span class="vp-erd-wag vp-erd-is-<?= $split ? 'split' : 'agree' ?>"
      title="<?= h($agreement['fact'] . ': ' . implode($split ? ' ≠ ' : ', ', $said)) ?>">
    <i class="fas <?= $split ? 'fa-not-equal' : 'fa-check' ?>" aria-hidden="true"></i>
    <span><?= h($split ? __('disagree') : __('agree')) ?></span>
</span>
