<?php
/**
 * In the resolution widget's head: the shape of what came back, without
 * what the readout's reading already says.
 *
 * @var array $shape The readout's `shape`
 */
$parts = array_values(array_filter((array)($shape['parts'] ?? array()), function ($part) {
    return empty($part['said']);
}));
$kinds = array_column($parts, 'kind');
// A bare count of records under no domain is what the table shows.
if (empty($parts) || $kinds === array('approx')
    || ($kinds === array('count') && empty($shape['domains']))
) {
    return;
}
?>
<div class="vp-erd-shape">
    <span class="vp-erd-k"><?= h(__('Shape')) ?></span>
    <span class="vp-erd-shape-body">
        <?php foreach ($parts as $i => $part): ?>
            <?php if ($i > 0): ?>
                <span class="vp-erd-shape-sep">·</span>
            <?php endif; ?>
            <?php if ($part['kind'] === 'types'): ?>
                <span class="vp-erd-shape-types">
                    <?php foreach ($shape['types'] as $type): ?>
                        <span class="vp-erd-shape-ty"><span class="vp-erd-shape-rec"><?= h($type['record']) ?></span><?=
                            h(number_format($type['n'])) ?></span>
                    <?php endforeach; ?>
                </span>
            <?php elseif ($part['kind'] === 'approx'): ?>
                <button type="button" class="vp-erd-shape-approx" data-vp-erd-fold aria-expanded="false"
                        aria-controls="vp-erd-approx-w">
                    <?= h($part['text']) ?>
                    <i class="fas fa-circle-info" aria-hidden="true"></i>
                </button>
            <?php elseif ($part['kind'] === 'top' && !empty($shape['top']['domain'])
                && substr($part['text'], -strlen($shape['top']['domain'])) === $shape['top']['domain']
            ): ?>
                <span class="vp-erd-shape-p"><?= h(substr($part['text'], 0, -strlen($shape['top']['domain'])))
                    ?><span class="vp-erd-shape-dom"><?= h($shape['top']['domain']) ?></span></span>
            <?php else: ?>
                <span class="vp-erd-shape-p<?= $part['kind'] === 'count' ? ' vp-erd-is-lead' : '' ?>"><?= h($part['text']) ?></span>
            <?php endif; ?>
        <?php endforeach; ?>
    </span>
    <?php if (in_array('approx', $kinds, true) && !empty($shape['approx_note'])): ?>
        <span class="vp-erd-shape-note" id="vp-erd-approx-w" hidden><?= h($shape['approx_note']) ?></span>
    <?php endif; ?>
</div>
