<?php
/**
 * Whose address this is, in one line and a number.
 *
 * The AS number is the identifier and the holder is what a person
 * reads, so the holder is the headline and the number sits under it —
 * the reverse of how the template orders them. Without a structured
 * holder the number is the headline, and the free-text description
 * stays in its tooltip.
 *
 * @var array $data
 */
$as = $data['headline'];
?>
<div class="vp-rw-in vp-rw-asn">
    <?php if ($as === null): ?>
        <div class="vp-rw-head vp-rw-quiet"><?= h(__('announced')) ?></div>
    <?php else: ?>
        <?php
        $named = $as['holder'] !== null;
        $title = implode(' · ', array_filter(
            array($as['holder'], $as['note'] ?? null),
            function ($one) {
                return $one !== null && $one !== '';
            }
        ));
        ?>
        <div class="vp-rw-head<?= $named ? '' : ' font-monospace' ?>"<?=
            $title === '' ? '' : ' title="' . h($title) . '"' ?>><?=
            h($named ? $as['holder'] : $as['asn']) ?></div>
        <?php if ($named || $as['country'] !== null): ?>
            <div class="vp-rw-sub font-monospace"><?= $named
                ? h($as['asn']) : '' ?><?php
                if ($as['country'] !== null): ?>
                <span class="vp-rw-code"><?= h($as['country']) ?></span>
            <?php endif; ?></div>
        <?php endif; ?>
        <?php if (!empty($as['prefixes'])): ?>
            <div class="vp-rw-metric">
                <span class="vp-rw-metric-n"><?=
                    h(number_format(count($as['prefixes']))) ?></span>
                <span class="vp-rw-metric-l"><?= h(__n(
                    'prefix', 'prefixes', count($as['prefixes'])
                )) ?></span>
            </div>
            <?php
            /*
             * The first prefix, monospaced, because it is the one fact
             * here a reader may want to copy — and one is what the
             * height allows once the count is drawn.
             */
            ?>
            <div class="vp-rw-note font-monospace"><?=
                h($as['prefixes'][0]) ?></div>
        <?php endif; ?>
    <?php endif; ?>
    <?php if (count($data['systems']) > 1): ?>
        <div class="vp-rw-note"><?= h(sprintf(
            __('%s systems'),
            count($data['systems'])
        )) ?></div>
    <?php endif; ?>
</div>
