<?php
/**
 * The signal-strength bands, drawn against what the enabled signals can
 * actually reach.
 *
 * The bound is not a setting: it is the largest positive value in each
 * enabled signal's points map, summed. Drawing the boundaries against
 * it is what makes `medium` above `high` — or a band nothing could ever
 * reach — visibly wrong rather than silently saved.
 *
 * @var array $strip `bound`, `attainable`, `bands`, `problems`, `ok`,
 *                   and in the editor `title`, `blurb` and `fields`
 * @var array|null $marks Values to mark on the strip: `now` and `was`
 * @var bool|null $editable
 */
$editable = !empty($editable);
?>
<?= $this->element('AnalystProfiles/block_head', array('block' => $strip)) ?>
<?= $this->element('AnalystProfiles/strip_bar', array(
    'strip' => $strip,
    'marks' => isset($marks) ? $marks : array(),
)) ?>

<?php if (!empty($strip['fields'])): ?>
    <?= $this->element('AnalystProfiles/block_fields', array(
        'block' => array('fields' => $strip['fields']),
        'editable' => $editable,
    )) ?>
<?php endif; ?>

<?php foreach ($strip['problems'] as $problem): ?>
    <div class="wb-note <?= empty($problem['advisory']) ? 'bad' : 'warn' ?> mt-2">
        <?= h($problem['message']) ?>
    </div>
<?php endforeach; ?>

<?php if (empty($strip['attainable']['reliable'])): ?>
    <div class="wb-note warn mt-2">
        <?= h(sprintf(
            __n(
                'One enabled signal has no upper limit, so the score can'
                    . ' go past this mark: %s.',
                '%2$s enabled signals have no upper limit, so the score'
                    . ' can go past this mark: %1$s.',
                count($strip['attainable']['unbounded'])
            ),
            implode(', ', $strip['attainable']['unbounded']),
            count($strip['attainable']['unbounded'])
        )) ?>
    </div>
<?php endif; ?>
