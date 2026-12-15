<?php
/**
 * The full comparison: the profile picked beside this one, then the
 * value under assessment read by both, row by row, and the values
 * pinned. The other profile is grey and this one the primary colour all
 * the way down, so a number says whose it is before it is read. It
 * computes and writes nothing. Shared by the view's modal and the
 * simulate page.
 *
 * @var array $base This profile
 * @var array|null $against The profile it is compared with
 * @var string $against_kind `saved`, `in_force` or `other`
 * @var array $against_options The picker's groups (`__againstOptions()`)
 * @var bool $edited Whether this side carries an unsaved change
 * @var array|null $detail
 * @var string|null $focus
 * @var array $values
 * @var array $comparison
 * @var array $comparison_set
 * @var int $context_builds
 * @var array|null $dates
 * @var bool $candidate_valid
 * @var array $errors
 * @var array $warnings
 * @var array $bands
 * @var bool $modal
 */
App::uses('ValueUrlTool', 'Tools/ValueIntelligence');

$bench = array(
    'detail' => $detail,
    'focus' => $focus,
    'values' => $values,
    'comparison' => $comparison,
    'comparison_set' => $comparison_set,
    'context_builds' => $context_builds,
    'dates' => isset($dates) ? $dates : null,
);
$benched = !empty($values) ? $values[0] : null;
$isPinned = $benched !== null && in_array($benched, $comparison_set, true);
$edited = !empty($edited);
$sides = array(
    'was' => $against === null
        ? __('nothing')
        : array('saved' => __('saved'), 'in_force' => __('in force'),
            'other' => __('other'))[$against_kind],
    'now' => $edited ? __('edited') : __('this profile'),
);
$picked = $against === null
    ? ''
    : ($against_kind === 'saved' ? 'saved' : (string)$against['id']);
$againstQuery = ($modal ? array('full' => 1) : array())
    + ($benched === null ? array() : array('value' => $benched));
$againstUrl = $this->Html->url(array('action' => 'simulate', $base['id']))
    . (empty($againstQuery) ? '' : '?' . http_build_query($againstQuery));
?>
<div class="ap-compare" data-ap-compare-board>
    <div class="ap-cmp-value">
        <div class="ap-cmp-value-main">
            <span class="ap-cmp-value-k"><?= h(__('Value under assessment')) ?></span>
            <?php if ($benched !== null): ?>
                <span class="ap-cmp-value-v"><?= h($benched) ?></span>
                <span class="pill t-plain"><?= h($isPinned ? __('pinned') : __('not pinned')) ?></span>
                <?php if (!$modal): ?>
                    <?= $this->Form->postLink($isPinned ? __('Unpin') : __('Pin'),
                        array('action' => $isPinned ? 'unpin' : 'pin', ValueUrlTool::encode($benched)),
                        array('class' => 'btn btn-sm btn-outline-primary py-0 px-2')) ?>
                <?php endif; ?>
            <?php else: ?>
                <span class="ap-cmp-value-none"><?= h(__('none chosen')) ?></span>
            <?php endif; ?>
        </div>
        <?php if (!$modal): ?>
            <div class="bench-pick">
                <div class="input-group input-group-sm">
                    <input type="text" class="form-control form-control-sm"
                           data-ap-bench-input autocomplete="off" spellcheck="false"
                           placeholder="<?= h(__('try a value — an IP, a domain, a hash')) ?>">
                    <button type="button" class="btn btn-sm btn-outline-primary"
                            data-ap-bench=""><?= h(__('Try it')) ?></button>
                </div>
                <?php if (!empty($values)): ?>
                    <div class="bench-quick">
                        <span class="wb-sub"><?= h(__('yours:')) ?></span>
                        <?php foreach ($values as $candidate): ?>
                            <button type="button" class="chip <?= $candidate === $benched ? 'is-on' : '' ?>"
                                    data-ap-bench="<?= h($candidate) ?>"><?= h($candidate) ?></button>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>
            </div>
        <?php endif; ?>
    </div>

    <div class="ap-compare-sides">
        <div class="ap-side is-was">
            <span class="ap-key is-was"><span class="ap-key-dot" aria-hidden="true"></span><?=
                h($sides['was']) ?></span>
            <div class="ap-side-t">
                <label class="visually-hidden" for="ap-against"><?= h(__('Compare with')) ?></label>
                <select id="ap-against" class="form-select form-select-sm ap-against"
                        data-ap-against data-ap-against-url="<?= h($againstUrl) ?>">
                    <?php if ($against === null): ?>
                        <option value="" selected><?= h(__('Nothing: no profile is in force')) ?></option>
                    <?php endif; ?>
                    <?php foreach ($against_options as $group): ?>
                        <optgroup label="<?= h($group['label']) ?>">
                            <?php foreach ($group['options'] as $option): ?>
                                <option value="<?= h($option['value']) ?>"<?=
                                    $option['value'] === $picked ? ' selected' : '' ?>><?=
                                    h($option['in_force']
                                        ? sprintf(__('%s (in force)'), $option['label'])
                                        : $option['label']) ?></option>
                            <?php endforeach; ?>
                        </optgroup>
                    <?php endforeach; ?>
                </select>
                <span><?= h($against === null
                    ? __('No profile applies to you, so this column is what no'
                        . ' scoring at all looks like.')
                    : array(
                        'saved' => __('This profile as it was last saved.'),
                        'in_force' => __('The profile your pages are scored by today.'),
                        'other' => __('Not the profile your pages are scored by.'),
                    )[$against_kind]) ?></span>
            </div>
        </div>
        <span class="ap-compare-vs" aria-hidden="true"><?= h(__('vs')) ?></span>
        <div class="ap-side is-now">
            <span class="ap-key is-now"><span class="ap-key-dot" aria-hidden="true"></span><?=
                h($sides['now']) ?></span>
            <div class="ap-side-t">
                <b><?= h($base['name']) ?></b>
                <span><?= h($edited
                    ? __('With your unsaved changes, scored in memory and never written.')
                    : __('As saved.')) ?></span>
            </div>
        </div>
    </div>

    <?php foreach ($errors as $error): ?>
        <div class="wb-note bad mb-2"><?= h($error) ?></div>
    <?php endforeach; ?>
    <?php foreach ($warnings as $warning): ?>
        <div class="wb-note warn mb-2"><?= h($warning) ?></div>
    <?php endforeach; ?>
    <?php if (!$candidate_valid): ?>
        <div class="wb-note bad mb-2">
            <b><?= h(__('This candidate could not be saved.')) ?></b>
            <?= h(__('It is simulated anyway — seeing what a document would'
                . ' do is how you find out that it is wrong.')) ?>
        </div>
    <?php endif; ?>

    <div class="wb-bench ap-compare-bench">
        <?= $this->element('AnalystProfiles/bench', array(
            'bench' => $bench,
            'bands' => $bands,
            'full' => true,
            'modal' => $modal,
            'profileId' => $base['id'],
            'sides' => $sides,
        )) ?>
    </div>
    <p class="ap-compare-note">
        <b class="num"><?= h($context_builds) ?></b>
        <?= h(__n('context build.', 'context builds.', $context_builds)) ?>
        <?= $context_builds <= count($values)
            ? h(__('The two profiles have the same exclusions, so both columns'
                . ' are scored over the same rows and only the weighting'
                . ' differs.'))
            : h(__('The two profiles exclude different rows, so each column is'
                . ' scored over a different set of them — the row counts'
                . ' themselves differ.')) ?>
    </p>
</div>
