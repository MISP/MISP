<?php
/*
 * The body of the noticelist's Coverage card
 * (NoticelistRailCards::coverage()) on the shared Composition frame
 * (rail-cards.css, .cmp-*): this instance's categories by whether picking
 * one on the attribute form shows a notice (one vertical bar), then every
 * category and the types it names, each with the notices it shows. A value
 * the instance does not know never matches; it shows with what it was
 * likely meant as. The rest is noticelist-view.css (.nlc-*).
 *
 *   $card['data']  ['enabled', 'rules', 'categories', 'types', 'typeTotal',
 *                   'unknown']
 */
App::uses('NoticelistRules', 'Tools');

$data = $card['data'];
$rules = array_column($data['rules'], null, 'position');
$categories = $data['categories'];
$types = $data['types'];
$plural = function ($n, $one, $many) {
    return __n($one, $many, $n, number_format($n));
};
$covered = count(array_filter($categories));
$uncovered = count($categories) - $covered;
$unknown = ['category' => [], 'type' => []];
foreach ($data['unknown'] as [$field, $value, $position, $near]) {
    $unknown[strpos($field, 'type') !== false && strpos($field, 'category') === false ? 'type' : 'category'][] = [$value, $position, $near];
}
$unknownCount = count($data['unknown']);

// A notice's number, its first words as a tooltip
$badges = function (array $positions) use ($rules) {
    $out = '';
    foreach ($positions as $position) {
        $message = NoticelistRules::message($rules[$position]);
        $out .= sprintf(
            '<span class="nlc-no" title="%s">%s</span>',
            h(__('Notice %s: %s', $position, mb_strimwidth($message, 0, 140, '…'))),
            h($position)
        );
    }
    return $out;
};
$neverTitle = function ($value, $near, $what) {
    return $near === null
        ? __('No %s is called "%s" on this instance: it never matches', $what, $value)
        : __('No %s is called "%s" on this instance: it never matches. It was likely meant as "%s".', $what, $value, $near);
};

// A category value that never matches sits after the category it was likely meant as
$unknownAfter = [];
foreach ($unknown['category'] as $never) {
    $unknownAfter[isset($categories[$never[2]]) ? $never[2] : ''][] = $never;
}
$neverCell = function (array $never) use ($badges, $neverTitle) {
    [$value, $position, $near] = $never;
    return sprintf(
        '<li class="nlc-cell is-never" title="%s"><i class="fas fa-triangle-exclamation nlc-mark" aria-hidden="true"></i>'
            . '<span class="nlc-name">%s%s</span><span class="nlc-end">%s</span></li>',
        h($neverTitle($value, $near, __('category'))),
        h($value),
        $near === null ? '' : ' <small>→ ' . h($near) . '</small>',
        $badges([$position])
    );
};

$rulesText = [];
if (!$data['enabled']) {
    $rulesText[] = ['fas fa-power-off', __('Disabled: the form shows none of its notices'), __('Only an enabled noticelist speaks up on the attribute form'), true];
}
if (!empty($types)) {
    $rulesText[] = ['misp-icon misp-icon-attribute misp-simple', $plural(count($types), '%s attribute type', '%s attribute types'), __('%s of the %s attribute types show a notice too', number_format(count($types)), number_format($data['typeTotal'])), false];
}
if ($unknownCount) {
    $rulesText[] = ['fas fa-triangle-exclamation', $plural($unknownCount, '%s value never matches', '%s values never match'), implode("\n", array_map(function ($u) {
        return $u[1] . ($u[3] === null ? '' : ' → ' . $u[3]);
    }, $data['unknown'])), true];
}
?>
<div class="cmp-wrap nlc">
    <div class="cmp is-two">
        <div class="cmp-origin">
            <div class="cmp-obar" role="img" aria-label="<?= h(__('%s categories show a notice, %s do not', number_format($covered), number_format($uncovered))) ?>">
                <?php if ($covered): ?>
                    <span class="is-accent" style="flex-grow: <?= $covered ?>;" title="<?= h($plural($covered, '%s category shows a notice', '%s categories show a notice')) ?>"></span>
                <?php endif; ?>
                <?php if ($uncovered): ?>
                    <span class="is-muted" style="flex-grow: <?= $uncovered ?>;" title="<?= h($plural($uncovered, '%s category shows none', '%s categories show none')) ?>"></span>
                <?php endif; ?>
            </div>
            <div class="cmp-otext">
                <div class="cmp-lede">
                    <span class="cmp-num"><?= h(number_format($covered)) ?></span>
                    <span class="cmp-num-label"><?= h($plural(count($categories), 'of %s category show a notice', 'of %s categories show a notice')) ?></span>
                </div>
                <div>
                    <div class="cmp-legend">
                        <span class="<?= $covered ? '' : 'is-zero' ?>"><i class="cmp-dot is-accent" aria-hidden="true"></i><?= __('With a notice') ?> <b><?= h(number_format($covered)) ?></b></span>
                        <span class="<?= $uncovered ? '' : 'is-zero' ?>"><i class="cmp-dot is-muted" aria-hidden="true"></i><?= __('Without') ?> <b><?= h(number_format($uncovered)) ?></b></span>
                    </div>
                    <?php if (!empty($rulesText)): ?>
                        <ul class="cmp-rules">
                            <?php foreach ($rulesText as [$icon, $text, $title, $warn]): ?>
                                <li class="<?= $warn ? 'nlc-warn' : '' ?>" title="<?= h($title) ?>"><i class="<?= h($icon) ?>" aria-hidden="true"></i><?= h($text) ?></li>
                            <?php endforeach; ?>
                        </ul>
                    <?php endif; ?>
                </div>
            </div>
        </div>

        <section class="cmp-sec cmp-side">
            <h4 class="cmp-h"><?= __('Categories') ?> <span class="cmp-h-count">· <?= h(number_format(count($categories))) ?></span></h4>
            <ul class="nlc-grid">
                <?php foreach ($categories as $category => $positions): ?>
                    <li class="nlc-cell<?= empty($positions) ? ' is-none' : '' ?>">
                        <span class="nlc-mark" aria-hidden="true"></span>
                        <span class="nlc-name" title="<?= h($category) ?>"><?= h($category) ?></span>
                        <span class="nlc-end"><?= empty($positions) ? '<span class="nlc-dash" title="' . h(__('Picking it shows no notice')) . '">—</span>' : $badges($positions) ?></span>
                    </li>
                    <?php foreach ($unknownAfter[$category] ?? [] as $never): ?>
                        <?= $neverCell($never) ?>
                    <?php endforeach; ?>
                <?php endforeach; ?>
                <?php foreach ($unknownAfter[''] ?? [] as $never): ?>
                    <?= $neverCell($never) ?>
                <?php endforeach; ?>
            </ul>

            <?php if (!empty($types) || !empty($unknown['type'])): ?>
                <h4 class="cmp-h nlc-h"><?= __('Attribute types') ?> <span class="cmp-h-count">· <?= h(number_format(count($types))) ?></span></h4>
                <div class="nlc-types">
                    <?php foreach ($types as $type => $positions): ?>
                        <span class="nlc-type"><code><?= h($type) ?></code><?= $badges($positions) ?></span>
                    <?php endforeach; ?>
                    <?php foreach ($unknown['type'] as [$value, $position, $near]): ?>
                        <span class="nlc-type is-never" title="<?= h($neverTitle($value, $near, __('attribute type'))) ?>"><i class="fas fa-triangle-exclamation" aria-hidden="true"></i><code><?= h($value) ?></code><?php if ($near !== null): ?><small>→ <?= h($near) ?></small><?php endif; ?><?= $badges([$position]) ?></span>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>
        </section>
    </div>
</div>
