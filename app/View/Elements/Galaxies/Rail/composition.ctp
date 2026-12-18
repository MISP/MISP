<?php
/*
 * The body of the galaxy's Composition card (GalaxyRailCards::composition()),
 * in three columns: where its clusters come from (one vertical bar), the
 * fields they fill in (a column chart) and the galaxies their relations point
 * to (one row per galaxy, the line before it as thick as its share). The
 * frame is the shared Composition (rail-cards.css, .cmp-*), the relations
 * galaxy-view.css (.gxc-*); the columns stack when the card is narrow.
 *
 *   $card['data']  ['galaxyId', 'total', 'shipped', 'local', 'published',
 *                   'fields', 'links', 'contributors']
 */
$data = $card['data'];
$total = (int)$data['total'];
$shipped = (int)$data['shipped'];
$local = (int)$data['local'];
$published = (int)$data['published'];
$fields = $data['fields'];
$links = $data['links'];
$contributors = $data['contributors'];
$fieldLimit = 5;
$linkLimit = 5;
$orgLimit = 3;
$share = function ($n) use ($total) {
    if (!$total || !$n) {
        return 0;
    }
    return max(1, (int)round($n / $total * 100));
};
$humanise = function ($key) {
    return ucfirst(str_replace(['_', '-'], ' ', (string)$key));
};
$linkMax = empty($links) ? 0 : $links[0]['count'];
$relationCount = array_sum(array_column($links, 'count'));
$shownFields = array_slice($fields, 0, $fieldLimit);
$chartColumns = max(4, count($shownFields));
?>
<div class="cmp-wrap" style="--cmp-accent: var(--bs-galaxy);">
    <div class="cmp">
        <div class="cmp-origin">
            <div class="cmp-obar" role="img" aria-label="<?= h(__('%s shipped, %s made here', number_format($shipped), number_format($local))) ?>">
                <?php if ($shipped): ?>
                    <span class="is-accent" style="flex-grow: <?= $shipped ?>;" title="<?= h(__n('%s cluster shipped with the galaxy library', '%s clusters shipped with the galaxy library', $shipped, number_format($shipped))) ?>"></span>
                <?php endif; ?>
                <?php if ($local): ?>
                    <span class="is-warn" style="flex-grow: <?= $local ?>;" title="<?= h(__n('%s cluster made on this instance', '%s clusters made on this instance', $local, number_format($local))) ?>"></span>
                <?php endif; ?>
            </div>
            <div class="cmp-otext">
                <div class="cmp-lede">
                    <span class="cmp-num"><?= h(number_format($total)) ?></span>
                    <span class="cmp-num-label"><?= h(__n('cluster', 'clusters', $total)) ?></span>
                </div>
                <div class="cmp-legend">
                    <span class="<?= $shipped ? '' : 'is-zero' ?>"><i class="cmp-dot is-accent" aria-hidden="true"></i><?= __('Shipped') ?> <b><?= h(number_format($shipped)) ?></b></span>
                    <span class="<?= $local ? '' : 'is-zero' ?>"><i class="cmp-dot is-warn" aria-hidden="true"></i><?= __('Made here') ?> <b><?= h(number_format($local)) ?></b></span>
                    <?php if ($local): ?>
                        <span class="gxc-pub" title="<?= h(__('%s published, %s unpublished', number_format($published), number_format($local - $published))) ?>">
                            <i class="fas fa-<?= $published === $local ? 'circle-check' : 'floppy-disk' ?>" aria-hidden="true"></i><?= $published === $local
                                ? h(__('all published'))
                                : h(__('Unpublished')) ?>
                             <b><?= h(number_format($local - $published)) ?></b>
                        </span>
                    <?php endif; ?>
                    <?php if (!empty($contributors)): ?>
                        <ul class="gxc-orgs" aria-label="<?= h(__('Made here by')) ?>">
                            <?php foreach (array_slice($contributors, 0, $orgLimit) as $row): ?>
                                <li>
                                    <?= $this->element('genericElementsBS5/Badges/organisation', [
                                        'org' => $row['org'],
                                        'orgSize' => 18,
                                    ]) ?>
                                    <span class="gxc-oc" title="<?= h(__n('%s cluster', '%s clusters', $row['count'], number_format($row['count']))) ?>"><?= h(number_format($row['count'])) ?></span>
                                </li>
                            <?php endforeach; ?>
                        </ul>
                        <?php if (count($contributors) > $orgLimit): ?>
                            <span class="cmp-more"><?= h(__n('and %s other organisation', 'and %s other organisations', count($contributors) - $orgLimit, count($contributors) - $orgLimit)) ?></span>
                        <?php endif; ?>
                    <?php endif; ?>
                </div>
            </div>
        </div>

        <section class="cmp-sec cmp-fill">
            <h4 class="cmp-h"><?= __('What its clusters fill in') ?></h4>
            <?php if (empty($fields)): ?>
                <p class="cmp-none"><?= __('Its clusters fill in no field.') ?></p>
            <?php else: ?>
                <div class="cmp-chart" style="--n: <?= $chartColumns ?>;">
                    <?php foreach ($shownFields as $field): ?>
                        <?php $pct = $share($field['count']); ?>
                        <div class="cmp-col" title="<?= h(__('%s: %s of %s clusters', $field['key'], number_format($field['count']), number_format($total))) ?>">
                            <span class="cmp-cpct"><?= $pct ?>%</span>
                            <span class="cmp-cbar<?= $pct >= 100 ? ' is-full' : '' ?>" style="--p: <?= $pct ?>;"></span>
                        </div>
                    <?php endforeach; ?>
                </div>
                <div class="cmp-clabels" style="--n: <?= $chartColumns ?>;">
                    <?php foreach ($shownFields as $field): ?>
                        <span><?= h($humanise($field['key'])) ?></span>
                    <?php endforeach; ?>
                </div>
                <?php if (count($fields) > $fieldLimit): ?>
                    <?php $others = array_slice($fields, $fieldLimit); ?>
                    <div class="cmp-more" title="<?= h(implode(', ', array_map(function ($f) use ($humanise) {
                        return $humanise($f['key']);
                    }, $others))) ?>"><?= h(__n('and %s other field', 'and %s other fields', count($others), count($others))) ?></div>
                <?php endif; ?>
            <?php endif; ?>
        </section>

        <section class="cmp-sec cmp-side">
            <h4 class="cmp-h"><?= __('Its relations point to') ?><?php if ($relationCount): ?> <span class="cmp-h-count">· <?= h(number_format($relationCount)) ?></span><?php endif; ?></h4>
            <?php if (empty($links)): ?>
                <p class="cmp-none"><?= __('None of its clusters has a relation.') ?></p>
            <?php else: ?>
                <ul class="gxc-links">
                    <?php foreach (array_slice($links, 0, $linkLimit) as $link): ?>
                        <?php
                        $g = $link['galaxy'];
                        $palette = $this->GalaxyColour->palette($g['name'] ?? '');
                        $glyph = !empty($g['icon']) ? $this->FontAwesome->getClass($g['icon']) : 'fas fa-shapes';
                        $isSelf = (int)$g['id'] === (int)$data['galaxyId'];
                        $kinds = implode(' · ', array_keys($link['kinds']));
                        $name = $isSelf ? __('Its own clusters') : $g['name'];
                        $thickness = $linkMax ? max(2, (int)round($link['count'] / $linkMax * 14)) : 2;
                        ?>
                        <li>
                            <a class="gxc-link" href="<?= h($baseurl . '/galaxies/view/' . (int)$g['id']) ?>"
                               style="--gt-bg:<?= h($palette['tintBg']) ?>;--gt-fg:<?= h($palette['tintIcon']) ?>;"
                               title="<?= h(__n('%s relation to %s (%s)', '%s relations to %s (%s)', $link['count'], number_format($link['count']), $g['name'], $kinds)) ?>">
                                <span class="gxc-lk">
                                    <span class="gxc-lkinds"><?= h($kinds) ?></span>
                                    <span class="gxc-lline" style="height: <?= $thickness ?>px;" aria-hidden="true"></span>
                                </span>
                                <span class="gxc-gtile"><i class="<?= h($glyph) ?>" aria-hidden="true"></i></span>
                                <b class="gxc-lname"><?= h($name) ?></b>
                                <b class="gxc-lcount"><?= h(number_format($link['count'])) ?></b>
                            </a>
                        </li>
                    <?php endforeach; ?>
                </ul>
                <?php if (count($links) > $linkLimit): ?>
                    <?php $others = array_slice($links, $linkLimit); ?>
                    <div class="cmp-more" title="<?= h(implode(', ', array_map(function ($l) {
                        return $l['galaxy']['name'];
                    }, $others))) ?>"><?= h(__n('and %s other galaxy', 'and %s other galaxies', count($others), count($others))) ?></div>
                <?php endif; ?>
            <?php endif; ?>
        </section>
    </div>
</div>
