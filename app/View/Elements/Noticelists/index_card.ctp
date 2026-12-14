<?php
/*
 * One noticelist in the card view of its index, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). Built on the
 * events index's card (events-index-cards.css); its own parts are .nlk-* in
 * noticelists-index.css and come from the NoticelistProfile helper, which
 * the table shares.
 *
 * $noticelistFacts (what its rules fire on and suggest) comes from
 * NoticelistsController::index().
 */
$n = $row['Noticelist'] ?? [];
if (empty($n['id'])) {
    return;
}
$np = $this->NoticelistProfile;
$id = (int)$n['id'];
$viewUrl = $baseurl . '/noticelists/view/' . $id;
$fact = ($noticelistFacts ?? [])[$id] ?? ['rules' => 0, 'fields' => [], 'tags' => []];
$expanded = trim((string)($n['expanded_name'] ?? ''));
$none = function ($text) {
    return '<dd class="dk-ctx"><span class="dk-none">' . h($text) . '</span></dd>';
};
$label = function ($icon, $text) {
    return '<dt class="dk-rl"><i class="' . $icon . '" aria-hidden="true"></i>' . h($text) . '</dt>';
};
$refs = $np->references($n);
$tags = $np->tagsLane($fact, 'dk-ctx', 'dd');
?>
<article class="dk-card nlk-card<?= empty($n['enabled']) ? ' is-off' : '' ?>" data-noticelist-id="<?= $id ?>"
         data-dk-root="1" data-dk-label="<?= h(__('Rules of %s', $n['name'] ?? '')) ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="fas fa-bullhorn" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <?= $np->state($n) ?>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>

    <div class="nlk-head">
        <?= $np->tile() ?>
        <div class="nlk-name">
            <h3 class="dk-title">
                <a href="<?= h($viewUrl) ?>" title="<?= h($n['name'] ?? '') ?>"><?= h($n['name'] ?? '') ?></a>
            </h3>
            <span class="nlk-sub" title="<?= h($expanded) ?>"><?= $expanded === '' ? '' : h($expanded) ?></span>
        </div>
    </div>

    <dl class="dk-rows nlk-rows">
        <?= $label('fas fa-earth-europe', __('Applies in')) ?>
        <dd class="dk-ctx"><?= $np->areas($n) ?></dd>
        <?php foreach (NoticelistProfileHelper::FIELDS as $field): ?>
            <?php [, $short, $icon] = $np->fieldInfo($field); ?>
            <?= $label($icon, $short) ?>
            <?= $np->fieldLane($fact, $field, 'dk-ctx', 'dd') ?: $none(__('None')) ?>
        <?php endforeach; ?>
        <?= $label('fas fa-tags', __('Suggests')) ?>
        <?= $tags === '' ? $none(__('No tag')) : $tags ?>
        <?= $label('fas fa-book', __('References')) ?>
        <?= $refs === '' ? $none(__('None')) : '<dd class="dk-ctx">' . $refs . '</dd>' ?>
    </dl>

    <div class="dk-foot">
        <?= $np->rules($fact, $viewUrl) ?>
        <span class="dk-xtra"><?= $np->version($n) ?></span>
    </div>
    <?= $np->contextPopover($n, $fact) ?>
</article>
