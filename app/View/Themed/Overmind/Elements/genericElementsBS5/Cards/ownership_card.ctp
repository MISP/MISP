<?php
/*
 * Who made a record, who holds it, and how far it travels: the creator and
 * owner organisations beside the distribution level.
 *
 *   $orgc          array     the creator organisation (id, uuid, name, …); it
 *                            carries the reader's grade when `$orgGrading` is set
 *   $org           array     the owner; named as holding the record when it
 *                            differs from the creator
 *   $orgRole       string    what `$org` is to the record, %s its name (default
 *                            "held here by %s"); given, `$org` is named even
 *                            when it is the creator
 *   $user          array     the creating user, shown when it carries an email
 *   $contributors  array     organisations that proposed changes, id => name,
 *                            or id => ['name', 'uuid'] to colour their
 *                            monograms as the indexes do
 *   $distribution  int|null  0-5
 *   $sharingGroup  array     the sharing group at level 4 (`org_count` adds a chip)
 *   $reach         array     for a record that is itself a way to share (a
 *                            sharing group, a blueprint's generated group):
 *                            drawn in the distribution's place with that
 *                            level's look: ['level' => 0-5, 'label',
 *                            'meta' => [HTML], 'chips' => [['icon', 'text',
 *                            'title']]], and optionally 'url' (the label
 *                            links there), 'icon' (in place of the level's),
 *                            'tone' (a Bootstrap colour: its subtle tile and
 *                            emphasis text instead of the level's colours,
 *                            for a state that is no level) and 'action'
 *                            (['label', 'icon', 'modal' => url, 'danger',
 *                            'iconOnly']: a button that opens url in the modal)
 *   $link          bool      link the organisations, user and sharing group
 *                            (default true; false for a remote record whose
 *                            ids mean nothing here)
 *   $noOrgText     string    shown when there is neither organisation
 *   $orgNote       string    plain text under the organisation's name, before
 *                            the held / created line: the role it plays when
 *                            that is not "creator"
 *   $inherited     array     at level 5, what the record follows:
 *                            ['distribution', 'sharingGroup', 'label', 'url'];
 *                            the card then shows that level as the effective one
 *   $outliers      array     what is shared more narrowly than the record,
 *                            one ['level' => 0-5, 'text' => '3 attributes',
 *                            'url' => filtered list] per chip
 *   $markings      array     the marking taxonomies the reader's profile
 *                            declares (`declared`), the tags carrying them
 *                            (`present`, each with its `tag`) and the pinned
 *                            ones the record lacks (`absent`, each with its
 *                            `key`); the section shows when one is declared.
 *                            With an `editUrl` (the tag picker modal), an
 *                            absent one opens it on its taxonomy
 *
 * A detail page does not echo this itself: it passes the same keys as
 * view_layout's `ownership`, which puts the card first in the first tab.
 */
$orgc = $orgc ?? [];
$org = $org ?? [];
$user = $user ?? [];
$link = $link ?? true;
$orgKey = function (array $organisation) {
    return (string)($organisation['id'] ?? $organisation['name'] ?? '');
};
$sameOrg = empty($org) || $orgKey($orgc) === $orgKey($org);

$distribution = $distribution ?? null;
$inheritedFrom = null;
if ($distribution !== null && (int)$distribution === 5 && !empty($inherited)) {
    $inheritedFrom = $inherited;
    $distribution = $inherited['distribution'] ?? null;
    $sharingGroup = $inherited['sharingGroup'] ?? [];
}
$isSharingGroup = $distribution !== null && (int)$distribution === 4;
$level = $this->DistributionLevel->get($distribution);
$sharingGroup = $isSharingGroup ? ($sharingGroup ?? []) : [];

$distributionMeta = [];
if ($inheritedFrom) {
    $distributionMeta[] = '<i class="fas fa-code-fork me-1 opacity-75"></i>' . (empty($inheritedFrom['url'])
        ? h($inheritedFrom['label'])
        : '<a class="text-reset" href="' . h($inheritedFrom['url']) . '">' . h($inheritedFrom['label']) . '</a>');
}
if (!empty($sharingGroup['name'])) {
    $distributionMeta[] = $link && !empty($sharingGroup['id'])
        ? '<a class="fw-semibold text-decoration-none" href="' . h($baseurl . '/sharing_groups/view/' . $sharingGroup['id']) . '">' . h($sharingGroup['name']) . '</a>'
        : '<span class="fw-semibold text-primary">' . h($sharingGroup['name']) . '</span>';
} elseif ($isSharingGroup) {
    $distributionMeta[] = '<span class="fst-italic">' . __('Sharing group not visible to you') . '</span>';
} elseif (!$inheritedFrom) {
    $distributionMeta[] = h($level['sub']);
}
$levelChips = [];
if (isset($sharingGroup['org_count'])) {
    $levelChips[] = [
        'icon' => 'fas fa-building',
        'text' => __n('%s organisation', '%s organisations', $sharingGroup['org_count'], $sharingGroup['org_count']),
    ];
}
if (!empty($reach)) {
    $distributionMeta = $reach['meta'] ?? [];
    $level = [
        'label' => $reach['label'],
        'sub' => strip_tags(implode(' · ', $distributionMeta)),
    ] + $this->DistributionLevel->get($reach['level'] ?? 4);
    if (!empty($reach['icon'])) {
        $level['icon'] = $reach['icon'];
    }
    $levelChips = $reach['chips'] ?? [];
}
$levelBg = $this->DistributionLevel->themed($level, 'bg');
$levelFg = $this->DistributionLevel->themed($level, 'fg');
if (in_array($reach['tone'] ?? null, ['primary', 'secondary', 'success', 'danger', 'warning', 'info'], true)) {
    $levelBg = 'var(--bs-' . $reach['tone'] . '-bg-subtle)';
    $levelFg = 'var(--bs-' . $reach['tone'] . '-text-emphasis)';
}
$levelUrl = $link && !empty($reach['url']) ? $reach['url'] : null;
$levelAction = !empty($reach['action']['modal']) ? $reach['action'] : null;

$labelClass = 'text-body-secondary text-uppercase fw-bold';
$labelStyle = 'font-size:.7rem;';

$mainOrg = !empty($orgc['name']) ? $orgc : $org;
$contributors = $contributors ?? [];
$grading = $orgGrading ?? null;
$gradable = $this->OrgGrade->enabled($grading);

$orgLink = function (array $organisation, $class, $style = '') use ($baseurl, $link) {
    $style = $style === '' ? '' : ' style="' . $style . '"';
    if (!$link || empty($organisation['id'])) {
        return '<span class="' . $class . '"' . $style . '>' . h($organisation['name']) . '</span>';
    }
    return sprintf(
        '<a class="%s"%s href="%s">%s</a>',
        $class,
        $style,
        h($baseurl . '/organisations/view/' . $organisation['id']),
        h($organisation['name'])
    );
};
// The organisation's logo, or its monogram, as the indexes draw it (org-tile.css).
$avatar = function (array $organisation) {
    return '<span class="ownership-avatar">' . $this->EventIndex->orgTile($organisation, 20) . '</span>';
};
$mainLogo = empty($mainOrg['name']) ? '' : $this->OrgImg->getOrgLogoV2($mainOrg, 28);

$meta = [];
if (!empty($orgNote)) {
    $meta[] = h($orgNote);
}
if (!empty($orgc['name']) && !empty($org['name']) && (!$sameOrg || isset($orgRole))) {
    $meta[] = sprintf($orgRole ?? __('held here by %s'), $orgLink($org, 'fw-semibold text-reset'));
}
if (!empty($user['email'])) {
    $meta[] = __('created by %s', $link && !empty($user['id'])
        ? sprintf('<a class="text-reset" href="%s">%s</a>', h($baseurl . '/admin/users/view/' . $user['id']), h($user['email']))
        : h($user['email']));
}

$contributorChip = function (array $organisation) use ($avatar, $baseurl, $link) {
    $palette = $this->GalaxyColour->palette($organisation['name']);
    return sprintf(
        '<%1$s class="d-inline-flex align-items-center gap-1 flex-shrink-0 rounded-pill ps-1 pe-2 text-nowrap text-decoration-none"'
        . ' style="background:%2$s;color:%3$s;"%4$s data-chip>%5$s%6$s</%1$s>',
        $link ? 'a' : 'span',
        h($palette['tintBg']),
        h($palette['badgeText']),
        $link ? ' href="' . h($baseurl . '/organisations/view/' . (int)$organisation['id']) . '"' : '',
        $avatar($organisation),
        h($organisation['name'])
    );
};

/*
 * One line of chips under a section's head: the chips that do not fit go
 * behind "+N" (the script at the end of the card), whose menu lists them all.
 * width:0 keeps the chips out of the column's width; min-width fills it again.
 */
$chipRow = function ($label, $description, array $chips, array $menuItems) use ($labelClass, $labelStyle) {
    $items = '';
    foreach ($menuItems as $item) {
        $items .= '<li>' . $item . '</li>';
    }
    return '<div class="d-flex align-items-center gap-1 mt-2 small" style="width:0;min-width:100%;" data-chip-row>'
        . '<span class="' . $labelClass . ' me-1 flex-shrink-0" style="' . $labelStyle . '" title="' . h($description) . '">' . h($label) . '</span>'
        . '<div class="d-flex flex-nowrap gap-1 overflow-hidden min-w-0" data-chip-strip>' . implode('', $chips) . '</div>'
        . '<div class="dropdown flex-shrink-0 d-none" data-chip-more>'
        . '<button type="button" class="btn btn-link btn-sm p-0 px-1 text-decoration-none" data-bs-toggle="dropdown" aria-expanded="false">'
        . '+<span data-chip-hidden></span></button>'
        . '<ul class="dropdown-menu"><li><h6 class="dropdown-header">' . h($label) . '</h6></li>'
        . '<li><p class="px-3 mb-1 small text-body-secondary">' . h($description) . '</p></li>' . $items . '</ul>'
        . '</div></div>';
};

$contributorRow = '';
if (!empty($contributors)) {
    $chips = [];
    $items = [];
    foreach ($contributors as $contribId => $contrib) {
        $contribOrg = ['id' => $contribId] + (is_array($contrib) ? $contrib : ['name' => $contrib]);
        $chips[] = $contributorChip($contribOrg);
        $contribAvatar = $avatar($contribOrg);
        $items[] = $link
            ? '<a class="dropdown-item d-flex align-items-center gap-2" href="' . h($baseurl . '/organisations/view/' . (int)$contribId) . '">'
                . $contribAvatar . h($contribOrg['name']) . '</a>'
            : '<span class="dropdown-item-text d-flex align-items-center gap-2">' . $contribAvatar . h($contribOrg['name']) . '</span>';
    }
    $contributorRow = $chipRow(__('Contributors'), __('Organisations that proposed changes.'), $chips, $items);
}

$outlierRow = '';
if (!empty($outliers)) {
    $chips = [];
    $items = [];
    foreach ($outliers as $outlier) {
        $outlierLevel = $this->DistributionLevel->get($outlier['level']);
        $chips[] = sprintf(
            '<a class="d-inline-flex align-items-center gap-1 flex-shrink-0 rounded-pill px-2 text-nowrap text-decoration-none"'
            . ' href="%s" title="%s" style="background:%s;color:%s;" data-chip><i class="%s"></i>%s</a>',
            h($outlier['url']),
            h($outlierLevel['label'] . ' — ' . __('Show only these')),
            h($this->DistributionLevel->themed($outlierLevel, 'bg')),
            h($this->DistributionLevel->themed($outlierLevel, 'fg')),
            h($outlierLevel['icon']),
            h($outlier['text'])
        );
        $items[] = sprintf(
            '<a class="dropdown-item d-flex align-items-center gap-2" href="%s"><i class="%s fa-fw" style="color:%s;"></i>'
            . '<span class="fw-semibold">%s</span><span class="text-body-secondary">%s</span></a>',
            h($outlier['url']),
            h($outlierLevel['icon']),
            h($this->DistributionLevel->themed($outlierLevel, 'fg')),
            h($outlier['text']),
            h($outlierLevel['label'])
        );
    }
    $outlierRow = $chipRow(__('Restricted'), __('Shared more narrowly than this record; pick one to list only those.'), $chips, $items);
}
?>

<?= $gradable ? $this->OrgGrade->config($grading) : '' ?>
<style>
    /*
     * The organisation column is as wide as its name and the held / created
     * line, never narrower than the name, and at most half the card once the
     * columns sit side by side. A name is only cut where it would squeeze the
     * distribution below 10rem and the marking below its widest tag (~6rem).
     */
    .ownership-card { container-type: inline-size; }
    @media (min-width: 768px) {
        .ownership-org { max-width: 50%; min-width: min-content; }
        .ownership-org-name { max-width: calc(100cqw - 21rem - 56px); }
        .ownership-dist { min-width: 10rem; }
    }
    /* The organisations' tiles (org-tile.css) at the card's sizes. */
    .ownership-org-tile > .dk-logo { width: 40px; height: 40px; border-radius: var(--bs-border-radius-lg); }
    .ownership-org-tile > .dk-logo.is-mono { font-size: 1rem; }
    .ownership-reach-link:hover,
    .ownership-reach-link:focus-visible { text-decoration: underline !important; }
    .ownership-avatar { display: inline-flex; flex: none; }
    .ownership-avatar > .dk-logo { width: 20px; height: 20px; border-radius: 50%; }
    .ownership-avatar > .dk-logo img { max-width: 20px; max-height: 20px; }
    .ownership-avatar > .dk-logo.is-mono { font-size: 8px; }
    .ownership-marking-add:hover,
    .ownership-marking-add:focus-visible {
        color: var(--bs-body-color) !important;
        border-color: var(--bs-secondary-color) !important;
    }
</style>
<div class="card mb-3 shadow-sm ownership-card" data-tour="ownership">
    <div class="card-body py-2 d-flex flex-column flex-md-row gap-2 gap-md-3">

        <div class="ownership-org" style="flex:0 0 auto;">
            <?php if (empty($mainOrg['name'])): ?>
                <span class="text-body-secondary fst-italic small"><?= h($noOrgText ?? __('No organisation set')) ?></span>
            <?php else: ?>
                <div class="d-flex align-items-center gap-3 min-w-0">
                    <span class="ownership-org-tile position-relative d-inline-flex flex-shrink-0<?= $gradable ? ' og-mark me-0' : '' ?>">
                        <?php if ($mainLogo !== ''): ?>
                            <span class="d-inline-flex align-items-center justify-content-center rounded-3 overflow-hidden bg-primary-subtle text-primary"
                                  style="width:40px;height:40px;">
                                <?= $mainLogo ?>
                            </span>
                        <?php else: ?>
                            <?= $this->EventIndex->orgTile($mainOrg, 40) ?>
                        <?php endif; ?>
                        <?= $this->OrgGrade->badge($mainOrg, $grading, 'large') ?>
                    </span>
                    <div class="min-w-0">
                        <?= $orgLink(
                            $mainOrg,
                            'ownership-org-name d-block text-truncate fw-bold lh-sm link-primary link-underline-opacity-0 link-underline-opacity-100-hover',
                            'font-size:1.15rem;'
                        ) ?>
                        <?php if (!empty($meta)): ?>
                            <?php // The grid lets this line widen the column without ever holding it wider than the name. ?>
                            <div class="d-grid" style="grid-template-columns:minmax(0,max-content);">
                                <div class="text-body-secondary text-truncate lh-sm" style="font-size:.74rem;"><?= implode(' &middot; ', $meta) ?></div>
                            </div>
                        <?php endif; ?>
                    </div>
                </div>
                <?= $contributorRow ?>
            <?php endif; ?>
        </div>

        <div class="vr d-none d-md-block flex-shrink-0 opacity-100" style="background-color:var(--bs-border-color);"></div>
        <hr class="d-md-none my-0">

        <div class="ownership-dist min-w-0" style="flex:1 1 0%;">
            <div class="d-flex flex-wrap align-items-start gap-2">
                <?php // A long label truncates before the chips and the action leave its line. ?>
                <div class="d-flex align-items-center gap-3 min-w-0" style="flex:1 1 0%;min-width:10rem;">
                    <span class="d-inline-flex align-items-center justify-content-center flex-shrink-0 rounded-3"
                          style="width:40px;height:40px;font-size:1.15rem;background:<?= h($levelBg) ?>;color:<?= h($levelFg) ?>;">
                        <i class="<?= h($level['icon']) ?>"></i>
                    </span>
                    <div class="min-w-0">
                        <div class="text-truncate fw-bold lh-sm" style="font-size:1.15rem;color:<?= h($levelFg) ?>;">
                            <?php if ($levelUrl !== null): ?>
                                <a class="ownership-reach-link text-reset text-decoration-none" href="<?= h($levelUrl) ?>"><?= h($level['label']) ?></a>
                            <?php else: ?>
                                <?= h($level['label']) ?>
                            <?php endif; ?>
                        </div>
                        <div class="text-body-secondary text-truncate lh-sm" style="font-size:.74rem;" title="<?= h($level['sub']) ?>">
                            <?= implode(' &middot; ', $distributionMeta) ?>
                        </div>
                    </div>
                </div>
                <?php foreach ($levelChips as $chip): ?>
                    <span class="badge rounded-pill border bg-body-tertiary text-body-secondary fw-normal flex-shrink-0"<?= empty($chip['title']) ? '' : ' title="' . h($chip['title']) . '"' ?>>
                        <i class="<?= h($chip['icon']) ?> me-1 opacity-50"></i>
                        <?= h($chip['text']) ?>
                    </span>
                <?php endforeach; ?>
                <?php if ($levelAction !== null): ?>
                    <?php $iconOnly = !empty($levelAction['iconOnly']); ?>
                    <button type="button"
                            class="btn btn-sm <?= empty($levelAction['danger']) ? 'btn-outline-secondary' : 'btn-outline-danger' ?> flex-shrink-0"
                            onclick="openModal(<?= h(json_encode($levelAction['modal'])) ?>, 'md');"
                            title="<?= h($levelAction['label']) ?>"<?= $iconOnly ? ' aria-label="' . h($levelAction['label']) . '"' : '' ?>>
                        <i class="<?= h($levelAction['icon'] ?? 'fas fa-arrow-right') ?><?= $iconOnly ? '' : ' me-1' ?>"></i><?= $iconOnly ? '' : h($levelAction['label']) ?>
                    </button>
                <?php endif; ?>
            </div>
            <?= $outlierRow ?>
        </div>

        <?php if (!empty($markings['declared'])): ?>
            <div class="vr d-none d-md-block flex-shrink-0 opacity-100" style="background-color:var(--bs-border-color);"></div>
            <hr class="d-md-none my-0">

            <div style="flex:0 1 auto;">
                <div class="<?= $labelClass ?> mb-1" style="<?= $labelStyle ?>"><?= __('Marking') ?></div>
                <div class="d-flex flex-wrap align-items-center gap-1">
                    <?php foreach ($markings['present'] ?? [] as $item): ?>
                        <?= $this->TagChip->chip($item['tag'], [
                            'searchUrl' => '',
                            'inline' => true,
                        ]) ?>
                        <?php if (!empty($item['tag']['event_id'])): ?>
                            <?= $this->element('Events/View/extension_origin', [
                                'event_id' => $item['tag']['event_id'],
                                'compact' => true,
                                'only_foreign' => true,
                            ]) ?>
                        <?php endif; ?>
                    <?php endforeach; ?>
                    <?php foreach ($markings['absent'] ?? [] as $missing): ?>
                        <?php if (!empty($markings['editUrl'])): ?>
                            <button type="button"
                                    class="ownership-marking-add d-inline-flex align-items-center gap-1 small px-2 py-0 border rounded bg-transparent text-body-secondary"
                                    style="--bs-border-style:dashed;"
                                    title="<?= h(__('Pinned by your analyst profile, not on this record. Click to add one.')) ?>"
                                    data-marking-add="<?= h($missing['key']) ?>">
                                <i class="fas fa-thumbtack fa-xs"></i><?= h($missing['key']) ?>
                            </button>
                        <?php else: ?>
                            <span class="d-inline-flex align-items-center gap-1 small px-2 border rounded text-body-secondary"
                                  style="--bs-border-style:dashed;"
                                  title="<?= h(__('Pinned by your analyst profile, not on this record')) ?>">
                                <i class="fas fa-thumbtack fa-xs"></i><?= h($missing['key']) ?>
                            </span>
                        <?php endif; ?>
                    <?php endforeach; ?>
                    <?php if (empty($markings['present']) && empty($markings['absent'])): ?>
                        <span class="text-body-secondary small"><?= __('None') ?></span>
                    <?php endif; ?>
                </div>
            </div>
        <?php endif; ?>

    </div>
</div>
<?php if ($contributorRow !== '' || $outlierRow !== ''): ?>
<script>
(function () {
    document.querySelectorAll('[data-chip-row]:not([data-chip-row-bound])').forEach(function (row) {
        row.setAttribute('data-chip-row-bound', '');
        var strip = row.querySelector('[data-chip-strip]');
        var chips = strip.querySelectorAll('[data-chip]');
        var more = row.querySelector('[data-chip-more]');
        var hiddenCount = row.querySelector('[data-chip-hidden]');
        // Keep the chips that fit on the line; the rest go behind "+N".
        var fit = function () {
            chips.forEach(function (chip) { chip.classList.remove('d-none'); });
            more.classList.add('d-none');
            if (strip.scrollWidth <= strip.clientWidth) {
                return;
            }
            more.classList.remove('d-none');
            var hidden = 0;
            for (var i = chips.length - 1; i >= 0 && strip.scrollWidth > strip.clientWidth; i--) {
                chips[i].classList.add('d-none');
                hidden++;
            }
            hiddenCount.textContent = hidden;
        };
        fit();
        if (window.ResizeObserver) {
            new ResizeObserver(fit).observe(row);
        }
    });
})();
</script>
<?php endif; ?>
<?php if (!empty($markings['editUrl']) && !empty($markings['absent'])): ?>
<script>
(function () {
    var editUrl = <?= json_encode($markings['editUrl']) ?>;
    document.querySelectorAll('[data-marking-add]:not([data-marking-add-bound])').forEach(function (button) {
        button.setAttribute('data-marking-add-bound', '');
        button.addEventListener('click', function () {
            // The card is drawn once, so a marking saved from here needs the page again.
            var reload = function () { window.location.reload(); };
            document.addEventListener('misp:tags-saved', reload);
            document.getElementById('mainModal').addEventListener('hidden.bs.modal', function () {
                document.removeEventListener('misp:tags-saved', reload);
            }, { once: true });
            openModal(editUrl + '?taxonomy=' + encodeURIComponent(button.getAttribute('data-marking-add')), 'xl');
        });
    });
})();
</script>
<?php endif; ?>
