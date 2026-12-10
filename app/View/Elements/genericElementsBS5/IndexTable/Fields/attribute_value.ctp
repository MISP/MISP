<?php
App::uses('MispAttribute', 'Model');
App::uses('ValueUrlTool', 'Tools/ValueIntelligence');

$attribute = Hash::extract($row, $field['data_path']);

if (empty($attribute)) {
    return;
}

$isCard = isset($viewMode) && $viewMode === 'card';

// `edit`: the attribute's id, or a function ($row, 'value') giving it, when the
// table changes the value in place (js/attribute-inline-edit.js); 0 otherwise.
$valueEdit = 0;
if (!$isCard && !empty($field['edit'])) {
    $valueEdit = (int)(is_callable($field['edit']) ? $field['edit']($row, 'value') : $field['edit']);
}

// `object`: an attribute_object field drawn at the head of the value line, for
// a table with no Object column (a card has its own slot for it).
$objectHtml = ($isCard || empty($field['object'])) ? '' : $this->element(
    'genericElementsBS5/IndexTable/Fields/attribute_object',
    ['row' => $row, 'field' => $field['object']]
);

if (isset($row['Attribute'])) {
    $row = $row['Attribute'];
}

// `remote`: a remote event's attribute (a feed or server preview), whose id
// names nothing here — no enrichment hover, no picture, no download.
$isRemote = !empty($field['remote']);
$proposals         = !empty($attribute['ShadowAttribute']) ? $attribute['ShadowAttribute'] : [];
$isProposalRow     = !empty($attribute['is_proposal']);
$canModifyProposal = !empty($isSiteAdmin) || !empty($mayModify);

// Hover enrichment: when enabled, the value queries the hover modules and shows a floating popover
$hoverEnrichId = (Configure::read('Plugin.Enrichment_hover_enable') && !empty($me['Role']['perm_add'])
    && empty($isProposalRow) && !empty($attribute['id']) && !$isRemote)
    ? (int)$attribute['id'] : null;
$hoverClickOnly = (bool)Configure::read('Plugin.Enrichment_hover_popover_only');

/*
 * The value hover card: the assessment of this value, floated beside
 * the cursor. Off unless the instance asks for it — it is a database
 * read per hover, and an instance that does not want to pay for one
 * should not have to opt out of it.
 *
 * **Where it is on, it owns the hover.** Enrichment's hover form is
 * suppressed rather than moved aside onto a second affordance: two
 * popovers on one gesture is a race, and two triggers for one value is
 * clutter that says the page could not decide. Enrichment is not lost —
 * it is going into the card itself, which is the one place a reader
 * asking about a value should have to look.
 *
 * Its *click* form is untouched. A magnifying glass that opens on click
 * does not compete with a hover, and removing a working control before
 * its replacement lands would be a regression dressed as a decision.
 */
$vpHoverValue = (Configure::read('MISP.value_hover_card')
    && !empty($attribute['value']))
    ? ValueUrlTool::address($attribute['value'])
    : null;
if ($vpHoverValue !== null && $hoverEnrichId && !$hoverClickOnly) {
    $hoverEnrichId = null;
}

// The hover card wraps only the value's text, never the controls beside it.
// `value_cap`: past that many characters a table row shows the value's head and tail.
$valueCap = $isCard ? 0 : (int)($field['value_cap'] ?? 0);
$valueBody = $this->element('Attributes/value_display', ['attribute' => $attribute, 'cap' => $valueCap, 'remote' => $isRemote]);
$vpValueHtml = $vpHoverValue === null ? $valueBody : $this->element('Attributes/value_display', [
    'attribute' => $attribute,
    'hoverValue' => $vpHoverValue,
    'cap' => $valueCap,
    'remote' => $isRemote,
]);

// The thumbnails are the default-size ones getThumbnail() caches (webp twice as
// large, for a sharp render); the CSS sizes them down.
$pictureUrl = null;
if (($attribute['type'] ?? '') === 'attachment' && !$isProposalRow && !empty($attribute['id']) && !$isRemote
    && Validation::extension((string)$attribute['value'], MispAttribute::IMAGE_EXTENSIONS)) {
    $pictureUrl = $baseurl . '/attributes/viewPicture/' . (int)$attribute['id'];
}

$renderPropActions = function ($pid) use ($canModifyProposal, $baseurl) {
    if (!$canModifyProposal) {
        return '';
    }
    $pid = (int)$pid;
    $accept = '<button type="button" class="btn btn-sm btn-success py-0 px-2" title="'
        . h(__('Accept proposal')) . '" onclick="acceptProposal(' . $pid . ')">'
        . '<i class="fas fa-check"></i></button>';
    $discard = '<button type="button" class="btn btn-sm btn-outline-danger py-0 px-2" title="'
        . h(__('Discard proposal')) . '" onclick="openModal(\'' . $baseurl . '/shadow_attributes/discard/'
        . $pid . '\', \'sm\')"><i class="fas fa-times"></i></button>';
    return '<span class="d-inline-flex gap-1 ms-2 align-items-center">' . $accept . $discard . '</span>';
};
?>

<div class="attr-value">
    <div class="attr-value-line">
        <?php // `show_distribution` false: the index draws distribution in a column of its own. ?>
        <?php if (!$isCard && ($field['show_distribution'] ?? true)) {
                echo $this->element(
                    '/genericElementsBS5/IndexTable/Fields/distribution',
                    [
                        'row' => $row,
                        'field' => [
                            'data_path' => 'distribution',
                            'display' =>'short'
                        ]
                    ]
                );
            }
        ?>

        <?= $objectHtml ?>

        <?php if ($isProposalRow): ?>
            <span class="badge bg-warning text-dark text-uppercase" style="font-size:.6rem; letter-spacing:.05em;">
                <i class="fas fa-comment-dots me-1"></i><?= __('Proposal') ?>
            </span>
        <?php endif; ?>

        <?php if ($hoverEnrichId && !$hoverClickOnly): ?>
            <p class="fw-semibold mb-0 om-hover-enrichment"
               data-hover-enrichment-id="<?= $hoverEnrichId ?>"
               data-hover-trigger="hover"
               style="cursor:help;"
               title="<?= __('Hover to look up enrichment') ?>">
                <?= h($attribute['value']); ?>
            </p>
        <?php elseif ($hoverEnrichId && $hoverClickOnly): ?>
            <p class="fw-semibold mb-0">
                <?= $vpValueHtml; ?>
                <i class="fas fa-magnifying-glass-plus text-muted ms-1 om-hover-enrichment"
                   role="button" tabindex="0"
                   data-hover-enrichment-id="<?= $hoverEnrichId ?>"
                   data-hover-trigger="click"
                   style="font-size:.8em; cursor:pointer;"
                   title="<?= __('Look up enrichment') ?>"></i>
            </p>
        <?php else: ?>
            <p class="fw-semibold mb-0">
                <?= $vpValueHtml; ?>
            </p>
        <?php endif; ?>

        <?php if (!isset($showFlags) || $showFlags) {
            echo $this->element('Attributes/value_flags', ['attribute' => $attribute]);
        } ?>

        <?php if ($valueEdit): ?>
            <button type="button" class="ai-value-edit" data-ai-id="<?= $valueEdit ?>"
                    title="<?= h(__('Edit the value')) ?>" aria-label="<?= h(__('Edit the value')) ?>">
                <i class="fas fa-pen" aria-hidden="true"></i>
            </button>
        <?php endif; ?>

        <?php if ($isProposalRow): ?>
            <?php if (!empty($attribute['proposal_org_name'])): ?>
                <span class="text-muted small"><?= __('by %s', h($attribute['proposal_org_name'])) ?></span>
            <?php endif; ?>
            <?= $renderPropActions($attribute['proposal_id'] ?? $attribute['id']) ?>
        <?php endif; ?>
    </div>

    <?= $this->element('genericElementsBS5/Badges/comment', ['comment' => $attribute['comment'] ?? '']) ?>

    <?php if ($pictureUrl !== null): ?>
        <a href="<?= h($pictureUrl) ?>" target="_blank" rel="noopener"
           class="ov-attr-thumb d-inline-block align-self-start lh-1 rounded focus-ring"
           title="<?= __('Open the full image') ?>">
            <picture>
                <source srcset="<?= h($pictureUrl) ?>/webp" type="image/webp">
                <?php // A picture the server cannot serve (a soft-deleted row) leaves no broken frame. ?>
                <img src="<?= h($pictureUrl) ?>/1" alt="<?= h($attribute['value']) ?>"
                     class="img-thumbnail object-fit-contain"
                     loading="lazy" onerror="this.closest('.ov-attr-thumb').remove()">
            </picture>
        </a>
    <?php endif; ?>

    <!-- Pending proposals (edits / deletions) on this attribute -->
    <?php foreach ($proposals as $p): ?>
        <?php
        $isDelete = !empty($p['proposal_to_delete']);
        $org      = $p['org_name'] ?? ($p['org_id'] ?? '');
        ?>
        <div class="border-start border-warning border-3 ps-2 py-1 bg-light small d-flex align-items-center flex-wrap gap-2">
            <span class="badge bg-warning text-dark text-uppercase" style="font-size:.55rem; letter-spacing:.05em;">
                <i class="fas fa-comment-dots me-1"></i><?= $isDelete ? __('Deletion proposed') : __('Proposed change') ?>
            </span>
            <?php if ($isDelete): ?>
                <span class="text-danger"><i class="fas fa-trash me-1"></i><?= __('Remove this attribute') ?></span>
            <?php else: ?>
                <?php
                // Highlight (bold) the fields the proposal actually changes vs. the live attribute
                $diffs = [];
                if ((string)($p['category'] ?? '') !== (string)($attribute['category'] ?? '')) {
                    $diffs[] = [__('Category'), $attribute['category'] ?? '', $p['category'] ?? ''];
                }
                if ((string)($p['type'] ?? '') !== (string)($attribute['type'] ?? '')) {
                    $diffs[] = [__('Type'), $attribute['type'] ?? '', $p['type'] ?? ''];
                }
                if ((string)($p['value'] ?? '') !== (string)($attribute['value'] ?? '')) {
                    $diffs[] = [__('Value'), $attribute['value'] ?? '', $p['value'] ?? ''];
                }
                if ((string)($p['comment'] ?? '') !== (string)($attribute['comment'] ?? '')) {
                    $diffs[] = [__('Comment'), $attribute['comment'] ?? '', $p['comment'] ?? ''];
                }
                if ((int)($p['to_ids'] ?? 0) !== (int)($attribute['to_ids'] ?? 0)) {
                    $diffs[] = [__('IDS'), !empty($attribute['to_ids']) ? __('yes') : __('no'), !empty($p['to_ids']) ? __('yes') : __('no')];
                }
                ?>
                <?php if (empty($diffs)): ?>
                    <span class="fw-semibold"><?= h($p['value']) ?></span>
                <?php else: ?>
                    <?php foreach ($diffs as $d): ?>
                        <span class="d-inline-flex align-items-center gap-1">
                            <span class="text-muted"><?= h($d[0]) ?>:</span>
                            <?php if ($d[1] !== ''): ?>
                                <del class="text-muted"><?= h($d[1]) ?></del>
                                <i class="fas fa-arrow-right text-muted" style="font-size:.6rem;"></i>
                            <?php endif; ?>
                            <strong><?= h($d[2]) ?></strong>
                        </span>
                    <?php endforeach; ?>
                <?php endif; ?>
            <?php endif; ?>
            <span class="text-muted"><?= __('by %s', h($org)) ?></span>
            <?= $renderPropActions($p['id']) ?>
        </div>
    <?php endforeach; ?>

</div>