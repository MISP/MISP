<?php
/*
 * One proposal in the card view of the proposals index, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). Drawn as
 * the attribute indexes draw an attribute (Attributes/index_card_tile,
 * attributes-index.css): its event, category and type over its value and
 * comment, then the facts, the states, and a foot. What is its own, drawn by
 * the ProposalProfile helper (proposals-index.css): what it proposes, over
 * its category, type and value, what it changes in the attribute, as facts,
 * and who proposed it, in the foot.
 *
 *   $targets  the attributes the change and deletion proposals are about,
 *             by id (ShadowAttributesController::index())
 */
$proposal = $row['ShadowAttribute'] ?? [];
if (empty($proposal['id'])) {
    return;
}
$pp = $this->ProposalProfile;
$kind = $pp->kind($proposal);
$current = empty($proposal['old_id']) ? null : ($targets[(int)$proposal['old_id']] ?? null);
// value_display downloads a proposed attachment from the proposals' own route
$attribute = ['is_proposal' => true, 'proposal_id' => $proposal['id']] + $proposal;
$timestamp = (int)($proposal['timestamp'] ?? 0);
$facts = $pp->changeFacts($proposal, $current);
?>
<div class="card-body ai-tile prp-tile is-<?= $kind ?>">
    <div class="ai-tile-head">
        <span class="ai-tile-lead">
            <i class="misp-icon misp-icon-attribute misp-simple text-attribute" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="ai-tile-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <?= $this->element('Events/peek_link', [
            'id' => $row['Event']['id'] ?? $proposal['event_id'] ?? 0,
            'info' => $row['Event']['info'] ?? null,
        ]) ?>
        <div class="ai-tile-title">
            <div class="prp-kind-line"><?= $pp->kindPill($proposal) ?></div>
            <div class="ai-tile-kind">
                <?= $this->element('genericElementsBS5/Badges/category', ['category' => $proposal['category'] ?? '', 'full' => true]) ?>
                <?= $this->element('genericElementsBS5/Badges/type', ['type' => $proposal['type'] ?? '']) ?>
                <?php if ($timestamp > 0): ?>
                    <span class="ai-tile-modified"><?= $this->element('genericElementsBS5/Badges/timestamp_pill', [
                        'record' => ['timestamp' => $timestamp],
                    ]) ?></span>
                <?php endif; ?>
            </div>
            <div class="ai-tile-value">
                <div class="attr-value">
                    <div class="attr-value-line">
                        <p class="fw-semibold mb-0 prp-value"><?= $this->element('Attributes/value_display', ['attribute' => $attribute]) ?></p>
                    </div>
                    <?= $this->element('genericElementsBS5/Badges/comment', ['comment' => $proposal['comment'] ?? '']) ?>
                </div>
            </div>
        </div>
        <?php if (!empty($sections['extra'])): ?>
            <div class="ai-tile-actions"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>

    <?php if (!empty($facts)): ?>
        <dl class="ai-tile-facts">
            <?php foreach ($facts as $label => $html): ?>
                <dt><?= h($label) ?></dt>
                <dd><?= $html ?></dd>
            <?php endforeach; ?>
        </dl>
    <?php endif; ?>

    <div class="ai-tile-state">
        <?= $this->element('genericElementsBS5/IndexTable/Fields/ids', [
            'row' => $attribute,
            'field' => ['data_path' => 'to_ids', 'readonly' => true],
            'viewMode' => 'card',
        ]) ?>
        <?= $this->element('genericElementsBS5/IndexTable/Fields/correlate', [
            'row' => $attribute,
            'field' => ['data_path' => 'disable_correlation', 'readonly' => true],
            'viewMode' => 'card',
        ]) ?>
    </div>

    <div class="ai-tile-foot">
        <?= $pp->proposer($row) ?>
    </div>
</div>
