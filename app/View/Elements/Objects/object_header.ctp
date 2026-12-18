<?php
/**
 * An object's header line, shared by the rows and the cards of the objects
 * index and of the event's Objects tab so they never drift.
 *
 * Left: distribution (or the template's own icon), then the meta-category,
 * the template name and the attribute count over the first attribute's value.
 * Right: last change. The template version is in the open object's foot
 * (Objects/object_foot).
 *
 * Parameters:
 *   object     array  one entry of $objects
 *   ctx        array  count / deleted / firstValue / firstRelation, and
 *                     distribution false for an object that has none yet
 *                     (a module's answer) or where it has a column of its
 *                     own; icon true then puts the template's misp-iconify
 *                     glyph in its place; version, for a template rather
 *                     than an object, shows it in place of the count, and
 *                     description under the name in place of the value
 *   asideHtml  string optional raw HTML appended to the right-hand slot, for a
 *                     surface with something of its own to put there (the
 *                     enrichment review's reference count and remove button).
 *                     Escape it yourself.
 */
$dist = $this->DistributionLevel->get((int)($object['distribution'] ?? 0));
$count = (int)$ctx['count'];
$timestamp = (int)($object['timestamp'] ?? 0);
$firstTitle = ($ctx['firstRelation'] !== '' ? $ctx['firstRelation'] . ': ' : '')
    . $ctx['firstValue'];
?>
<span class="ov-obj-head">

    <?php if ($ctx['distribution'] ?? true): ?>
        <span class="ov-obj-dist"
              style="--ov-dist-bg:<?= h($this->DistributionLevel->themed($dist, 'bg')) ?>;--ov-dist-ink:<?= h($this->DistributionLevel->themed($dist, 'fg')) ?>;"
              title="<?= h(__('Distribution: %s', $dist['label'])) ?>">
            <i class="<?= h($dist['icon']) ?>"></i>
        </span>
    <?php elseif (!empty($ctx['icon'])): ?>
        <?php $glyph = $this->Icon->objectGlyph($object['name'] ?? ''); ?>
        <?php if ($glyph !== null): ?>
            <span class="ov-obj-icon" style="--ov-obj-glyph:<?= h('"\\' . $glyph . '"') ?>;"
                  aria-hidden="true"></span>
        <?php else: ?>
            <span class="ov-obj-icon is-generic" aria-hidden="true">
                <span class="misp-icon misp-icon-object misp-simple"></span>
            </span>
        <?php endif; ?>
    <?php endif; ?>

    <span class="ov-obj-title">
        <span class="ov-obj-name">
            <?= $this->element('Objects/meta_category', ['meta' => $object['meta-category'] ?? '']) ?>
            <span class="text-truncate"><?= h($object['name']) ?></span>
            <?php if (isset($ctx['version'])): ?>
                <?= $this->element('genericElementsBS5/Badges/version', ['version' => $ctx['version']]) ?>
            <?php else: ?>
                <span class="ov-obj-count"
                      title="<?= h(__n('%s attribute', '%s attributes', $count, $count)) ?>">
                    <span class="misp-icon misp-icon-attribute misp-simple"></span>
                    <?= $count ?>
                </span>
            <?php endif; ?>
            <?php if ($ctx['deleted']): ?>
                <span class="ov-obj-deleted">
                    <i class="fas fa-trash"></i><?= __('Deleted') ?>
                </span>
            <?php endif; ?>
        </span>
        <?php if (($ctx['description'] ?? '') !== ''): ?>
            <span class="ov-obj-desc"><?= h($ctx['description']) ?></span>
        <?php elseif ($ctx['firstValue'] !== ''): ?>
            <span class="ov-obj-first" title="<?= h($firstTitle) ?>">
                <?php if ($ctx['firstRelation'] !== ''): ?>
                    <span class="ov-obj-first-rel"><?= h($ctx['firstRelation']) ?></span>
                <?php endif; ?>
                <span class="ov-obj-first-val"><?= h($ctx['firstValue']) ?></span>
            </span>
        <?php endif; ?>
    </span>

    <span class="ov-obj-aside">
        <?php if ($timestamp > 0): ?>
            <span class="ov-obj-date"
                  title="<?= h(__('Last modified: %s', date('Y-m-d H:i:s', $timestamp))) ?>">
                <i class="far fa-calendar"></i>
                <?= date('Y-m-d', $timestamp) ?>
            </span>
        <?php endif; ?>
        <?php if (!empty($asideHtml)): ?>
            <?= $asideHtml ?>
        <?php endif; ?>
    </span>

</span>
