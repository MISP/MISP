<?php
/*
 * An object's peek: the popover an attribute index opens on the chip of the
 * object holding a row (Fields/attribute_object), drawn with the event
 * peek's pieces (Events/peek, event-peek.css) — template and changes,
 * distribution, the event holding it, its first attributes in the
 * template's order, its counts and its UUID. Served by
 * ObjectsController::peek().
 *
 * @var array $row MispObject::fetchPeek() row: the Object, with its Event,
 *                 Orgc, SharingGroup and first Attributes
 */
App::uses('EventCardTool', 'Tools/EventOverview');

$object = $row['Object'];
$event = $row['Event'] ?? [];
$orgc = $row['Orgc'] ?? [];
$id = (int)$object['id'];
$name = (string)$object['name'];
$uuid = (string)($object['uuid'] ?? '');
$meta = (string)($object['meta-category'] ?? '');
$version = (string)($object['template_version'] ?? '');
$changed = (int)($object['timestamp'] ?? 0);
$count = (int)($object['attribute_count'] ?? 0);
$attributes = $row['Attribute'] ?? [];
$refsOut = (int)($object['references_out'] ?? 0);
$refsIn = (int)($object['references_in'] ?? 0);
$eventId = (int)($event['id'] ?? 0);
$objectUrl = $baseurl . '/objects/view/' . $id;
$dist = EventCardTool::distribution($object['distribution'] ?? 0, $row['SharingGroup'] ?? null);
$glyph = $this->Icon->objectGlyph($name);
$ei = $this->EventIndex;
$tpl = $this->ObjectTemplateProfile;
// A value past this is cut, its title too: a text attribute can run to pages.
$cap = function ($value) {
    $value = (string)$value;
    return mb_strlen($value) > 300 ? mb_substr($value, 0, 300) . '…' : $value;
};
$refs = function ($n, $icon, $label, $title) {
    return sprintf(
        '<span class="ev-pop-n%s" title="%s"><i class="fas %s"></i><b>%d</b>%s</span>',
        $n ? '' : ' is-zero',
        h($title),
        $icon,
        $n,
        h($label)
    );
};
?>
<div class="ev-pop is-object">
    <div class="ev-pop-head">
        <span class="ev-pop-ic">
            <?php if ($glyph !== null): ?>
                <span class="ov-obj-icon" style="--ov-obj-glyph:<?= h('"\\' . $glyph . '"') ?>;" aria-hidden="true"></span>
            <?php else: ?>
                <i class="misp-icon misp-icon-object misp-simple"></i>
            <?php endif; ?>
        </span>
        <div class="ev-pop-heading">
            <div class="ob-pop-name">
                <?php if ($meta !== ''): ?>
                    <span class="ob-pop-family" title="<?= h(__('Meta-category: %s', $meta)) ?>"><i class="<?= h($tpl->metaIcon($meta)) ?>" aria-hidden="true"></i><?= h($tpl->metaLabel($meta)) ?></span>
                    <span class="ob-pop-sep" aria-hidden="true">/</span>
                <?php endif; ?>
                <a class="ev-pop-title" href="<?= h($objectUrl) ?>"><?= h($name) ?></a>
            </div>
            <div class="ev-pop-meta">
                <?php if ($changed > 0): ?>
                    <span title="<?= h(__('Last change %s', $ei->utc($changed))) ?>"><i class="fas fa-pen"></i><?= h(EventCardTool::ago($changed, time())) ?></span>
                <?php endif; ?>
                <?php if ($version !== ''): ?>
                    <?= $this->element('genericElementsBS5/Badges/version', [
                        'version' => $version,
                        'title' => __('Template version'),
                    ]) ?>
                <?php endif; ?>
                <?php if (!empty($object['first_seen']) || !empty($object['last_seen'])): ?>
                    <span><i class="far fa-eye"></i><?= $this->element('Objects/index_seen', ['object' => $object]) ?></span>
                <?php endif; ?>
            </div>
            <?= $this->element('genericElementsBS5/Badges/comment', ['comment' => $object['comment'] ?? '']) ?>
        </div>
        <div class="ob-pop-aside">
            <span class="ev-pop-pill is-dist" style="<?= h($dist['style']) ?>" title="<?= h(__('Distribution: %s', $dist['label'])) ?>"><i class="<?= h($dist['icon']) ?>"></i><span><?= h($dist['label']) ?></span></span>
        </div>
    </div>

    <?php if ($eventId > 0): ?>
        <div class="ev-pop-org">
            <span class="ev-peek" aria-hidden="true"><i class="misp-icon misp-icon-event misp-simple"></i></span>
            <span class="ev-pop-orgname">
                <a href="<?= h($baseurl . '/events/view/' . $eventId) ?>" title="<?= h($event['info'] ?? '') ?>"><?= h($event['info'] ?? '') ?></a>
                <small><?= h(Configure::read('MISP.showorg') && !empty($orgc['name'])
                    ? __('Event #%s · %s', $eventId, $orgc['name'])
                    : __('Event #%s', $eventId)) ?></small>
            </span>
        </div>
    <?php endif; ?>

    <div class="ob-pop-attrs">
        <?php if (empty($attributes)): ?>
            <span class="ev-pop-none"><?= h(__('No attributes')) ?></span>
        <?php endif; ?>
        <?php foreach ($attributes as $attribute): ?>
            <?php $value = $cap($attribute['value'] ?? ''); ?>
            <div class="ob-pop-attr" data-peek-mark="<?= h($attribute['uuid'] ?? '') ?>">
                <span class="ob-pop-rel" title="<?= h(__('%s (%s)', $attribute['object_relation'] ?? '', $attribute['type'] ?? '')) ?>"><?= h($attribute['object_relation'] ?? '') ?></span>
                <span class="ob-pop-val" title="<?= h($value) ?>"><?= h($value) ?></span>
            </div>
        <?php endforeach; ?>
        <?php if ($count > count($attributes)): ?>
            <a class="ob-pop-more" href="<?= h($objectUrl) ?>"><?= h(__n('+%s more attribute', '+%s more attributes', $count - count($attributes), $count - count($attributes))) ?></a>
        <?php endif; ?>
    </div>

    <div class="ev-pop-counts">
        <a class="ev-pop-n<?= $count ? '' : ' is-zero' ?>" href="<?= h($objectUrl) ?>"><i class="misp-icon misp-icon-attribute misp-simple text-attribute"></i><b><?= h(EventCardTool::compactCount($count)) ?></b><?= h(__n('attribute', 'attributes', $count)) ?></a>
        <?= $refs($refsOut, 'fa-arrow-right', __('outgoing'), __n('%s outgoing reference', '%s outgoing references', $refsOut, $refsOut)) ?>
        <?= $refs($refsIn, 'fa-arrow-left', __('incoming'), __n('%s incoming reference', '%s incoming references', $refsIn, $refsIn)) ?>
    </div>

    <?php if ($uuid !== ''): ?>
        <div class="ev-pop-uuid">
            <span class="ev-pop-k"><?= h(__('UUID')) ?></span>
            <code><?= h($uuid) ?></code>
            <button type="button" class="ev-pop-copy" data-copy-value="<?= h($uuid) ?>"
                    data-copy-msg="<?= h(__('UUID copied to clipboard')) ?>"
                    title="<?= h(__('Copy UUID')) ?>" aria-label="<?= h(__('Copy UUID')) ?>"><i class="fas fa-copy"></i></button>
        </div>
    <?php endif; ?>
</div>
