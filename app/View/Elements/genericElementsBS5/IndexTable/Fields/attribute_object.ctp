<?php
/**
 * The object an attribute sits in: a chip with its name, opening the object in
 * the event's Objects tab, and the relation the attribute plays there. Empty
 * for a standalone attribute. A card's relation slot, and the head of the
 * value on /attributes/index and an event's flattened list. On hover the chip
 * opens the object's peek (Objects/peek), the attribute's row marked.
 *
 * Expected:
 *   $field['data_path']     path to ['id' => int, 'name' => string]
 *   $field['relation_path'] path to the object_relation
 *   $field['uuid_path']     path to the attribute uuid
 *   $field['event_id_path'] path to the attribute's event id
 *   $field['compact']       optional: no relation beside the chip, the table
 *                           naming it after the category (Fields/category)
 */
$object = Hash::get($row, $field['data_path']);
if (empty($object['name'])) {
    return;
}
$relation = (string)Hash::get($row, $field['relation_path']);
$uuid = (string)Hash::get($row, $field['uuid_path']);
$eventId = (int)Hash::get($row, $field['event_id_path']);
$objectId = (int)($object['id'] ?? 0);
$title = $relation === ''
    ? __('In the %s object. Show it in the Objects tab', $object['name'])
    : __('In the %s object, as %s. Show it in the Objects tab', $object['name'], $relation);
?>
<span class="attr-object">
    <a href="<?= h($baseurl . '/events/view/' . $eventId . '/focus:' . rawurlencode($uuid)) ?>"
       class="attr-object-name" data-attr-object-focus="<?= h($uuid) ?>"
       <?php if ($objectId > 0): ?>
           data-ev-peek-url="<?= h($baseurl . '/objects/peek/' . $objectId) ?>"
           data-ev-peek-mark="<?= h($uuid) ?>" aria-label="<?= h($title) ?>"
       <?php else: ?>
           title="<?= h($title) ?>"
       <?php endif; ?>>
        <i class="misp-icon misp-icon-object misp-simple" aria-hidden="true"></i><?= h($object['name']) ?>
    </a>
    <?php if (empty($field['compact'])): ?>
        <?= $this->element('genericElementsBS5/Badges/object_relation', ['relation' => $relation]) ?>
    <?php endif; ?>
</span>
