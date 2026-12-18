<?php
/**
 * The results header's line when the import goes to an extension: what was
 * enriched, in whose event.
 *
 * Params:
 *   extensionImport  array  Event::extensionImportChoice()
 */
$origin = $extensionImport['origin'];
$base = $extensionImport['base'];
?>
<span class="eei-origin">
    <?php if ($origin['model'] === 'Object'): ?>
        <span><?= h(__('the %s object', $origin['name'] ?? '')) ?></span>
    <?php else: ?>
        <code class="eei-origin-val"><?= h($origin['value']) ?></code>
        <span><?= h($origin['type']) ?></span>
        <?php if (!empty($origin['object'])): ?>
            <span><?= h(__('in a %s object', $origin['object']['name'])) ?></span>
        <?php endif; ?>
    <?php endif; ?>
    <span class="eei-origin-dot">·</span>
    <span class="eei-origin-event"><?= h(__('%s\'s event #%s', $base['orgc']['name'], $base['id'])) ?></span>
    <span class="eei-origin-dot">·</span>
    <span class="eei-origin-info" title="<?= h($base['info']) ?>"><?= h($base['info']) ?></span>
</span>
