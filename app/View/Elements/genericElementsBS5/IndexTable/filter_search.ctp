<?php
/**
 * The filter bars' search box (index-filters.css .ifp-query) for a list that
 * filters itself, such as a side library. The page's script toggles
 * `.has-value`, answers the clear button and gives `/` to the input.
 *
 * @var string $id          the input's id
 * @var string $placeholder
 * @var string|null $label  its aria-label, the placeholder by default
 * @var string $clear       the attribute marking the clear button
 * @var bool $kbd           whether the `/` hint shows (default true)
 */
$label = $label ?? $placeholder;
$clear = $clear ?? 'data-filter-search-clear';
$kbd = $kbd ?? true;

echo $this->element('genericElements/assetLoader', ['css' => ['index-filters']]);
?>
<label class="ifp-query">
    <i class="fas fa-search ifp-q-icon" aria-hidden="true"></i>
    <input type="search" id="<?= h($id) ?>" autocomplete="off" spellcheck="false"<?= $kbd ? ' aria-keyshortcuts="/"' : '' ?>
           placeholder="<?= h($placeholder) ?>" aria-label="<?= h($label) ?>">
    <span class="ifp-q-end">
        <button type="button" class="ifp-q-clear" <?= h($clear) ?>
                title="<?= h(__('Clear the filter')) ?>" aria-label="<?= h(__('Clear the filter')) ?>">
            <i class="fas fa-times" aria-hidden="true"></i>
        </button>
        <?php if ($kbd): ?>
            <kbd class="ifp-q-kbd" title="<?= h(__('Press / to filter')) ?>">/</kbd>
        <?php endif; ?>
    </span>
</label>
