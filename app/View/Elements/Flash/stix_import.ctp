<?php
$warnings = $params['warnings'];
$warningCount = (int)$params['counts']['warnings'];
$errorCount = (int)$params['counts']['errors'];
?>
<div class="container-fluid">
    <div class="alert alert-warning alert-dismissible mb-3" role="alert">
        <strong><?= h($message) ?></strong>
        <div><?= h(__('Warnings: %s. Conversion errors: %s.', $warningCount, $errorCount)) ?></div>
        <?php if ($errorCount): ?>
            <div><?= h(__('Some content may be missing. Compare this event with the source document.')) ?></div>
        <?php endif; ?>
        <?php if ($warnings): ?>
            <details class="mt-1">
                <summary><?= h(__('Review conversion warnings')) ?></summary>
                <ul class="mb-0 text-break">
                    <?php foreach ($warnings as $warning): ?>
                        <li><?= h($warning) ?></li>
                    <?php endforeach; ?>
                </ul>
                <?php if ($warningCount > count($warnings)): ?>
                    <small><?= h(__('Showing %s of %s warnings.', count($warnings), $warningCount)) ?></small>
                <?php endif; ?>
            </details>
        <?php endif; ?>
        <button type="button" class="btn-close" data-bs-dismiss="alert"
                aria-label="<?= h(__('Dismiss')) ?>"></button>
    </div>
</div>
