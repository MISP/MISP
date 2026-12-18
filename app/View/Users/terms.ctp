<?php
/**
 * The instance's terms and conditions: the file MISP.terms_file names, in a
 * card. An HTML file is shown as written; any other is read as Markdown.
 *
 * @var bool $termsDownload the file is offered as a download instead
 * @var string|false|null $termsContent
 * @var bool $termsaccepted
 */
App::uses('EventTemplateMarkdownRenderer', 'Tools');

$this->set('headerTitle', __('MISP Terms and Conditions'));

$body = null;
if (!$termsDownload && $termsContent) {
    if (preg_match('/<[a-z][a-z0-9]*[\s>\/]/i', $termsContent)) {
        $body = $termsContent;
    } else {
        try {
            $body = (new EventTemplateMarkdownRenderer())->render($termsContent);
        } catch (Throwable $e) {
            $body = '<div style="white-space: pre-wrap;">' . h($termsContent) . '</div>';
        }
    }
}
?>
<div class="container-fluid">
<div class="card shadow-sm mb-3">
    <div class="card-body p-4">
        <?php if ($termsDownload): ?>
            <p class="mb-3"><?= __('The terms and conditions of this instance are provided as a file.') ?></p>
            <a href="<?= h($baseurl . '/users/downloadTerms') ?>" class="btn btn-outline-primary">
                <i class="fas fa-download me-1" aria-hidden="true"></i><?= __('Download Terms and Conditions') ?>
            </a>
        <?php elseif ($body === null): ?>
            <p class="text-body-secondary mb-0"><?= __('Terms and Conditions file not found.') ?></p>
        <?php else: ?>
            <div class="markdown-preview-body"><?= $body ?></div>
        <?php endif; ?>
    </div>
    <?php if (!$termsaccepted): ?>
        <div class="card-footer d-flex justify-content-end p-3">
            <?= $this->Form->create('User', ['class' => 'm-0']) ?>
            <?= $this->Form->hidden('termsaccepted', ['default' => '1']) ?>
            <button type="submit" class="btn btn-primary">
                <i class="fas fa-check me-1" aria-hidden="true"></i><?= __('Accept Terms') ?>
            </button>
            <?= $this->Form->end() ?>
        </div>
    <?php endif; ?>
</div>
</div>
