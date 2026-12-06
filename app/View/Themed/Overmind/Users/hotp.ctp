<?php
$title = __('Paper tokens');
$profileUrl = '/users/view/me';

$this->set('headerTitle', $title);
$this->set('headerDescription', h(__('The next single use tokens, for signing in when you do not have your phone or authenticator app at hand. Make sure you print them out.')));
$this->set('headerBreadcrumb', [
    ['label' => __('Users'), 'url' => $isSiteAdmin ? '/admin/users/index' : null],
    ['label' => __('My Profile'), 'url' => $profileUrl],
    $title,
]);
$headerActions = [
    [
        'type' => 'navigate',
        'label' => __('Back to profile'),
        'icon' => 'arrow-left',
        'url' => $baseurl . $profileUrl,
        'standalone' => true,
    ],
];
if (!empty($hotp_codes)) {
    $headerActions[] = [
        'type' => 'navigate',
        'label' => __('Print'),
        'icon' => 'print',
        'onClick' => 'window.print',
        'class' => 'btn btn-primary',
        'standalone' => true,
    ];
}
$this->set('headerActions', $headerActions);

$counters = array_keys($hotp_codes);
$first = reset($counters);
$last = end($counters);
?>
<style>
    .hotp-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(9.5rem, 1fr)); gap: .5rem; }
    .hotp-token { display: flex; align-items: baseline; justify-content: space-between; gap: .75rem; padding: .5rem .75rem; border: 1px solid var(--bs-border-color); border-radius: var(--bs-border-radius); background: var(--bs-body-bg); }
    .hotp-number { font-size: .75rem; color: var(--bs-secondary-color); font-variant-numeric: tabular-nums; }
    .hotp-code { font-family: var(--bs-font-monospace); font-size: 1.15rem; font-weight: 600; letter-spacing: .12em; font-variant-numeric: tabular-nums; }
    .hotp-token.hotp-next { border-color: var(--bs-primary-border-subtle); background: var(--bs-primary-bg-subtle); }
    @media (min-width: 992px) { .hotp-grid { grid-template-columns: repeat(5, 1fr); } }
    @media print {
        @page { margin: 15mm; }
        body > :not(.main-wrapper), .main-wrapper > :not(main), #flashOverlay, main.content > div > :not(.hotp-page) { display: none !important; }
        body.bg-light, main.content { background: #fff !important; margin: 0 !important; padding: 0 !important; }
        .hotp-page { padding: 0 !important; }
        .hotp-page .card { border: 0 !important; box-shadow: none !important; max-width: none !important; }
        .hotp-page .card-body { padding: 0 !important; }
        .hotp-grid { grid-template-columns: repeat(5, 1fr); gap: 0; border-top: 1px solid #000; border-left: 1px solid #000; }
        .hotp-token, .hotp-token.hotp-next { border: 0; border-right: 1px solid #000; border-bottom: 1px solid #000; border-radius: 0; background: #fff !important; padding: .45rem .6rem; color: #000; }
        .hotp-number { color: #444; }
        .hotp-token, .hotp-grid { break-inside: avoid; }
    }
</style>
<div class="container-fluid pb-4 hotp-page">
    <div class="card shadow-sm mx-auto" style="max-width: 56rem">
        <div class="d-none d-print-block mb-3">
            <h1 class="h4 fw-bold mb-1"><?= __('Paper based Single Use Tokens') ?></h1>
            <div class="small">
                <?= h($me['email']) ?> &middot; <?= h($this->Html->url('/', true)) ?> &middot; <?= h(date('Y-m-d')) ?>
            </div>
        </div>
        <div class="card-header bg-transparent d-flex align-items-center justify-content-between gap-2 flex-wrap d-print-none">
            <div class="d-flex align-items-center gap-2">
                <i class="fas fa-list-ol text-primary" aria-hidden="true"></i>
                <span class="fw-semibold"><?= __('Tokens %s to %s', h($first), h($last)) ?></span>
            </div>
            <span class="small text-body-secondary text-truncate"><?= h($me['email']) ?></span>
        </div>
        <div class="card-body p-3 p-md-4">
            <ol class="hotp-grid list-unstyled mb-0">
                <?php foreach ($hotp_codes as $counter => $code): ?>
                    <li class="hotp-token<?= $counter === $first ? ' hotp-next' : '' ?>">
                        <span class="hotp-number">#<?= h($counter) ?></span>
                        <span class="hotp-code"><?= h($code) ?></span>
                    </li>
                <?php endforeach; ?>
            </ol>
            <p class="small text-body-secondary mt-3 mb-0">
                <i class="fas fa-circle-info me-1 d-print-none" aria-hidden="true"></i>
                <?= __('Each token works once. Sign-in asks for them in order, by number.') ?>
                <span class="d-print-none"><?= __('The highlighted one is next; tokens already used no longer appear here.') ?></span>
            </p>
        </div>
    </div>
</div>
