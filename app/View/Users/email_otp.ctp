<?php
/**
 * Second step of the login when the instance requires an e-mailed one-time
 * password. Opening this page with GET mails a new code.
 *
 * @var string $otpEmail
 */
// A GET here mails a new code: the login script must not refresh the token.
$this->start('omlForm');
?>
<?= $this->Form->create('User', ['novalidate' => true, 'data-oml-keep-token' => '1']) ?>
    <div class="oml-field">
        <div class="oml-field-head">
            <label for="UserOtp"><?= __('One-time password') ?></label>
            <a href="<?= h($baseurl . '/users/email_otp') ?>"><?= __('Send a new code') ?></a>
        </div>
        <?= $this->Form->input('otp', [
            'type' => 'text',
            'id' => 'UserOtp',
            'class' => 'oml-input oml-input-otp',
            'inputmode' => 'numeric',
            'autocomplete' => 'one-time-code',
            'autofocus' => true,
            'required' => true,
            'label' => false,
            'div' => false,
            'error' => false,
        ]) ?>
        <p class="oml-hint"><?= __('Make sure to check your spam folder.') ?></p>
    </div>

    <button class="oml-btn oml-btn-primary" type="submit"><?= __('Verify') ?></button>
<?= $this->Form->end() ?>
<?php
$this->end();

echo $this->element('Users/auth_panel', [
    'title' => __('E-mail verification'),
    'account' => $otpEmail ?? null,
    'lead' => h(__('Your administrator has turned on an additional authentication step: enter the one-time password sent to your e-mail address.')),
    'body' => $this->fetch('omlForm'),
    'back' => '<a href="' . h($baseurl . '/users/login') . '">' . __('Back to login') . '</a>',
]);
