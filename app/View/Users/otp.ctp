<?php
/**
 * Second step of the login for an account with TOTP: the code from the
 * authenticator app, or the next paper token.
 *
 * @var string $otpEmail
 * @var int|null $hotp_counter number of the next paper token
 */
$this->start('omlForm');
?>
<?= $this->Form->create('User', ['novalidate' => true]) ?>
    <div class="oml-field">
        <div class="oml-field-head">
            <label for="UserOtp"><?= __('One-time password') ?></label>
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
        <?php if (isset($hotp_counter) && $hotp_counter !== ''): ?>
            <p class="oml-hint">
                <?= __('No authenticator at hand? Enter paper token #%s instead.', h($hotp_counter)) ?>
            </p>
        <?php endif; ?>
    </div>

    <button class="oml-btn oml-btn-primary" type="submit"><?= __('Verify') ?></button>
<?= $this->Form->end() ?>
<?php
$this->end();

echo $this->element('Users/auth_panel', [
    'title' => __('Two-step verification'),
    'account' => $otpEmail ?? null,
    'lead' => h(__('Your account requires a one-time password to log in. Enter the code shown in your authenticator app, not one received by e-mail.')),
    'body' => $this->fetch('omlForm'),
    'back' => '<a href="' . h($baseurl . '/users/login') . '">' . __('Back to login') . '</a>',
]);
