<?php
/*
 * The control a value of the user form takes, picked from the MISP type it
 * creates, on the modals' shared fields: the date field for a date, a number
 * box for a count, a list for the object template's values (its values_list,
 * or its sane_default offered as suggestions), True / False for a boolean, a
 * textarea for free text, and the shared input box with the type's glyph
 * otherwise. The control the form collects carries `et-value` and the
 * data-et-path user_form.js reads.
 *
 * Required params:
 *   $type     string  the MISP attribute type
 *   $path     string  data-et-path: the element id, or "<id>.<relation>"
 *   $id       string  DOM id of the control (the date field's visible input
 *                     is "<id>Display")
 *
 * Optional params:
 *   $value    string  pre-filled value
 *   $accent   string  accent key, see ModalAccent (default 'attribute')
 *   $choices  array   the only values allowed
 *   $suggest  array   values offered, anything else may be typed
 *   $long     bool    free text, on several lines (default: text and comment)
 */
$type = (string)($type ?? 'text');
$accent = $accent ?? 'attribute';
$value = (string)($value ?? '');
$choices = array_values(array_filter((array)($choices ?? []), 'is_scalar'));
$suggest = array_values(array_filter((array)($suggest ?? []), 'is_scalar'));
$field = 'EtForm.' . preg_replace('/[^A-Za-z0-9_]/', '_', $id);

$dateModes = [
    'datetime' => 'datetime',
    'date-of-birth' => 'date',
    'passport-expiration' => 'date',
    'issue-date-of-the-visa' => 'date',
];
$numbers = [
    'counter' => ['min' => 0, 'step' => 1],
    'size-in-bytes' => ['min' => 0, 'step' => 1],
    'integer' => ['step' => 1],
    'float' => ['step' => 'any'],
    'port' => ['min' => 0, 'max' => 65535, 'step' => 1],
    'AS' => ['min' => 1, 'step' => 1],
];
$hashes = [
    'md5', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512', 'sha512/224', 'sha512/256',
    'sha3-224', 'sha3-256', 'sha3-384', 'sha3-512', 'ssdeep', 'imphash', 'telfhash',
    'impfuzzy', 'authentihash', 'vhash', 'pehash', 'tlsh', 'cdhash', 'git-commit-id',
    'ja3-fingerprint-md5', 'jarm-fingerprint', 'hassh-md5', 'hasshserver-md5',
    'x509-fingerprint-sha1', 'x509-fingerprint-md5', 'x509-fingerprint-sha256',
    'ssh-fingerprint', 'favicon-mmh3',
];
$glyph = null;
$mono = false;
if (in_array($type, ['url', 'uri', 'link'], true)) {
    $glyph = 'fas fa-link';
    $mono = true;
} elseif (strpos($type, 'email') === 0 || $type === 'target-email' || $type === 'whois-registrant-email') {
    $glyph = 'fas fa-at';
    $mono = true;
} elseif (strpos($type, 'ip-') === 0) {
    $glyph = 'fas fa-network-wired';
    $mono = true;
} elseif (in_array($type, ['domain', 'hostname', 'domain|ip', 'hostname|port'], true)) {
    $glyph = 'fas fa-globe';
    $mono = true;
} elseif (in_array($type, $hashes, true) || strpos($type, 'filename|') === 0) {
    $glyph = 'fas fa-fingerprint';
    $mono = true;
} elseif (in_array($type, ['mac-address', 'mac-eui-64', 'btc', 'xmr', 'dash', 'iban', 'bic', 'regkey', 'mutex', 'uuid', 'cpe', 'snort', 'yara', 'sigma'], true)) {
    $mono = true;
} elseif ($type === 'phone-number' || $type === 'whois-registrant-phone') {
    $glyph = 'fas fa-phone';
} elseif ($type === 'filename') {
    $glyph = 'fas fa-file';
} elseif (in_array($type, ['attachment', 'malware-sample'], true)) {
    $glyph = 'fas fa-paperclip';
} elseif (isset($numbers[$type])) {
    $glyph = 'fas fa-hashtag';
    $mono = true;
}
$long = isset($long) ? (bool)$long : in_array($type, ['text', 'comment', 'other'], true);
$valueAttrs = ['class' => 'et-value', 'data-et-path' => $path];

if (isset($dateModes[$type])) {
    echo $this->element('genericElementsBS5/Forms/date_field', [
        'field' => $field,
        'id' => $id,
        'mode' => $dateModes[$type],
        'accent' => $accent,
        'value' => $value,
        'inputAttrs' => ['class' => 'd-none et-value', 'data-et-path' => $path],
    ]);
    return;
}

if ($type === 'boolean' || !empty($choices) || !empty($suggest)) {
    if ($type === 'boolean') {
        $options = ['1' => __('True'), '0' => __('False')];
        $mode = 'strict';
    } else {
        $list = !empty($choices) ? $choices : $suggest;
        $options = array_combine(array_map('strval', $list), array_map('strval', $list));
        $mode = !empty($choices) ? 'strict' : 'suggest';
    }
    if ($value !== '' && !isset($options[$value])) {
        $options[$value] = $value;
    }
    echo $this->element('genericElementsBS5/Forms/input_field', [
        'field' => $field,
        'type' => 'select',
        'id' => $id,
        'accent' => $accent,
        'icon' => $glyph,
        'options' => $options,
        'empty' => $mode === 'suggest' ? __('Pick a value or type your own…') : __('Pick a value…'),
        'value' => $value,
        'inputAttrs' => $valueAttrs + ['data-et-choices' => $mode],
    ]);
    return;
}

if (isset($numbers[$type])) {
    echo $this->element('genericElementsBS5/Forms/input_field', [
        'field' => $field,
        'id' => $id,
        'accent' => $accent,
        'icon' => $glyph,
        'mono' => true,
        'value' => $value,
        'inputAttrs' => $valueAttrs + ['type' => 'number', 'inputmode' => 'decimal'] + $numbers[$type],
    ]);
    return;
}

echo $this->element('genericElementsBS5/Forms/input_field', [
    'field' => $field,
    'type' => $long ? 'textarea' : 'text',
    'id' => $id,
    'accent' => $accent,
    'icon' => $glyph,
    'mono' => $mono,
    // A text is mostly a line, but may run onto more: a one-row textarea.
    'rows' => $type === 'comment' ? 3 : ($type === 'text' ? 1 : 2),
    'value' => $value,
    'inputAttrs' => $valueAttrs + ['autocomplete' => 'off'],
]);
