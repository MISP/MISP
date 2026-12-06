<?php
App::uses('AppModel', 'Model');
App::uses('EncryptedValue', 'Tools');
App::uses('GpgTool', 'Tools');

class CryptographicKey extends AppModel
{
    public $actsAs = [
        'AuditLog',
        'SysLogLogable.SysLogLogable' => [
            'roleModel' => 'Role',
            'roleKey' => 'role_id',
            'change' => 'full'
        ],
        'Containable'
    ];

    public $belongsTo = array(
        'Event' => [
            'foreignKey' => 'parent_id',
            'conditions' => ['parent_type' => 'Event', 'type' => 'pgp']
        ]
    );

    const ERROR_MALFORMED_SIGNATURE = 'Malformed signature',
        ERROR_INVALID_SIGNATURE = 'Invalid signature',
        ERROR_EXPIRED_SIGNATURE = 'Expired signature',
        ERROR_EXPIRED_KEY = 'Expired key',
        ERROR_REVOKED_KEY = 'Revoked key',
        ERROR_WRONG_KEY = 'Wrong key',
        ERROR_INVALID_KEY = 'Invalid key';

    const SIGNATURE_STATUS_ERRORS = [
        'EXPSIG' => self::ERROR_EXPIRED_SIGNATURE,
        'EXPKEYSIG' => self::ERROR_EXPIRED_KEY,
        'REVKEYSIG' => self::ERROR_REVOKED_KEY,
    ];

    const VALID_TYPES = [
        'pgp'
    ];

    public $error = false;

    public $validate = [
        'uuid' => [
            'uuid' => [
                'rule' => 'uuid',
                'message' => 'Please provide a valid RFC 4122 UUID',
            ],
        ],
        'type' => [
            'rule' => ['inList', self::VALID_TYPES],
            'message' => 'Invalid key type',
            'required' => 'create'
        ],
        'key_data' => [
            'notBlankKey' => [
                'rule' => 'notBlank',
                'message' => 'No key data received.',
                'required' => 'create'
            ],
            'validKey' => [
                'rule' => 'validateKey',
                'message' => 'Invalid key.',
                'required' => 'create'
            ],
            'uniqueKeyForElement' => [
                'rule' => 'uniqueKeyForElement',
                'message' => 'This key is already assigned to the target.',
                'required' => 'create'
            ]
        ]
    ];

    /** @var CryptGpgExtended|null */
    private $gpg;

    public function beforeSave($options = array())
    {
        $this->data['CryptographicKey']['timestamp'] = time();
        if (!isset($this->data['CryptographicKey']['id'])) {
            $this->data['CryptographicKey']['uuid'] = CakeText::uuid();
            $this->data['CryptographicKey']['fingerprint'] = $this->extractKeyData($this->data['CryptographicKey']['type'], $this->data['CryptographicKey']['key_data']);
        }
        return true;
    }

    /**
     * @return string|false Instance key fingerprint or false is no key is set
     * @throws Crypt_GPG_BadPassphraseException
     * @throws Crypt_GPG_Exception
     */
    public function ingestInstanceKey()
    {
        // If instance key is stored just in GPG homedir, use that key.
        if (Configure::read('MISP.download_gpg_from_homedir')) {
            /** @var Crypt_GPG_Key[] $keys */
            $keys = $this->getGpg()->getKeys(Configure::read('GnuPG.email'));
            if (empty($keys)) {
                return false;
            }
            $this->getGpg()->addSignKey($keys[0], Configure::read('GnuPG.password'));
            return $keys[0]->getPrimaryKey()->getFingerprint();
        }

        try {
            $redis = RedisTool::init();
        } catch (Exception $e) {
            $redis = false;
        }
        if ($redis) {
            $redisKey = "misp:instance_fingerprint";
            $fingerprint = $redis->get($redisKey);
        }
        if (!file_exists(APP . '/webroot/gpg.asc')) {
            return false;
        }
        if (empty($fingerprint)) {
            $file = new File(APP . '/webroot/gpg.asc');
            $instanceKey = $file->read();
            try {
                $key = $this->getGpg()->importKey($instanceKey);
            } catch (Crypt_GPG_NoDataException $e) {
                throw new MethodNotAllowedException("Could not import the instance key.");
            }
            $fingerprint = $key['fingerprint'];
            if ($redis) {
                $redis->setEx($redisKey, 300, $fingerprint);
            }
        }
        try {
            $this->getGpg()->addSignKey(Configure::read('GnuPG.email'), Configure::read('GnuPG.password'));
        } catch (Exception $e) {
            throw new NotFoundException('Could not add signing key.');
        }
        return $fingerprint;
    }

    /**
     * IDs of the protected events that the instance key is allowed to sign
     * @return array
     */
    public function eventIdsSignableByInstanceKey()
    {
        // Skips GPG entirely on instances without protected events
        if (!$this->hasAny(['CryptographicKey.parent_type' => 'Event'])) {
            return [];
        }

        try {
            $instanceKey = $this->ingestInstanceKey();
        } catch (Exception $e) {
            // could not fetch instance key
            return [];
        }
        if (!$instanceKey) {
            return [];
        }

        return $this->find('column', [
            'conditions' => [
                'CryptographicKey.parent_type' => 'Event',
                'CryptographicKey.fingerprint' => $instanceKey,
            ],
            'fields' => ['CryptographicKey.parent_id'],
            'recursive' => -1,
        ]);
    }

    /**
     * @param string $data
     * @return false|string Signature
     * @throws Crypt_GPG_BadPassphraseException
     * @throws Crypt_GPG_Exception
     * @throws Crypt_GPG_KeyNotFoundException
     */
    public function signWithInstanceKey($data)
    {
        if (!$this->ingestInstanceKey()) {
            return false;
        }
        $data = preg_replace("/\s+/", "", $data);
        $signature = $this->getGpg()->sign($data, Crypt_GPG::SIGN_MODE_DETACHED, Crypt_GPG::ARMOR_BINARY);
        return $signature;
    }

    public function verifySignatureAndGetFingerprint($data, $signature)
    {
        $this->error = false;
        $data = preg_replace("/\s+/", "", $data);
        try {
            $verifiedSignature = $this->getGpg()->verify($data, $signature);
        } catch (Exception $e) {
            $this->error = self::ERROR_WRONG_KEY;
            return false;
        }
        if (empty($verifiedSignature)) {
            $this->error = self::ERROR_MALFORMED_SIGNATURE;
            return false;
        }
        if (!$verifiedSignature[0]->isValid()) {
            $this->error = $this->__invalidSignatureError();
            return false;
        }
        return $verifiedSignature[0]->getKeyFingerprint();
    }

    /**
     * @param string $data
     * @param string $signature
     * @param string $key
     * @return string|false Fingerprint of $key when it made the signature
     */
    public function verifySignature($data, $signature, $key)
    {
        $this->error = false;
        $fingerprint = $this->__extractPGPKeyData($key);
        if ($fingerprint === false) {
            $this->error = self::ERROR_INVALID_KEY;
            return false;
        }
        $data = preg_replace("/\s+/", "", $data);
        try {
            $verifiedSignature = $this->getGpg()->verify($data, $signature);
        } catch (Exception $e) {
            $this->error = self::ERROR_WRONG_KEY;
            return false;
        }
        if (empty($verifiedSignature)) {
            $this->error = self::ERROR_MALFORMED_SIGNATURE;
            return false;
        }
        if (!$verifiedSignature[0]->isValid()) {
            $this->error = $this->__invalidSignatureError();
            return false;
        }
        if ($verifiedSignature[0]->getKeyFingerprint() === $fingerprint) {
            return $fingerprint;
        } else {
            $this->error = self::ERROR_WRONG_KEY;
            return false;
        }
    }

    /**
     * @return string Why GnuPG did not report the first signature of the last
     *                verification as good
     */
    private function __invalidSignatureError()
    {
        $statuses = $this->getGpg()->getLastSignatureStatuses();
        $status = isset($statuses[0]) ? $statuses[0] : '';
        if (isset(self::SIGNATURE_STATUS_ERRORS[$status])) {
            return self::SIGNATURE_STATUS_ERRORS[$status];
        }
        return self::ERROR_INVALID_SIGNATURE;
    }

    public function extractKeyData($type, $data)
    {
        $fingerprint = '';
        if ($type === 'pgp') {
            $fingerprint = $this->__extractPGPKeyData($data);
        }
        return $fingerprint;

    }

    /**
     * @param string $data
     * @param bool $usableOnly Refuse a revoked or expired key
     * @return string|false Primary key fingerprint or false of key is invalid
     * @throws GpgKeyUnusableException
     */
    private function __extractPGPKeyData($data, $usableOnly = false)
    {
        try {
            $gpgTool = new GpgTool($this->getGpg());
        } catch (Exception $e) {
            $this->logException("GPG couldn't be initialized, GPG encryption and signing will be not available.", $e, LOG_NOTICE);
            return false;
        }
        try {
            return $gpgTool->validateGpgKey($data, $usableOnly);
        } catch (GpgKeyUnusableException $e) {
            throw $e;
        } catch (Exception $e) {
            return false;
        }
    }

    public function validateKey($check)
    {
        if ($this->data['CryptographicKey']['type'] === 'pgp') {
            return $this->validateGpgKey($check);
        }
        return true;
    }

    /**
     * A key stored as revoked is never trusted, so its GnuPG state does not
     * matter; refusing it would lose the revocation a push carries.
     *
     * @param array $data
     * @return bool|string
     */
    public function validateGpgKey($data)
    {
        $usableOnly = empty($this->data['CryptographicKey']['revoked']);
        try {
            $fingerprint = $this->__extractPGPKeyData(
                $data['key_data'],
                $usableOnly
            );
        } catch (GpgKeyUnusableException $e) {
            return $e->getMessage();
        }
        return !empty($fingerprint);
    }

    public function uniqueKeyForElement($data)
    {
        return !$this->hasAny([
            'parent_type' => $this->data['CryptographicKey']['parent_type'],
            'parent_id' => $this->data['CryptographicKey']['parent_id'],
            'key_data' => $this->data['CryptographicKey']['key_data'],
            'type' => $this->data['CryptographicKey']['type'],
        ]);
    }

    public function validateString($data, $pgp_signature, $user = null)
    {
        $pgp_signature = base64_decode($pgp_signature);
        $fingerprint = $this->verifySignatureAndGetFingerprint($data, $pgp_signature);
        if ($fingerprint) {
            return $fingerprint;
        }
        $message = $this->__signatureFailureMessage($this->error);
        $this->loadLog()->createLogEntry($user, 'validateSig', 'Event', 0, $message);
        return false;
    }

    public function validateAndCheckLocalProtectedEvent($raw_data, array $user, $pgp_signature, array $event)
    {
        $eventModel = ClassRegistry::init('Event');
        $existingEvent = $eventModel->find('first', [
            'recursive' => -1,
            'contain' => ['CryptographicKey'],
            'conditions' => ['Event.uuid' => $event['Event']['uuid']]
        ]);
        if (empty($existingEvent)) {
            // No existing event found, simply validate the signatures provided
            return $this->validateProtectedEvent($raw_data, $user, $pgp_signature, $event);
        } else {
            // Existing event found, check if the user has the right to update the event
            return $this->validateProtectedEvent($raw_data, $user, $pgp_signature, $existingEvent);
        }
    }

    /**
     * @return string|false Fingerprint of the event's key that made the signature
     */
    public function validateProtectedEvent($raw_data, array $user, $pgp_signature, array $event)
    {
        if (empty($user)) {
            $user = 'SYSTEM';
        }
        $eventCryptoGraphicKey = [];
        if (!empty($event['Event']['CryptographicKey'])) { // Depending if $event comes from fetchEvent or from pushed data
            $eventCryptoGraphicKey = $event['Event']['CryptographicKey'];
        } else if (!empty($event['CryptographicKey'])) {
            $eventCryptoGraphicKey = $event['CryptographicKey'];
        }
        if (empty($eventCryptoGraphicKey)) {
            $message = __('No valid signatures found for validating the signature of event %s.', $event['Event']['uuid']);
            $this->loadLog()->createLogEntry($user, 'validateSig', 'Event', 0, $message);
            return false;
        }
        $pgp_signature = base64_decode($pgp_signature);
        $reason = false;
        foreach ($eventCryptoGraphicKey as $supplied_key) {
            if (!empty($supplied_key['revoked'])) {
                continue;
            }
            $fingerprint = $this->verifySignature($raw_data, $pgp_signature, $supplied_key['key_data']);
            if ($fingerprint) {
                try {
                    $unsigned = $this->__hasUnsignedWhitespace(JsonTool::decodeArray($raw_data));
                } catch (Exception $e) {
                    $unsigned = true;
                }
                if ($unsigned) {
                    $message = __('The signed data has whitespace in a key or an identifier, which the signature does not cover.');
                    $this->loadLog()->createLogEntry($user, 'validateSig', 'Event', 0, $message);
                    return false;
                }
                return $fingerprint;
            }
            if (!in_array($reason, self::SIGNATURE_STATUS_ERRORS, true)) {
                $reason = $this->error;
            }
        }
        $message = $this->__signatureFailureMessage($reason);
        $this->loadLog()->createLogEntry($user, 'validateSig', 'Event', 0, $message);
        return false;
    }

    /**
     * @param string|false $reason
     * @return string
     */
    private function __signatureFailureMessage($reason)
    {
        if (empty($reason)) {
            return __('Could not validate the signature.');
        }
        return __('Could not validate the signature: %s.', $reason);
    }

    /**
     * Signatures cover the data with all whitespace removed, so whitespace added to a key (renaming the field)
     * or to an identifier or timestamp goes unnoticed. Galaxy cluster meta keys may legitimately contain it.
     *
     * @param array $data
     * @param int|string|null $parentKey
     * @return bool
     */
    private function __hasUnsignedWhitespace(array $data, $parentKey = null)
    {
        foreach ($data as $key => $value) {
            if (is_string($key) && $parentKey !== 'meta' && strpbrk($key, " \t\n\r\v\f") !== false) {
                return true;
            }
            if (is_array($value)) {
                if ($this->__hasUnsignedWhitespace($value, $key)) {
                    return true;
                }
            } else if (
                is_string($value) &&
                is_string($key) &&
                strpbrk($value, " \t\n\r\v\f") !== false &&
                preg_match('/^(?:uuid|id|timestamp|distribution|date)$|_(?:uuid|id|timestamp)$/', $key)
            ) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param array $user
     * @param array $cryptographicKeys
     * @param int $parent_id
     * @param string $type
     * @return void
     * @throws Exception
     */
    public function captureCryptographicKeyUpdate(array $user, array $cryptographicKeys, $parent_id, $type)
    {
        $existingKeys = $this->find('all', [
            'recursive' => -1,
            'conditions' => [
                'parent_type' => $type,
                'parent_id' => $parent_id,
            ],
            'fields' => [
                'id',
                'type',
                'parent_type',
                'parent_id',
                'revoked',
                'fingerprint',
            ]
        ]);
        foreach ($cryptographicKeys as $k => $cryptographicKey) {
            // Match on the key sent, not on the fingerprint claimed next to it: a revoked key re-sent under another
            // fingerprint string would otherwise be removed and stored again as a new, unrevoked key
            if (isset($cryptographicKey['type'], $cryptographicKey['key_data'])) {
                $fingerprint = $this->extractKeyData($cryptographicKey['type'], $cryptographicKey['key_data']);
                if (!empty($fingerprint)) {
                    $cryptographicKeys[$k]['fingerprint'] = $fingerprint;
                }
            }
        }
        $toRemove = [];
        $results = ['add' => [], 'remove' => []];
        foreach ($existingKeys as $existingKey) {
            $existingKey = $existingKey['CryptographicKey'];
            foreach ($cryptographicKeys as $k2 => $cryptographicKey) {
                if (!empty($cryptographicKey['fingerprint']) && $existingKey['fingerprint'] === $cryptographicKey['fingerprint']) {
                    // A revocation is never lifted by the pushed data
                    if (!empty($cryptographicKey['revoked']) && empty($existingKey['revoked'])) {
                        $this->save(['id' => $existingKey['id'], 'revoked' => 1]);
                    }
                    unset($cryptographicKeys[$k2]);
                    continue 2;
                }
            }
            $toRemove[] = $existingKey['id'];
            $results['remove'][$existingKey['id']] = $existingKey['fingerprint'];
        }
        foreach ($cryptographicKeys as $cryptographicKey) {
            $this->create();
            // beforeSave() sets uuid and fingerprint; an entry built by hand has only type and key_data
            $saved = $this->save(
                [
                    'key_data' => $cryptographicKey['key_data'],
                    'revoked' => empty($cryptographicKey['revoked']) ? 0 : 1,
                    'parent_type' => $type,
                    'parent_id' => $parent_id,
                    'type' => $cryptographicKey['type']
                ]
            );
            if ($saved) {
                $results['add'][$this->id] = $saved['CryptographicKey']['fingerprint'];
            } else {
                $this->loadLog()->createLogEntry(
                    $user,
                    'updateCryptoKeys',
                    $type,
                    $parent_id,
                    __(
                        'Skipped key %s for %s #%s.',
                        $cryptographicKey['fingerprint'] ?? '',
                        $type,
                        $parent_id
                    ),
                    json_encode($this->validationErrors)
                );
            }
        }
        $message = __(
            'Added %s (%s) and removed %s (%s) keys for %s #%s.',
            count($results['add']),
            implode (',', $results['add']),
            count($results['remove']),
            implode (',', $results['remove']),
            $type,
            $parent_id
        );
        if (!empty($toRemove)) {
            $this->deleteAll(['CryptographicKey.id' => $toRemove]);
        }
        $this->loadLog()->createLogEntry($user, 'updateCryptoKeys', $type, $parent_id, $message);
    }

    /**
     * Lazy load GPG
     * @return CryptGpgExtended|null
     * @throws Exception
     */
    public function getGpg()
    {
        if ($this->gpg) {
            return $this->gpg;
        }

        $this->gpg = GpgTool::initializeGpg();
        return $this->gpg;
    }
}
