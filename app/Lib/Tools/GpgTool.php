<?php
class GpgTool
{
    /** @var CryptGpgExtended */
    private $gpg;

    /**
     * @return CryptGpgExtended
     * @throws Exception
     */
    public static function initializeGpg()
    {
        if (!class_exists('Crypt_GPG')) {
            // 'Crypt_GPG' class cannot be autoloaded, try to require from include_path.
            if (!stream_resolve_include_path('Crypt/GPG.php')) {
                throw new Exception("Crypt_GPG is not installed.");
            }
            require_once 'Crypt/GPG.php';
        }

        require_once __DIR__ . '/CryptGpgExtended.php';

        $homedir = Configure::read('GnuPG.homedir');
        if (empty($homedir)) {
            throw new Exception("Configuration option 'GnuPG.homedir' is not set, Crypt_GPG cannot be initialized.");
        }

        $options = [
            'homedir' => $homedir,
            'gpgconf' => Configure::read('GnuPG.gpgconf'),
            'binary' => Configure::read('GnuPG.binary') ?: '/usr/bin/gpg',
        ];

        return new CryptGpgExtended($options);
    }

    public function __construct(CryptGpgExtended $gpg = null)
    {
        $this->gpg = $gpg;
    }

    /**
     * Searches WKD first (if $search looks like an email address - WKD has
     * no concept of a bare key-id/fingerprint search), then both
     * keys.openpgp.org and openpgp.circl.lu. openpgp.circl.lu is CIRCL's own
     * actively maintained Hockeypuck instance, not an abandoned SKS pool
     * node (confirmed by CIRCL directly, MISP/MISP#11345) - it stays as a
     * source, not a replacement. The actual reason a keyserver search alone
     * tends to surface only old keys isn't that any particular keyserver is
     * stale: it's that most modern publishers use WKD instead of uploading
     * to any keyserver at all, which is exactly why WKD is tried first and
     * foremost here, not instead of the keyservers.
     *
     * Each row is tagged with 'source' ('wkd', 'keys.openpgp.org' or
     * 'circl') so the UI can tell them apart - WKD is domain-operator-
     * published; keys.openpgp.org only serves email-matched results it has
     * verified ownership for; CIRCL's Hockeypuck accepts any upload like a
     * traditional keyserver, no verification at all.
     *
     * @param string $search
     * @return array
     * @throws Exception
     */
    public function searchGpgKey($search)
    {
        $results = array();

        if (strpos($search, '@') !== false) {
            try {
                $key = $this->wkdRaw($search);
                foreach ($this->keyInfoRows($key, 'wkd') as $row) {
                    $results[] = $row;
                }
            } catch (Exception $e) {
                // No WKD record published for this address - not an error,
                // just nothing to add from this source.
            }
        }

        $keyservers = array(
            'keys.openpgp.org' => 'https://keys.openpgp.org/pks/lookup?search=' . urlencode($search) . '&op=index&fingerprint=on&options=mr',
            'circl' => 'https://openpgp.circl.lu/pks/lookup?search=' . urlencode($search) . '&op=index&fingerprint=on&options=mr',
        );
        foreach ($keyservers as $source => $uri) {
            try {
                $response = $this->keyServerLookup($uri);
                foreach ($this->extractKeySearch($response->body) as $key) {
                    $key['source'] = $source;
                    $results[] = $key;
                }
            } catch (HttpSocketHttpException $e) {
                if ($e->getCode() !== 404) {
                    throw $e;
                }
            }
        }

        return $results;
    }

    /**
     * Non-importing preview of a raw key's identities, in the same row
     * shape extractKeySearch() produces (['fingerprint', 'key_id', 'date',
     * 'address']) plus 'source' - lets WKD's single full-key response join
     * the same result list as an HKP index search's rows.
     *
     * @param string $keyData
     * @param string $source
     * @return array
     * @throws Exception
     */
    private function keyInfoRows($keyData, $source)
    {
        if (!$this->gpg instanceof CryptGpgExtended) {
            throw new InvalidArgumentException("Valid CryptGpgExtended instance required.");
        }
        $rows = array();
        foreach ($this->gpg->keyInfo($keyData) as $key) {
            $primary = $key->getPrimaryKey();
            $addresses = array();
            foreach ($key->getUserIds() as $userId) {
                if ($userId->isRevoked()) {
                    continue;
                }
                $address = trim(sprintf('%s <%s>', $userId->getName(), $userId->getEmail()));
                if ($address !== '' && !in_array($address, $addresses, true)) {
                    $addresses[] = $address;
                }
            }
            $rows[] = array(
                'fingerprint' => $primary->getFingerprint(),
                'key_id' => substr($primary->getFingerprint(), -8),
                'date' => date('Y-m-d', $primary->getCreationDate()),
                'address' => implode("\n", $addresses),
                'source' => $source,
            );
        }
        return $rows;
    }

    /**
     * $email, when given, is tried against WKD first - a row searchGpgKey()
     * tagged 'source' => 'wkd' only ever exists there, never on
     * keys.openpgp.org (a WKD-only publisher has no reason to also upload
     * anywhere else), so re-fetching it by fingerprint alone from a
     * keyserver would fail even though the key search just found it.
     * validateGpgKey() imports as a side effect (same as it always has for
     * the keyserver path below) - exportPublicKey(..., true) turns that
     * import back into a proper "PGP PUBLIC KEY BLOCK" armor, which is what
     * the UserGpgkey textarea (and this method's keyserver path) already
     * hands back, unlike wkd()'s own generic-armor return value.
     *
     * @param string $fingerprint
     * @param string|null $email
     * @return string|null
     * @throws Exception
     */
    public function fetchGpgKey($fingerprint, $email = null)
    {
        if ($email !== null && $this->gpg) {
            try {
                $raw = $this->wkdRaw($email);
                $fetchedFingerprint = $this->validateGpgKey($raw);
                if (strtolower($fingerprint) === strtolower($fetchedFingerprint)) {
                    return $this->gpg->exportPublicKey($fetchedFingerprint, true);
                }
            } catch (Exception $e) {
                // No WKD record for this address, or it doesn't carry the
                // requested fingerprint - fall through to the keyserver.
            }
        }

        $keyservers = array(
            'https://keys.openpgp.org/pks/lookup?search=0x' . urlencode($fingerprint) . '&op=get&options=mr',
            'https://openpgp.circl.lu/pks/lookup?search=0x' . urlencode($fingerprint) . '&op=get&options=mr',
        );
        $key = null;
        foreach ($keyservers as $uri) {
            try {
                $key = $this->keyServerLookup($uri)->body;
                break;
            } catch (HttpSocketHttpException $e) {
                if ($e->getCode() !== 404) {
                    throw $e;
                }
                // Not on this keyserver - try the next one, if any.
            }
        }
        if ($key === null) {
            return null;
        }

        if ($this->gpg) {
            $fetchedFingerprint = $this->validateGpgKey($key);
            if (strtolower($fingerprint) !== strtolower($fetchedFingerprint)) {
                throw new Exception("Requested fingerprint do not match with fetched key fingerprint ($fingerprint != $fetchedFingerprint)");
            }
        }

        return $key;
    }

    /**
     * Validates PGP key
     * @param string $keyData
     * @param bool $usableOnly Also refuse a revoked or expired key
     * @return string Primary key fingerprint
     * @throws GpgKeyUnusableException
     * @throws Exception
     */
    public function validateGpgKey($keyData, $usableOnly = false)
    {
        if (!$this->gpg instanceof CryptGpgExtended) {
            throw new InvalidArgumentException("Valid CryptGpgExtended instance required.");
        }
        $fetchedKeyInfo = $this->gpg->keyInfo($keyData);
        if (count($fetchedKeyInfo) !== 1) {
            throw new Exception("Multiple keys found");
        }
        $primaryKey = $fetchedKeyInfo[0]->getPrimaryKey();
        if (empty($primaryKey)) {
            throw new Exception("No primary key found");
        }
        if ($usableOnly) {
            if ($primaryKey->isRevoked()) {
                throw new GpgKeyUnusableException('The key has been revoked.');
            }
            $expiration = $primaryKey->getExpirationDate();
            if ($expiration && $expiration <= time()) {
                throw new GpgKeyUnusableException('The key has expired.');
            }
        }
        $this->gpg->importKey($keyData);
        return $primaryKey->getFingerprint();
    }

    /**
     * Parses the machine readable index of a HKP key server (`op=index&options=mr`),
     * which is one `pub` line per key followed by one `uid` line per identity
     * that key carries.
     *
     * @param string $body
     * @return array Each key as ['fingerprint', 'key_id', 'date', 'address'],
     *               'address' holding every identity, one per line.
     */
    private function extractKeySearch($body)
    {
        $final = array();
        $temp = array();
        $now = time();
        $lines = explode("\n", $body);
        foreach ($lines as $line) {
            $parts = explode(":", $line);

            if ($parts[0] === 'pub') {
                if (!empty($temp)) {
                    $final[] = $temp;
                    $temp = array();
                }

                $flags = isset($parts[6]) ? $parts[6] : '';
                if (strpos($flags, 'r') !== false || strpos($flags, 'd') !== false || strpos($flags, 'e') !== false) {
                    continue; // skip if key is expired, revoked or disabled
                }

                $expiration = isset($parts[5]) ? $parts[5] : '';
                if ($expiration !== '' && (int)$expiration < $now) {
                    continue;
                }

                $temp = array(
                    'fingerprint' => $parts[1],
                    'key_id' => substr($parts[1], -8),
                    'date' => date('Y-m-d', (int)$parts[4]),
                    'address' => array(),
                );

            } else if ($parts[0] === 'uid' && !empty($temp)) {
                // A key usually carries several identities - keep them all, the
                // one the search matched is not necessarily the last one listed.
                $address = urldecode($parts[1]);
                if (!in_array($address, $temp['address'], true)) {
                    $temp['address'][] = $address;
                }
            }
        }

        if (!empty($temp)) {
            $final[] = $temp;
        }

        foreach ($final as &$key) {
            $key['address'] = implode("\n", $key['address']);
        }
        unset($key);

        return $final;
    }

    /**
     * @see https://tools.ietf.org/html/draft-koch-openpgp-webkey-service-10
     * @param string $email
     * @return string Enarmored - see wkdRaw() for the binary key bytes
     *                keyInfo() itself needs.
     * @throws Exception
     */
    public function wkd($email)
    {
        if (!$this->gpg instanceof CryptGpgExtended) {
            throw new InvalidArgumentException("Valid CryptGpgExtended instance required.");
        }
        return $this->gpg->enarmor($this->wkdRaw($email));
    }

    /**
     * The raw binary key bytes WKD serves, with neither enarmor() (produces
     * a generic "ARMORED FILE" block, not a "PGP PUBLIC KEY BLOCK" - gpg's
     * own --import-options show-only rejects it with
     * Crypt_GPG_NoDataException, confirmed importing a real WKD response)
     * nor any other wrapping applied. Callers that only display/forward the
     * key as text want wkd()'s enarmored string; callers that feed it to
     * gpg (keyInfo(), importKey()) want these raw bytes instead - both of
     * which already accept a bare binary key with no armor at all.
     *
     * @see https://tools.ietf.org/html/draft-koch-openpgp-webkey-service-10
     * @param string $email
     * @return string
     * @throws Exception
     */
    public function wkdRaw($email)
    {
        $parts = explode('@', $email);
        if (count($parts) !== 2) {
            throw new InvalidArgumentException("Invalid e-mail address provided.");
        }

        list($localPart, $domain) = $parts;
        $localPart = strtolower($localPart);
        $localPartHash = $this->zbase32(sha1($localPart, true));

        $advancedUrl = "https://openpgpkey.$domain/.well-known/openpgpkey/" . strtolower($domain) . "/hu/$localPartHash";
        try {
            $response = $this->keyServerLookup($advancedUrl);
            return $response->body();
        } catch (Exception $e) {
            // pass, continue to direct method
        }

        $directUrl = "https://$domain/.well-known/openpgpkey/hu/$localPartHash";
        try {
            $response = $this->keyServerLookup($directUrl);
        } catch (HttpSocketHttpException $e) {
            if ($e->getCode() === 404) {
                throw new NotFoundException("Key not found");
            }
            throw $e;
        }
        return $response->body();
    }

    /**
     * Converts data to zbase32 string.
     *
     * @see http://philzimmermann.com/docs/human-oriented-base-32-encoding.txt
     * @param string $data
     * @return string
     */
    private function zbase32($data)
    {
        $chars = 'ybndrfg8ejkmcpqxot1uwisza345h769'; // lower-case
        $res = '';
        $remainder = 0;
        $remainderSize = 0;

        for ($i = 0; $i < strlen($data); $i++) {
            $b = ord($data[$i]);
            $remainder = ($remainder << 8) | $b;
            $remainderSize += 8;
            while ($remainderSize > 4) {
                $remainderSize -= 5;
                $c = $remainder & (31 << $remainderSize);
                $c >>= $remainderSize;
                $res .= $chars[$c];
            }
        }
        if ($remainderSize > 0) {
            // remainderSize < 5:
            $remainder <<= (5 - $remainderSize);
            $c = $remainder & 31;
            $res .= $chars[$c];
        }
        return $res;
    }

    /**
     * @param string $uri
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     * @throws Exception
     */
    private function keyServerLookup($uri)
    {
        App::uses('SyncTool', 'Tools');
        $syncTool = new SyncTool();
        $HttpSocket = $syncTool->createHttpSocket(['compress' => true]);
        $response = $HttpSocket->get($uri);
        if (!$response->isOk()) {
            throw new HttpSocketHttpException($response, $uri);
        }
        return $response;
    }
}

class GpgKeyUnusableException extends Exception
{
}
