<?php
/**
 * CryptographicKey::captureCryptographicKeyUpdate(): pushed keys are matched
 * to the stored ones by the fingerprint of the key they carry, so a stored
 * revocation survives a push that sends the same key re-encoded or under
 * another fingerprint string.
 *
 * Pure PHPUnit, no CakePHP bootstrap, no DB, no GnuPG (the app/Test convention).
 */

require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package)
        {
        }

        public static function import(...$args)
        {
        }
    }
}
if (!class_exists('AppModel', false)) {
    class AppModel
    {
    }
}
if (!function_exists('__')) {
    function __($singular, $args = null)
    {
        $arguments = func_get_args();
        return vsprintf($singular, array_slice($arguments, 1));
    }
}

require_once __DIR__ . '/../Model/CryptographicKey.php';

class CryptographicKeyCaptureTestLog
{
    public function createLogEntry(...$args)
    {
    }
}

/**
 * Stores rows in memory. A key's fingerprint is looked up from its data with
 * whitespace removed, as GnuPG reads an armored key; create() checks what the
 * model's validation would (a parseable key, raw key_data unique per parent).
 */
class CryptographicKeyCaptureTestModel extends CryptographicKey
{
    const FINGERPRINTS = [
        'KEYAAAA' => 'AAAA1111AAAA1111AAAA1111AAAA1111AAAA1111',
        'KEYBBBB' => 'BBBB2222BBBB2222BBBB2222BBBB2222BBBB2222',
        'KEYCCCC' => 'CCCC3333CCCC3333CCCC3333CCCC3333CCCC3333',
    ];

    public $id;
    public $rows = [];
    private $nextId = 1;

    public function __construct()
    {
    }

    public function extractKeyData($type, $data)
    {
        return self::FINGERPRINTS[preg_replace('/\s+/', '', (string)$data)] ?? false;
    }

    public function seed($keyData, $revoked)
    {
        $this->create();
        $this->save([
            'key_data' => $keyData,
            'revoked' => $revoked,
            'parent_type' => 'Event',
            'parent_id' => 1,
            'type' => 'pgp',
        ]);
        return $this->id;
    }

    public function find($type = 'first', $query = [])
    {
        $found = [];
        foreach ($this->rows as $row) {
            if ($row['parent_type'] === $query['conditions']['parent_type'] && $row['parent_id'] == $query['conditions']['parent_id']) {
                $found[] = ['CryptographicKey' => $row];
            }
        }
        return $found;
    }

    public function create($data = [], $filterKey = false)
    {
        $this->id = false;
    }

    public function save($data = null, $validate = true, $fieldList = [])
    {
        if (isset($data['id'])) {
            $this->rows[$data['id']] = array_merge($this->rows[$data['id']], $data);
            return ['CryptographicKey' => $this->rows[$data['id']]];
        }
        $fingerprint = $this->extractKeyData($data['type'], $data['key_data']);
        if (empty($fingerprint)) {
            return false;
        }
        foreach ($this->rows as $row) {
            if ($row['parent_id'] == $data['parent_id'] && $row['key_data'] === $data['key_data']) {
                return false;
            }
        }
        $this->id = $this->nextId++;
        $this->rows[$this->id] = $data + ['id' => $this->id, 'fingerprint' => $fingerprint];
        return ['CryptographicKey' => $this->rows[$this->id]];
    }

    public function deleteAll($conditions, $cascade = true, $callbacks = false)
    {
        foreach ($conditions['CryptographicKey.id'] as $id) {
            unset($this->rows[$id]);
        }
        return true;
    }

    public function loadLog()
    {
        return new CryptographicKeyCaptureTestLog();
    }
}

class CryptographicKeyCaptureTest extends TestCase
{
    const KEY_A = "KEY\nAAAA";
    const KEY_B = "KEY\nBBBB";
    const FP_A = 'AAAA1111AAAA1111AAAA1111AAAA1111AAAA1111';
    const FP_B = 'BBBB2222BBBB2222BBBB2222BBBB2222BBBB2222';

    /** @var CryptographicKeyCaptureTestModel */
    private $model;
    private $revokedId;
    private $activeId;

    protected function setUp(): void
    {
        $this->model = new CryptographicKeyCaptureTestModel();
        $this->revokedId = $this->model->seed(self::KEY_A, 1);
        $this->activeId = $this->model->seed(self::KEY_B, 0);
    }

    private function push(array $keys)
    {
        $this->model->captureCryptographicKeyUpdate(['id' => 1], $keys, 1, 'Event');
    }

    private function keyB()
    {
        return ['type' => 'pgp', 'key_data' => self::KEY_B, 'fingerprint' => self::FP_B, 'revoked' => 0];
    }

    private function assertRevokedKeyKept()
    {
        $this->assertArrayHasKey($this->revokedId, $this->model->rows, 'the revoked key was removed');
        $this->assertSame(1, (int)$this->model->rows[$this->revokedId]['revoked']);
        $this->assertCount(2, $this->model->rows, 'a key was stored again as a new row');
    }

    public function reencodedRevokedKeyProvider()
    {
        return [
            'whitespace added, other fingerprint' => [" KEY\n\nAAAA \n", 'DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF'],
            'whitespace added, fingerprint with spaces' => ["KEY \nAAAA", 'AAAA 1111 AAAA 1111 AAAA 1111 AAAA 1111 AAAA 1111'],
            'whitespace added, lowercase fingerprint' => ["KEY\r\nAAAA", strtolower(self::FP_A)],
            'same data, other fingerprint' => [self::KEY_A, 'DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF'],
        ];
    }

    /**
     * @dataProvider reencodedRevokedKeyProvider
     */
    public function testReencodedRevokedKeyStaysRevoked($keyData, $fingerprint)
    {
        $this->push([
            ['type' => 'pgp', 'key_data' => $keyData, 'fingerprint' => $fingerprint, 'revoked' => 0],
            $this->keyB(),
        ]);
        $this->assertRevokedKeyKept();
    }

    public function testMatchingEntryKeepsItsRevocation()
    {
        $this->push([
            ['type' => 'pgp', 'key_data' => self::KEY_A, 'fingerprint' => self::FP_A, 'revoked' => 0],
            $this->keyB(),
        ]);
        $this->assertRevokedKeyKept();
    }

    public function testPushedRevocationIsStored()
    {
        $this->push([
            ['type' => 'pgp', 'key_data' => self::KEY_A, 'fingerprint' => self::FP_A, 'revoked' => 1],
            ['type' => 'pgp', 'key_data' => " KEY BBBB", 'fingerprint' => 'other', 'revoked' => 1],
        ]);
        $this->assertSame(1, (int)$this->model->rows[$this->activeId]['revoked']);
        $this->assertCount(2, $this->model->rows);
    }

    public function testEntryWithoutFingerprintMatches()
    {
        $this->push([
            ['type' => 'pgp', 'key_data' => self::KEY_A],
            ['type' => 'pgp', 'key_data' => self::KEY_B],
        ]);
        $this->assertRevokedKeyKept();
    }

    public function testEntryWithoutKeyDataMatchesOnItsFingerprint()
    {
        $this->push([
            ['type' => 'pgp', 'fingerprint' => self::FP_A],
            ['type' => 'pgp', 'fingerprint' => self::FP_B],
        ]);
        $this->assertRevokedKeyKept();
    }

    public function testUnreadableKeyDataMatchesOnItsFingerprint()
    {
        $this->push([
            ['type' => 'pgp', 'key_data' => 'garbage', 'fingerprint' => self::FP_A],
            $this->keyB(),
        ]);
        $this->assertRevokedKeyKept();
    }

    public function testKeyMissingFromThePushIsRemoved()
    {
        $this->push([$this->keyB()]);
        $this->assertArrayNotHasKey($this->revokedId, $this->model->rows);
        $this->assertCount(1, $this->model->rows);
    }

    public function testNewKeyIsAddedWithItsOwnFingerprint()
    {
        $this->push([
            ['type' => 'pgp', 'key_data' => self::KEY_A, 'fingerprint' => self::FP_A],
            $this->keyB(),
            ['type' => 'pgp', 'key_data' => "KEY\nCCCC", 'fingerprint' => self::FP_A, 'revoked' => 0],
        ]);
        $this->assertCount(3, $this->model->rows);
        $added = end($this->model->rows);
        $this->assertSame('CCCC3333CCCC3333CCCC3333CCCC3333CCCC3333', $added['fingerprint']);
        $this->assertSame(0, (int)$added['revoked']);
        $this->assertSame(1, (int)$this->model->rows[$this->revokedId]['revoked']);
    }
}
