<?php
/**
 * Protected event signatures are refused when GnuPG reports an expired
 * signature, an expired key or a revoked key, and such keys cannot be added.
 *
 * Pure PHPUnit, no CakePHP bootstrap and no database. Key material is made
 * with the gpg CLI in a throw-away homedir, with faked system times; the
 * model verifies against a second, initially empty homedir.
 */

require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package)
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
    function __($string)
    {
        $args = func_get_args();
        $format = array_shift($args);
        return empty($args) ? $format : vsprintf($format, $args);
    }
}

if (!class_exists('JsonTool', false)) {
    require_once __DIR__ . '/../Lib/Tools/JsonTool.php';
}
require_once __DIR__ . '/../Lib/Tools/CryptGpgExtended.php';
require_once __DIR__ . '/../Lib/Tools/GpgTool.php';
require_once __DIR__ . '/../Model/CryptographicKey.php';

class ProtectedEventKeyLifecycleLog
{
    public $messages = [];

    public function createLogEntry($user, $action, $model, $id, $title)
    {
        $this->messages[] = $title;
    }
}

/**
 * GnuPG runs on the test homedir. save() stands in for Model::save(): it runs
 * the key_data rule and fails with its message, as validation would.
 */
class ProtectedEventKeyLifecycleModel extends CryptographicKey
{
    public static $homedir;
    public static $binary;
    public $data = [];
    public $validationErrors = [];
    public $id = false;
    public $rows = [];
    public $fakeLog;
    private $testGpg;

    public function __construct()
    {
        $this->fakeLog = new ProtectedEventKeyLifecycleLog();
    }

    public function loadLog()
    {
        return $this->fakeLog;
    }

    public function log($message, $type = LOG_ERR, $scope = null)
    {
        return true;
    }

    public function getGpg()
    {
        if (!$this->testGpg) {
            $this->testGpg = new CryptGpgExtended([
                'homedir' => self::$homedir,
                'binary' => self::$binary,
            ]);
        }
        return $this->testGpg;
    }

    public function find($type = 'first', $query = [])
    {
        return [];
    }

    public function create($data = [], $filterKey = false)
    {
        $this->id = false;
        $this->data = [];
        $this->validationErrors = [];
    }

    public function save($data = null, $validate = true, $fieldList = [])
    {
        $this->data = ['CryptographicKey' => $data];
        $valid = $this->validateKey(['key_data' => $data['key_data']]);
        if ($valid !== true) {
            $this->validationErrors['key_data'][] = $valid;
            return false;
        }
        $this->id = count($this->rows) + 1;
        $data['fingerprint'] = $this->extractKeyData('pgp', $data['key_data']);
        $this->rows[$this->id] = $data;
        return ['CryptographicKey' => $data];
    }

    public function deleteAll($conditions, $cascade = true, $callbacks = false)
    {
        return true;
    }
}

class ProtectedEventKeyLifecycleTest extends TestCase
{
    // no whitespace, so it is also the data MISP signs and verifies
    const BODY = '{"Event":{"uuid":"5f0b2d38-6c1c-4a39-a5de-0d2f0a1b2c3d",'
        . '"info":"Protected","protected":true}}';

    private static $binary;
    private static $signerHome;
    private $verifierHome;
    /** @var array[] name => key */
    private static $keys = [];
    /** @var string[] name => base64 detached signature of BODY */
    private static $signatures = [];

    /** @var ProtectedEventKeyLifecycleModel */
    private $model;

    public static function setUpBeforeClass(): void
    {
        $binary = trim((string)shell_exec('command -v gpg 2>/dev/null'));
        if ($binary === '') {
            self::markTestSkipped('gpg is not available.');
        }
        self::$binary = $binary;
        self::$signerHome = self::tempHome();
        ProtectedEventKeyLifecycleModel::$binary = $binary;

        $now = time();
        $past = $now - 10 * 86400;
        // good: never expires; expired, extended: expired five days ago
        self::generate('good', $past, 'never');
        self::generate('expired', $past, '5d');
        self::generate('extended', $past, '5d');
        self::generate('revoked', $past, 'never');

        self::$signatures['good'] = self::sign('good');
        self::$signatures['expsig'] = self::sign(
            'good',
            '--faked-system-time ' . ($now - 2 * 86400)
            . ' --default-sig-expire 1d'
        );
        // made while the key was valid, three days before it expired
        $beforeExpiry = '--faked-system-time ' . ($now - 8 * 86400);
        self::$signatures['expired'] = self::sign('expired', $beforeExpiry);
        self::$signatures['extended'] = self::sign('extended', $beforeExpiry);
        self::$signatures['revoked'] = self::sign('revoked');

        $fpr = self::$keys['revoked']['fingerprint'];
        $certificate = preg_replace(
            '/^:/m',
            '',
            file_get_contents(
                self::$signerHome . "/openpgp-revocs.d/$fpr.rev"
            )
        );
        $certificateFile = self::$signerHome . '/revocation.asc';
        file_put_contents($certificateFile, $certificate);
        self::gpg('--import ' . escapeshellarg($certificateFile));
        self::$keys['revoked']['public'] = self::export('revoked');

        $fpr = self::$keys['extended']['fingerprint'];
        self::gpg('--quick-set-expire ' . escapeshellarg($fpr) . ' 1y');
        self::$keys['extended']['renewed'] = self::export('extended');
    }

    public static function tearDownAfterClass(): void
    {
        self::removeHome(self::$signerHome);
    }

    /**
     * Each test verifies against its own keyring, holding no keys. It has a
     * trustdb, as an instance's does: without one, GnuPG cannot list an
     * expired key with the options Crypt_GPG passes.
     */
    protected function setUp(): void
    {
        $this->verifierHome = self::tempHome();
        shell_exec(
            escapeshellarg(self::$binary) . ' --homedir '
            . escapeshellarg($this->verifierHome)
            . ' --batch --list-keys 2>&1'
        );
        ProtectedEventKeyLifecycleModel::$homedir = $this->verifierHome;
        $this->model = new ProtectedEventKeyLifecycleModel();
    }

    protected function tearDown(): void
    {
        self::removeHome($this->verifierHome);
    }

    private static function tempHome()
    {
        $dir = sys_get_temp_dir() . '/misp-lifecycle-'
            . bin2hex(random_bytes(4));
        mkdir($dir, 0700);
        return $dir;
    }

    private static function removeHome($dir)
    {
        if ($dir && is_dir($dir)) {
            shell_exec(
                'gpgconf --homedir ' . escapeshellarg($dir)
                . ' --kill all 2>/dev/null'
            );
            shell_exec('rm -rf ' . escapeshellarg($dir));
        }
    }

    private static function gpg($args)
    {
        $command = escapeshellarg(self::$binary)
            . ' --homedir ' . escapeshellarg(self::$signerHome)
            . ' --batch --pinentry-mode loopback --passphrase "" '
            . $args . ' 2>&1';
        exec($command, $output, $code);
        if ($code !== 0) {
            self::fail("gpg $args failed: " . implode("\n", $output));
        }
        return implode("\n", $output);
    }

    private static function export($name)
    {
        return self::gpg(
            '--armor --export ' . escapeshellarg(self::$keys[$name]['email'])
        );
    }

    private static function generate($name, $created, $expire)
    {
        $email = "$name@example.test";
        self::gpg(
            "--faked-system-time $created --quick-gen-key "
            . escapeshellarg($email) . " ed25519 sign $expire"
        );
        $colons = self::gpg(
            '--with-colons --fingerprint ' . escapeshellarg($email)
        );
        preg_match('/^fpr:+([0-9A-F]{40}):/m', $colons, $match);
        self::$keys[$name] = ['email' => $email, 'fingerprint' => $match[1]];
        self::$keys[$name]['public'] = self::export($name);
    }

    /** Detached signature over BODY as MISP signs it, base64 encoded. */
    private static function sign($name, $options = '')
    {
        $in = self::$signerHome . '/body';
        $out = $in . '.sig';
        file_put_contents($in, self::BODY);
        @unlink($out);
        self::gpg(
            "$options -u " . escapeshellarg(self::$keys[$name]['fingerprint'])
            . ' --detach-sign -o ' . escapeshellarg($out)
            . ' ' . escapeshellarg($in)
        );
        return base64_encode(file_get_contents($out));
    }

    private function verify($signature, $keyData)
    {
        $gpg = $this->model->getGpg();
        $gpg->importKey($keyData);
        return $gpg->verify(self::BODY, base64_decode($signature));
    }

    private function validateEvent($signature, $keyData)
    {
        $event = ['Event' => [
            'uuid' => '5f0b2d38-6c1c-4a39-a5de-0d2f0a1b2c3d',
            'CryptographicKey' => [
                ['key_data' => $keyData, 'revoked' => 0],
            ],
        ]];
        return $this->model->validateProtectedEvent(
            self::BODY,
            ['id' => 1],
            $signature,
            $event
        );
    }

    public function refusedProvider()
    {
        return [
            'expired signature' => [
                'expsig', 'good', 'EXPSIG', 'Expired signature',
            ],
            'expired key, signed before it expired' => [
                'expired', 'expired', 'EXPKEYSIG', 'Expired key',
            ],
            'revoked key' => [
                'revoked', 'revoked', 'REVKEYSIG', 'Revoked key',
            ],
        ];
    }

    public function testGoodSignatureIsAccepted()
    {
        $good = self::$keys['good'];
        $verified = $this->verify(self::$signatures['good'], $good['public']);
        $this->assertTrue($verified[0]->isValid());
        $this->assertSame(
            ['GOODSIG'],
            $this->model->getGpg()->getLastSignatureStatuses()
        );
        $this->assertSame(
            $good['fingerprint'],
            $this->validateEvent(self::$signatures['good'], $good['public'])
        );
        $this->assertSame(
            $good['fingerprint'],
            $this->model->validateString(self::BODY, self::$signatures['good'])
        );
    }

    /**
     * @dataProvider refusedProvider
     */
    public function testSignatureIsRefused($name, $key, $status, $reason)
    {
        $keyData = self::$keys[$key]['public'];
        $signature = self::$signatures[$name];
        $verified = $this->verify($signature, $keyData);
        $this->assertCount(1, $verified);
        $this->assertFalse($verified[0]->isValid());
        $this->assertSame(
            [$status],
            $this->model->getGpg()->getLastSignatureStatuses()
        );

        $this->assertFalse($this->validateEvent($signature, $keyData));
        $this->assertSame(
            ["Could not validate the signature: $reason."],
            $this->model->fakeLog->messages
        );

        $this->assertFalse(
            $this->model->validateString(self::BODY, $signature)
        );
        $this->assertSame(
            "Could not validate the signature: $reason.",
            end($this->model->fakeLog->messages)
        );
    }

    public function testExtendedKeyIsAcceptedAgain()
    {
        $key = self::$keys['extended'];
        $signature = self::$signatures['extended'];
        $this->assertFalse($this->validateEvent($signature, $key['public']));
        $this->assertSame(
            $key['fingerprint'],
            $this->validateEvent($signature, $key['renewed'])
        );
    }

    public function testRevokedOrExpiredKeyCannotBeAdded()
    {
        $check = function ($key, $version = 'public') {
            return $this->model->validateKey(
                ['key_data' => self::$keys[$key][$version]]
            );
        };
        $this->model->data = ['CryptographicKey' => [
            'type' => 'pgp',
            'revoked' => 0,
        ]];
        $this->assertSame('The key has expired.', $check('expired'));
        $this->assertSame('The key has been revoked.', $check('revoked'));
        $this->assertTrue($check('good'));
        $this->assertTrue($check('extended', 'renewed'));

        // stored as revoked, it is never trusted: keep the revocation
        $this->model->data['CryptographicKey']['revoked'] = 1;
        $this->assertTrue($check('expired'));
    }

    public function testCaptureSkipsAnExpiredKeyAndKeepsTheOthers()
    {
        $this->model->captureCryptographicKeyUpdate(['id' => 1], [
            ['type' => 'pgp', 'key_data' => self::$keys['expired']['public']],
            ['type' => 'pgp', 'key_data' => self::$keys['good']['public']],
        ], 1, 'Event');
        $this->assertSame(
            [self::$keys['good']['fingerprint']],
            array_column($this->model->rows, 'fingerprint')
        );
        $this->assertContains(
            'Skipped key ' . self::$keys['expired']['fingerprint']
            . ' for Event #1.',
            $this->model->fakeLog->messages
        );
    }
}
