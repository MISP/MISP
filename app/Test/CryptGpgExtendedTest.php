<?php
require_once __DIR__ . '/../Lib/Tools/GpgTool.php';
require_once __DIR__ . '/../Lib/Tools/TmpFileTool.php';
require_once __DIR__ . '/../Lib/Tools/CryptGpgExtended.php';

use PHPUnit\Framework\TestCase;

class GpgToolTest extends TestCase
{
    public function testInit(): void
    {
        $gpg = $this->init();
        $this->assertInstanceOf('CryptGpgExtended', $gpg);
        $this->assertIsString($gpg->getVersion());
    }

    public function testSignAndVerify()
    {
        $gpg = $this->init();
        include __DIR__ . '/../Config/config.php';
        try {
            $gpg->addSignKey($config['GnuPG']['email'], $config['GnuPG']['password']);
            $gpg->sign('probe', Crypt_GPG::SIGN_MODE_DETACHED, Crypt_GPG::ARMOR_BINARY);
        } catch (Exception $e) {
            if (getenv('CI')) {
                throw $e;
            }
            $this->markTestSkipped('GPG cannot sign on this instance: ' . $e->getMessage());
        }

        $testString = 'ahojSvete';

        $signature = $gpg->sign($testString, Crypt_GPG::SIGN_MODE_DETACHED, Crypt_GPG::ARMOR_BINARY);
        $this->assertIsString($signature);

        $verified = $gpg->verify($testString, $signature);
        $this->assertIsArray($verified);
        $this->assertCount(1, $verified);
        $this->assertTrue($verified[0]->isValid());

        $signature = $gpg->sign($testString, Crypt_GPG::SIGN_MODE_DETACHED, Crypt_GPG::ARMOR_ASCII);
        $this->assertIsString($signature);

        $verified = $gpg->verify($testString, $signature);
        $this->assertIsArray($verified);
        $this->assertCount(1, $verified);
        $this->assertTrue($verified[0]->isValid());

        // Tmp file
        $tmpFile = new TmpFileTool();
        $tmpFile->write($testString);
        $signature = $gpg->signFile($tmpFile, null, Crypt_GPG::SIGN_MODE_DETACHED, Crypt_GPG::ARMOR_BINARY);
        $this->assertIsString($signature);

        $verified = $gpg->verify($testString, $signature);
        $this->assertIsArray($verified);
        $this->assertCount(1, $verified);
        $this->assertTrue($verified[0]->isValid());
    }

    private function init(): CryptGpgExtended
    {
        require_once 'Crypt/GPG.php';

        // A missing or unconfigured GPG setup is an absent precondition, not a
        // broken suite: skip rather than error, so running the documented
        // `phpunit app/Test/` on a fresh checkout reports honestly.
        $configFile = __DIR__ . '/../Config/config.php';
        if (!is_file($configFile)) {
            $this->markTestSkipped('app/Config/config.php is absent; GPG tests need a configured instance.');
        }
        include $configFile;

        $homedir = $config['GnuPG']['homedir'] ?? '';
        if ($homedir === '' || !is_dir($homedir)) {
            $this->markTestSkipped('GnuPG.homedir is not configured; skipping GPG-backed tests.');
        }
        $binary = $config['GnuPG']['binary'] ?? '/usr/bin/gpg';
        if (!is_file($binary)) {
            $this->markTestSkipped(sprintf('gpg binary not found at %s; skipping GPG-backed tests.', $binary));
        }

        $options = [
            'homedir' => $homedir,
            'gpgconf' => $config['GnuPG']['gpgconf'] ?? null,
            'binary' => $binary,
        ];
        return new CryptGpgExtended($options);
    }
}
