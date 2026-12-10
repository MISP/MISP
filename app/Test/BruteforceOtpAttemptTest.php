<?php

use PHPUnit\Framework\TestCase;

/**
 * Bruteforce::claimOtpAttempt() / clearOtpAttempts(): the second-factor budget
 * is per account, whatever address the attempts come from.
 *
 * Loads the real Bruteforce model under minimal stubs, one process per test.
 */
class BruteforceOtpAttemptTest extends TestCase
{
    private function model(array $settings = [])
    {
        eval('class App { public static function uses($c, $p = null) {} }');
        eval('class AppModel { public function __construct($id = false, $table = null, $ds = null) {} }');
        eval('class Configure {
            public static $values = [];
            public static function read($key = null) { return self::$values[$key] ?? null; }
            public static function check($key) { return array_key_exists($key, self::$values); }
        }');
        eval('class RedisTool {
            public static $instance;
            public static function init() { return self::$instance; }
        }');
        RedisTool::$instance = new class {
            public $values = [];
            public $ttls = [];
            public function incr($key)
            {
                $this->values[$key] = ($this->values[$key] ?? 0) + 1;
                return $this->values[$key];
            }
            public function ttl($key)
            {
                if (!isset($this->values[$key])) {
                    return -2;
                }
                return $this->ttls[$key] ?? -1;
            }
            public function expire($key, $seconds)
            {
                $this->ttls[$key] = $seconds;
                return true;
            }
            public function del($key)
            {
                unset($this->values[$key], $this->ttls[$key]);
                return 1;
            }
        };
        Configure::$values = $settings;
        require_once __DIR__ . '/../Model/Bruteforce.php';
        return new Bruteforce();
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testDefaultBudgetIsFiveThenRefused()
    {
        $bruteforce = $this->model();
        for ($i = 1; $i <= 5; $i++) {
            $this->assertTrue($bruteforce->claimOtpAttempt(7), "attempt $i");
        }
        $this->assertFalse($bruteforce->claimOtpAttempt(7));
        $this->assertFalse($bruteforce->claimOtpAttempt(7));
        $this->assertSame(300, RedisTool::$instance->ttls['misp:otp:attempts:7']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testSecureAuthSettingsApply()
    {
        $bruteforce = $this->model(['SecureAuth.amount' => 2, 'SecureAuth.expire' => 60]);
        $this->assertTrue($bruteforce->claimOtpAttempt(7));
        $this->assertTrue($bruteforce->claimOtpAttempt(7));
        $this->assertFalse($bruteforce->claimOtpAttempt(7));
        $this->assertSame(60, RedisTool::$instance->ttls['misp:otp:attempts:7']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testWindowIsNotExtendedByLaterAttempts()
    {
        $bruteforce = $this->model();
        $bruteforce->claimOtpAttempt(7);
        RedisTool::$instance->ttls['misp:otp:attempts:7'] = 12;
        $bruteforce->claimOtpAttempt(7);
        $this->assertSame(12, RedisTool::$instance->ttls['misp:otp:attempts:7']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testCounterWithoutExpiryGetsOne()
    {
        $bruteforce = $this->model();
        RedisTool::$instance->values['misp:otp:attempts:7'] = 3;
        $bruteforce->claimOtpAttempt(7);
        $this->assertSame(300, RedisTool::$instance->ttls['misp:otp:attempts:7']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testAccountsAreCountedSeparately()
    {
        $bruteforce = $this->model(['SecureAuth.amount' => 1]);
        $this->assertTrue($bruteforce->claimOtpAttempt(7));
        $this->assertFalse($bruteforce->claimOtpAttempt(7));
        $this->assertTrue($bruteforce->claimOtpAttempt(8));
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testClearRestoresTheBudget()
    {
        $bruteforce = $this->model(['SecureAuth.amount' => 1]);
        $bruteforce->claimOtpAttempt(7);
        $this->assertFalse($bruteforce->claimOtpAttempt(7));
        $bruteforce->clearOtpAttempts(7);
        $this->assertTrue($bruteforce->claimOtpAttempt(7));
    }
}
