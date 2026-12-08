<?php
require_once __DIR__ . '/AttributeAsyncLookupStubs.php';

use PHPUnit\Framework\TestCase;

class AttributeAsyncLookupTest extends TestCase
{
    const OWNER = ['id' => 2, 'org_id' => 7, 'email' => 'a@example.org',
        'authkey' => 'secret-key', 'Role' => ['perm_site_admin' => false]];
    const OTHER = ['id' => 3, 'org_id' => 8, 'Role' => ['perm_site_admin' => false]];
    const LIMITS = ['max_values' => 5000, 'max_bytes' => 1 << 20,
        'max_active_jobs' => 3, 'ttl' => 3600, 'chunk_size' => 100];

    private $attribute;
    private $redis;
    private $time = 1000.0;
    private $enqueued = [];
    private $logged = [];

    protected function setUp(): void
    {
        $this->attribute = new AsyncLookupTestAttribute();
        $this->redis = new AsyncLookupTestRedis();
    }

    private function tool(?callable $loader = null, array $limits = []): AttributeAsyncLookupTool
    {
        $loader = $loader ?? function ($id) {
            return [self::OWNER['id'] => self::OWNER, self::OTHER['id'] => self::OTHER][$id] ?? null;
        };
        $tool = new AttributeAsyncLookupTool($this->attribute, $this->redis, $loader,
            function ($jobId) {
                $this->enqueued[] = $jobId;
            }, $limits + self::LIMITS);
        $tool->clock = function () {
            return $this->time;
        };
        $tool->logger = function ($jobId, $message) {
            $this->logged[] = $message;
        };
        return $tool;
    }

    private function submit(array $values, ?array $types = null, array $user = self::OWNER, ?AttributeAsyncLookupTool $tool = null): string
    {
        $scope = AsyncLookupValueTool::scopeTypes(AsyncLookupTestAttribute::types(), $types);
        return ($tool ?? $this->tool())->submit($values, $scope, $types !== null, $user)['id'];
    }

    /** All result lines of a job, the end marker last. */
    private function lines(string $jobId, array $user = self::OWNER): array
    {
        $page = $this->tool()->results($jobId, $user, 0, 50000);
        return array_map(function ($line) {
            return json_decode($line, true);
        }, $page['lines']);
    }

    private function lookup(array $values, ?array $types = null): array
    {
        $jobId = $this->submit($values, $types);
        $this->tool()->run($jobId);
        $lines = $this->lines($jobId);
        array_pop($lines);
        return $lines;
    }

    private static function matched(array $line): array
    {
        return array_map(function ($match) {
            return $match['attribute_uuid'];
        }, $line['matches'] ?? []);
    }

    public function testSubmitStoresOneEntryPerPositionWithTtlAndOnlyTheAclContext(): void
    {
        $result = $this->tool()->submit(['a', 'b', 'a', 42, ''], ['domain'], true, self::OWNER);
        $jobId = $result['id'];
        $this->assertRegExp('/^[0-9a-f]{32}$/', $jobId);
        $this->assertSame('queued', $result['status']);
        $this->assertSame([$jobId], $this->enqueued);
        $in = array_map('json_decode', $this->redis->lists["misp:async_lookup:{{$jobId}}:in"]);
        $this->assertEquals([
            (object)['i' => 0, 'v' => 'a'], (object)['i' => 1, 'v' => 'b'],
            (object)['i' => 2, 'd' => 0], (object)['i' => 3, 'r' => 'non_string'],
            (object)['i' => 4, 'r' => 'empty', 'v' => ''],
        ], $in);
        $meta = $this->redis->hashes["misp:async_lookup:{{$jobId}}:meta"];
        $this->assertSame(['2', '7', '0', 'domain', '5'],
            [$meta['owner'], $meta['org_id'], $meta['site_admin'], $meta['types'], $meta['total']]);
        $this->assertStringNotContainsString('secret', json_encode($this->redis->hashes));
        $this->assertStringNotContainsString('example.org', json_encode($this->redis->hashes));
        $this->assertSame(['at', 4600], $this->redis->expiry["misp:async_lookup:{{$jobId}}:in"]);
        $this->assertSame(['at', 4600 + 86400], $this->redis->expiry["misp:async_lookup:{{$jobId}}:meta"]);
        $this->assertSame([], $this->attribute->db->queries, 'Submitting never queries SQL.');
    }

    /** @dataProvider invalidValues */
    public function testInvalidValuesGetAReasonAndNeverReachSql($value, string $reason, bool $echoed): void
    {
        [$line] = $this->lookup([$value]);
        $this->assertSame('invalid', $line['status']);
        $this->assertSame($reason, $line['reason']);
        $this->assertSame($echoed, array_key_exists('value', $line));
        $this->assertSame([], $this->attribute->db->queries);
    }

    public function invalidValues(): array
    {
        return [
            'number' => [42, 'non_string', false],
            'null' => [null, 'non_string', false],
            'boolean' => [true, 'non_string', false],
            'object' => [['a' => 1], 'non_string', false],
            'empty' => ['', 'empty', true],
            'blank' => ["  \t ", 'empty', true],
            'too long' => [str_repeat('a', 4097), 'too_long', false],
            'not UTF-8' => ["\xff\xfe", 'invalid_utf8', false],
            'NUL' => ["a\0b", 'control_characters', true],
            'newline' => ["a\nb", 'control_characters', true],
            'bad IPv4' => ['999.1.1.1', 'malformed_ip', true],
            'bad IPv4 in CIDR' => ['10.0.0.300/8', 'malformed_ip', true],
            'IPv4 prefix too long' => ['10.0.0.0/33', 'malformed_cidr', true],
            'IPv6 prefix too long' => ['2001:db8::/129', 'malformed_cidr', true],
            'prefix not a number' => ['10.0.0.0/x', 'malformed_cidr', true],
            'prefix with a leading zero' => ['10.0.0.1/032', 'malformed_cidr', true],
        ];
    }

    public function testEveryPositionGetsExactlyOneLineInOrder(): void
    {
        $this->attribute->add(1, 'domain', 'evil.com');
        $values = ['evil.com', 'miss.example', 'evil.com', 7, '', 'evil.com'];
        $lines = $this->lookup($values);
        $this->assertSame([0, 1, 2, 3, 4, 5], array_column($lines, 'index'));
        $this->assertSame(['match', 'no_match', 'duplicate', 'invalid', 'invalid', 'duplicate'],
            array_column($lines, 'status'));
        $this->assertSame([0, 0], [$lines[2]['of'], $lines[5]['of']]);
        $this->assertSame([
            'via' => 'exact', 'attribute_uuid' => 'uuid-1', 'type' => 'domain',
            'category' => 'Network activity', 'to_ids' => true, 'event_id' => '101',
            'event_uuid' => 'event-101',
        ], $lines[0]['matches'][0]);
    }

    /** @dataProvider typeFamilies */
    public function testMatchesEveryTypeFamilyInItsStoredSpelling(string $input, string $type, string $value1, string $value2 = ''): void
    {
        $this->attribute->add(1, $type, $value1, $value2);
        $this->attribute->add(2, 'text', $value1, $value2);
        [$line] = $this->lookup([$input]);
        $this->assertSame('match', $line['status'], "$input should match $type");
        $this->assertSame(['uuid-1'], self::matched($line), 'Free text is never matched.');
    }

    public function typeFamilies(): array
    {
        $md5 = 'd41d8cd98f00b204e9800998ecf8427e';
        return [
            'md5, any case' => [strtoupper($md5), 'md5', $md5],
            'sha256' => [str_repeat('ab', 32), 'sha256', str_repeat('ab', 32)],
            'ssdeep' => ['3:a:b', 'ssdeep', '3:a:b'],
            'filename|md5 by filename' => ['a.exe', 'filename|md5', 'a.exe', $md5],
            'filename|md5 by hash' => [$md5, 'filename|md5', 'a.exe', $md5],
            'filename|md5 whole' => ["a.exe|$md5", 'filename|md5', 'a.exe', $md5],
            'domain|ip by IP' => ['192.0.2.1', 'domain|ip', 'evil.com', '192.0.2.1'],
            'domain|ip whole, defanged' => ['Evil[.]com|192.0.2.1', 'domain|ip', 'evil.com', '192.0.2.1'],
            'ip-dst|port by IP' => ['192.0.2.1', 'ip-dst|port', '192.0.2.1', '443'],
            'ip-src|port with colon' => ['192.0.2.1:443', 'ip-src|port', '192.0.2.1', '443'],
            'hostname|port' => ['WWW.evil.com:8080', 'hostname|port', 'www.evil.com', '8080'],
            'regkey|value by key' => ['HKLM\\Run', 'regkey|value', 'HKLM\\Run', 'evil.exe'],
            'regkey|value whole' => ['HKLM\\Run|evil.exe', 'regkey|value', 'HKLM\\Run', 'evil.exe'],
            'url defanged' => ['hxxp://evil[.]com/x', 'url', 'http://evil.com/x'],
            'link' => ['https://evil.com/', 'link', 'https://evil.com/'],
            'uri' => ['/admin.php', 'uri', '/admin.php'],
            'email defanged' => ['bad[@]evil[.]com', 'email-src', 'bad@evil.com'],
            'email-dst' => ['Bad@Evil.com', 'email-dst', 'bad@evil.com'],
            'mac-address' => ['AA-BB-CC-DD-EE-FF', 'mac-address', 'aa:bb:cc:dd:ee:ff'],
            'vulnerability' => ['cve-2021-44228', 'vulnerability', 'CVE-2021-44228'],
            'btc' => ['1BoatSLRHtKNngkdXEeobR76b53LETtpyT', 'btc', '1BoatSLRHtKNngkdXEeobR76b53LETtpyT'],
            'AS prefix' => ['AS64496', 'AS', '64496'],
            'asdot' => ['1.10', 'AS', '65546'],
            'IPv6 canonical form' => ['2001:DB8:0:0::1', 'ip-dst', '2001:db8::1'],
            'domain, trailing dot' => ['EVIL.com.', 'domain', 'evil.com'],
            'hostname' => ['WWW.evil.com', 'hostname', 'www.evil.com'],
            'x509 with colons' => ['AB:CD:EF:01', 'x509-fingerprint-md5', 'abcdef01'],
            'phone' => ['0032 (0)2 123', 'phone-number', '+322123'],
            'cc-number' => ['4111 1111-1111', 'cc-number', '411111111111'],
            'iban' => ['be71 0961 2345', 'iban', 'BE7109612345'],
            'mutex' => ['Global\\x', 'mutex', 'Global\\x'],
            'user-agent' => ['Mozilla/5.0 (x)', 'user-agent', 'Mozilla/5.0 (x)'],
            'port' => ['4444', 'port', '4444'],
            'uuid' => ['8C1A2B3C-0000-4000-8000-000000000000', 'uuid', '8c1a2b3c-0000-4000-8000-000000000000'],
            '4-byte character' => ["a\u{1F600}", 'filename', 'a?'],
        ];
    }

    public function testStructuralRulesOnlyApplyToInputsOfThatShape(): void
    {
        $this->attribute->add(1, 'bic', 'EVILCOM');
        $this->attribute->add(2, 'boolean', '1');
        $this->attribute->add(3, 'cc-number', '123');
        [$a, $b] = $this->lookup(['evil.com', 'abc123']);
        $this->assertSame(['no_match', 'no_match'], [$a['status'], $b['status']]);
    }

    public function testFamilyFormsOnlyMatchTheirFamily(): void
    {
        $this->attribute->add(1, 'AS', '64496');
        $this->attribute->add(2, 'port', '64496');
        [$line] = $this->lookup(['AS64496']);
        $this->assertSame(['uuid-1'], self::matched($line), 'The stripped AS form is not a port.');
    }

    public function testPortHalvesAreNotMatchedAlone(): void
    {
        $this->attribute->add(1, 'ip-dst|port', '192.0.2.1', '443');
        $this->attribute->add(2, 'filename|md5', 'x', '443');
        [$line] = $this->lookup(['443']);
        $this->assertSame(['uuid-2'], self::matched($line));
    }

    public function testCidrContainmentForIpv4AndIpv6WithHostBits(): void
    {
        $this->attribute->add(1, 'ip-dst', '10.1.2.3/8');
        $this->attribute->add(2, 'ip-src', '2001:db8::/32');
        $this->attribute->add(3, 'domain|ip', 'evil.com', '192.0.2.0/24');
        $this->attribute->add(4, 'ip-src|port', '10.0.0.0/16', '80');
        $this->attribute->add(5, 'ip-dst', '11.0.0.0/8');
        [$v4, $v6, $other, $none] = $this->lookup(['10.0.9.9', '2001:DB8:1::5', '192.0.2.200', '172.16.0.1']);
        $this->assertSame(['uuid-1', 'uuid-4'], self::matched($v4));
        $this->assertSame(['10.1.2.3/8', '10.0.0.0/16'], $v4['ip_ranges']);
        $this->assertSame('ip_range', $v4['matches'][0]['via']);
        $this->assertSame('10.1.2.3/8', $v4['matches'][0]['stored']);
        $this->assertSame(['uuid-2'], self::matched($v6));
        $this->assertSame(['uuid-3'], self::matched($other));
        $this->assertSame('no_match', $none['status']);
    }

    public function testParentDomainsOfDomainsAndUrlHosts(): void
    {
        $this->attribute->add(1, 'domain', 'evil.com');
        $this->attribute->add(2, 'domain|ip', 'b.evil.com', '192.0.2.1');
        $this->attribute->add(3, 'hostname', 'evil.com');
        $this->attribute->add(4, 'domain', 'notevil.com');
        [$sub, $url, $self] = $this->lookup(['a.B.evil.com', 'hxxps://a.b.evil[.]com/x?q', 'evil.com']);
        $this->assertSame(['uuid-1', 'uuid-2'], self::matched($sub));
        $this->assertEqualsCanonicalizing(['b.evil.com', 'evil.com'], $sub['domains']);
        $this->assertSame('domain', $sub['matches'][0]['via']);
        $this->assertSame(['uuid-1', 'uuid-2'], self::matched($url));
        $this->assertSame(['uuid-1', 'uuid-3'], self::matched($self));
        $this->assertSame(['exact', 'exact'], array_column($self['matches'], 'via'));
    }

    public function testInternationalisedDomainsUsePunycode(): void
    {
        if (!function_exists('idn_to_ascii')) {
            $this->markTestSkipped('intl is not installed.');
        }
        $this->attribute->add(1, 'domain', 'xn--bcher-kva.example');
        [$line] = $this->lookup(['www.bücher.example']);
        $this->assertSame(['uuid-1'], self::matched($line));
    }

    public function testTypesFilterRestrictsEveryQuery(): void
    {
        $this->attribute->add(1, 'domain', 'evil.com');
        $this->attribute->add(2, 'hostname', 'evil.com');
        $this->attribute->add(3, 'ip-dst', '10.0.0.0/8');
        [$line, $ip] = $this->lookup(['evil.com', '10.1.1.1'], ['hostname']);
        $this->assertSame(['uuid-2'], self::matched($line));
        $this->assertSame('no_match', $ip['status']);
        foreach ($this->attribute->db->queries as $sql) {
            $this->assertStringNotContainsString("'domain'", $sql);
            $this->assertStringNotContainsString('LIKE', $sql, 'No CIDR scan out of scope.');
        }
    }

    /** @dataProvider badTypes */
    public function testTypesFilterIsValidated($types, string $message): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($message);
        AsyncLookupValueTool::scopeTypes(AsyncLookupTestAttribute::types(), $types);
    }

    public function badTypes(): array
    {
        return [
            'unknown' => [['domain', 'nope'], 'Unknown attribute type'],
            'binary' => [['malware-sample'], 'cannot be looked up'],
            'attachment' => [['attachment'], 'cannot be looked up'],
            'free text' => [['yara'], 'cannot be looked up'],
            'empty' => [[], 'non-empty list'],
            'not a list' => [['a' => 'domain'], 'non-empty list'],
            'not strings' => [[1], 'Unknown attribute type'],
        ];
    }

    public function testExcludedTypesAreNeverQueried(): void
    {
        $this->attribute->add(1, 'malware-sample', 'a.exe', 'd41d8cd98f00b204e9800998ecf8427e');
        $this->attribute->add(2, 'attachment', 'a.exe');
        $this->attribute->add(3, 'comment', 'a.exe');
        [$line] = $this->lookup(['a.exe']);
        $this->assertSame('no_match', $line['status']);
        foreach (AsyncLookupValueTool::EXCLUDED_TYPES as $type) {
            $this->assertStringNotContainsString("'$type'", implode("\n", $this->attribute->db->queries));
        }
    }

    public function testVisibilityIsTheOwnersAndScopesEveryQueryIncludingTheCidrScan(): void
    {
        $this->attribute->add(1, 'domain', 'evil.com', '', ['orgs' => [7]]);
        $this->attribute->add(2, 'domain', 'evil.com', '', ['orgs' => [8]]);
        $this->attribute->add(3, 'ip-dst', '10.0.0.0/8', '', ['orgs' => [8]]);
        $this->attribute->add(4, 'domain', 'evil.com', '', ['deleted' => 1]);
        $lines = $this->lookup(['evil.com', 'x.evil.com', '10.1.1.1']);
        $this->assertSame([['uuid-1'], ['uuid-1'], []], array_map([self::class, 'matched'], $lines));
        $this->assertSame('no_match', $lines[2]['status']);
        $this->assertStringNotContainsString('uuid-2', json_encode($lines));
        $this->assertNotEmpty(array_filter($this->attribute->db->queries, function ($sql) {
            return strpos($sql, 'LIKE') !== false;
        }));
        $this->assertSame([7], array_unique(array_map(function ($user) {
            return $user['org_id'];
        }, $this->attribute->users)));
    }

    public function testTheWorkerUsesTheCurrentUserAndFailsClosed(): void
    {
        $this->attribute->add(1, 'domain', 'evil.com', '', ['orgs' => [9]]);
        $jobId = $this->submit(['evil.com']);
        $moved = ['org_id' => 9] + self::OWNER;
        $this->tool(function ($id) use ($moved) {
            return $id === 2 ? $moved : null;
        })->run($jobId);
        $this->assertSame(['uuid-1'], self::matched($this->lines($jobId)[0]), 'The org change after submission is honoured.');

        $gone = $this->submit(['evil.com']);
        $this->assertSame('failed', $this->tool(function () {
            return null;
        })->run($gone));
        $status = $this->tool()->poll($gone, self::OWNER);
        $this->assertSame(['failed', 'user_unavailable'], [$status['status'], $status['error']]);

        $noLoader = $this->submit(['evil.com']);
        $tool = new AttributeAsyncLookupTool($this->attribute, $this->redis, null, null, self::LIMITS);
        $tool->clock = function () {
            return $this->time;
        };
        $this->assertSame('failed', $tool->run($noLoader));
    }

    public function testAReadOnlyAuthKeyKeepsItsReducedRoleInTheWorker(): void
    {
        $admin = ['id' => 2, 'org_id' => 7, 'authkey_read_only' => true,
            'Role' => ['perm_site_admin' => 0, 'perm_auth' => 1]];
        $jobId = $this->submit(['evil.com'], null, $admin);
        $this->tool(function () {
            return ['id' => 2, 'org_id' => 7,
                'Role' => ['perm_site_admin' => 1, 'perm_auth' => 1, 'perm_sync' => 1]];
        })->run($jobId);
        $user = end($this->attribute->users);
        $this->assertSame(0, $user['Role']['perm_site_admin']);
        $this->assertSame(0, $user['Role']['perm_sync']);
        $this->assertSame(1, $user['Role']['perm_auth']);
        $this->assertTrue($user['authkey_read_only']);
    }

    public function testOnlyTheOwnerSeesAJobAndMissingJobsLookTheSame(): void
    {
        $jobId = $this->submit(['x']);
        $tool = $this->tool();
        foreach (['poll', 'cancel'] as $method) {
            foreach ([[$jobId, self::OTHER], [str_repeat('0', 32), self::OWNER], ['../x', self::OWNER]] as [$id, $user]) {
                try {
                    $tool->$method($id, $user);
                    $this->fail('Expected not found.');
                } catch (AsyncLookupNotFoundException $e) {
                    $this->assertSame('Lookup job not found.', $e->getMessage());
                }
            }
        }
        $admin = ['id' => 1, 'org_id' => 7, 'Role' => ['perm_site_admin' => true]];
        $this->expectException(AsyncLookupNotFoundException::class);
        $tool->results($jobId, $admin, 0, 10);
    }

    public function testSubmissionCaps(): void
    {
        $tool = $this->tool(null, ['max_values' => 3]);
        try {
            $this->submit(['a', 'b', 'c', 'd'], null, self::OWNER, $tool);
            $this->fail('Expected a limit error.');
        } catch (AsyncLookupLimitException $e) {
            $this->assertSame('A lookup job takes at most 3 values.', $e->getMessage());
        }
        for ($i = 0; $i < 3; ++$i) {
            $last = $this->submit(['a']);
        }
        $this->submit(['a'], null, self::OTHER);
        try {
            $this->submit(['a']);
            $this->fail('Expected the active job cap.');
        } catch (AsyncLookupBusyException $e) {
            $this->assertStringContainsString('At most 3', $e->getMessage());
        }
        $this->tool()->run($last);
        $this->assertRegExp('/^[0-9a-f]{32}$/', $this->submit(['a']), 'A finished job frees its slot.');
    }

    public function testJobsWithoutWorkerOrProgressStopHoldingASlot(): void
    {
        $tool = $this->tool(null, ['max_jobs_total' => 3]);
        $stuck = [];
        for ($i = 0; $i < 3; ++$i) {
            $stuck[] = $this->submit(['a'], null, $i ? self::OTHER : self::OWNER, $tool);
        }
        $this->redis->set("misp:async_lookup:{{$stuck[0]}}:lease", 'token');
        $this->redis->hashes["misp:async_lookup:{{$stuck[1]}}:meta"]['status'] = 'running';
        $this->time += AttributeAsyncLookupTool::DEAD_SECONDS - 1;
        try {
            $this->submit(['a'], null, self::OTHER, $tool);
            $this->fail('Recent jobs still hold their slots.');
        } catch (AsyncLookupBusyException $e) {
        }
        $this->time += 1;
        $this->submit(['a'], null, self::OTHER, $tool);
        $this->assertSame(['queued', 'failed', 'queued'], array_map(function ($jobId) {
            return $this->redis->hashes["misp:async_lookup:{{$jobId}}:meta"]['status'];
        }, $stuck));
        $this->assertSame('worker_unavailable', $this->tool()->poll($stuck[1], self::OTHER)['error']);
        $this->assertArrayNotHasKey("misp:async_lookup:{{$stuck[1]}}:in", $this->redis->lists);
        $this->assertNull($this->tool()->run($stuck[1]), 'A late worker leaves a failed job alone.');
        $this->assertSame('done', $this->tool()->run($stuck[2]), 'A job still waiting for a worker is kept.');
    }

    public function testStalledQueuedJobsCannotBeUsedToExceedACap(): void
    {
        $tool = $this->tool(null, ['max_active_jobs' => 2, 'ttl' => 86400]);
        $jobs = [$this->submit(['a'], null, self::OWNER, $tool), $this->submit(['a'], null, self::OWNER, $tool)];
        foreach ([AttributeAsyncLookupTool::DEAD_SECONDS, AttributeAsyncLookupTool::QUEUED_DEAD_SECONDS - 1] as $age) {
            $this->time = 1000.0 + $age;
            try {
                $this->submit(['a'], null, self::OWNER, $tool);
                $this->fail("A queued job still counts after $age seconds.");
            } catch (AsyncLookupBusyException $e) {
            }
        }
        $this->time = 1000.0 + AttributeAsyncLookupTool::QUEUED_DEAD_SECONDS;
        $this->submit(['a'], null, self::OWNER, $tool);
        foreach ($jobs as $jobId) {
            $this->assertSame('failed', $this->redis->hashes["misp:async_lookup:{{$jobId}}:meta"]['status']);
            $this->assertArrayNotHasKey("misp:async_lookup:{{$jobId}}:in", $this->redis->lists);
            $this->assertNull($this->tool()->run($jobId), 'A job that stopped counting can no longer run.');
        }
    }

    public function testActiveJobsAreCappedPerOrganisation(): void
    {
        $tool = $this->tool(null, ['max_jobs_per_org' => 2]);
        $colleague = ['id' => 4] + self::OWNER;
        $this->submit(['a'], null, self::OWNER, $tool);
        $this->submit(['a'], null, $colleague, $tool);
        try {
            $this->submit(['a'], null, $colleague, $tool);
            $this->fail('Expected the organisation cap.');
        } catch (AsyncLookupBusyException $e) {
            $this->assertStringContainsString('per organisation', $e->getMessage());
        }
        $this->assertRegExp('/^[0-9a-f]{32}$/', $this->submit(['a'], null, self::OTHER, $tool));
    }

    public function testAFailedSubmissionReleasesItsSlot(): void
    {
        $this->redis = new class extends AsyncLookupTestRedis {
            public $broken = true;
            public function rPush($key, ...$values)
            {
                if ($this->broken) {
                    throw new RuntimeException('OOM');
                }
                return parent::rPush($key, ...$values);
            }
        };
        $tool = $this->tool(null, ['max_active_jobs' => 1]);
        try {
            $this->submit(['a'], null, self::OWNER, $tool);
            $this->fail('Expected the storage error.');
        } catch (RuntimeException $e) {
        }
        $this->assertSame([], array_filter($this->redis->sets));
        $this->assertSame([], $this->redis->hashes);
        $this->assertSame([], $this->redis->lists);
        $this->redis->broken = false;
        $failing = new AttributeAsyncLookupTool($this->attribute, $this->redis, null, function () {
            throw new RuntimeException('queue down');
        }, ['max_active_jobs' => 1] + self::LIMITS);
        $failing->clock = function () {
            return $this->time;
        };
        try {
            $this->submit(['a'], null, self::OWNER, $failing);
            $this->fail('Expected the enqueue error.');
        } catch (RuntimeException $e) {
        }
        $this->assertSame([], array_filter($this->redis->sets));
        $this->assertSame([], $this->redis->lists);
        $this->assertRegExp('/^[0-9a-f]{32}$/', $this->submit(['a'], null, self::OWNER, $tool));
    }

    public function testASiteAdministratorCanEvictAnyJobWithoutSeeingIt(): void
    {
        $jobId = $this->submit(['a']);
        $admin = ['id' => 9, 'org_id' => 1, 'Role' => ['perm_site_admin' => 1]];
        foreach ([self::OTHER, ['Role' => ['perm_site_admin' => 0]] + $admin] as $user) {
            try {
                $this->tool()->cancel($jobId, $user);
                $this->fail('Only site administrators may evict.');
            } catch (AsyncLookupNotFoundException $e) {
            }
        }
        $this->assertSame(['id' => $jobId, 'status' => 'cancelled'], $this->tool()->cancel($jobId, $admin));
        foreach (['poll', 'results'] as $method) {
            try {
                $method === 'poll' ? $this->tool()->poll($jobId, $admin) : $this->tool()->results($jobId, $admin, 0, 10);
                $this->fail('Eviction does not grant read access.');
            } catch (AsyncLookupNotFoundException $e) {
            }
        }
        $this->expectException(AsyncLookupNotFoundException::class);
        $this->tool()->cancel(str_repeat('0', 32), $admin);
    }

    public function testActiveJobsAreCappedAcrossUsers(): void
    {
        $tool = $this->tool(null, ['max_jobs_total' => 2]);
        $first = $this->submit(['a'], null, self::OWNER, $tool);
        $this->submit(['a'], null, self::OTHER, $tool);
        try {
            $this->submit(['a'], null, self::OTHER, $tool);
            $this->fail('Expected the instance-wide cap.');
        } catch (AsyncLookupBusyException $e) {
            $this->assertStringNotContainsString('2', $e->getMessage(), 'No instance-wide count is disclosed.');
        }
        $tool->run($first);
        $this->assertRegExp('/^[0-9a-f]{32}$/', $this->submit(['a'], null, self::OTHER, $tool));
        $this->assertSame(['at', 4600 + 86400], $this->redis->expiry['misp:async_lookup:active'] ?? null);
    }

    public function testTheApiIsRefusedWhenDisabledOrWithoutBackgroundJobs(): void
    {
        $this->assertSame(403, AttributeAsyncLookupTool::refusal(false, true)[0]);
        $this->assertSame(403, AttributeAsyncLookupTool::refusal(null, true)[0]);
        $this->assertSame(503, AttributeAsyncLookupTool::refusal(true, false)[0]);
        $this->assertNull(AttributeAsyncLookupTool::refusal(true, true));
        $limits = AttributeAsyncLookupTool::limits(['chunk_size' => '999999', 'ttl' => 'x', 'max_values' => '0']);
        $this->assertSame([5000, 86400, 1, 3], [$limits['chunk_size'], $limits['ttl'], $limits['max_values'], $limits['max_active_jobs']]);
    }

    public function testACrashedWorkerResumesAfterTheLastCommittedChunkWithoutDuplicates(): void
    {
        $this->attribute->add(1, 'domain', 'v-150.example');
        $this->attribute->add(2, 'domain', 'v-20.example');
        $values = array_map(function ($i) {
            return "v-$i.example";
        }, range(0, 249));
        $jobId = $this->submit($values);
        $this->attribute->db->hook = function ($sql) {
            if (strpos($sql, "'v-150.example'") !== false) {
                throw new Error('worker killed');
            }
        };
        try {
            $this->tool()->run($jobId);
            $this->fail('Expected the crash.');
        } catch (Error $e) {
        }
        $this->assertSame('100', $this->redis->hashes["misp:async_lookup:{{$jobId}}:meta"]['cursor']);
        $this->assertSame([], array_keys($this->redis->strings), 'The lease is released.');
        $this->attribute->db->hook = null;
        $this->assertSame('done', $this->tool()->run($jobId));
        $this->assertNull($this->tool()->run($jobId), 'A finished job is left alone.');
        $lines = $this->lines($jobId);
        $end = array_pop($lines);
        $this->assertSame(range(0, 249), array_column($lines, 'index'));
        $this->assertSame(['v-20.example', 'v-150.example'], array_column(array_filter($lines, function ($line) {
            return $line['status'] === 'match';
        }), 'value'));
        $this->assertSame(['match' => 2, 'no_match' => 248, 'invalid' => 0, 'duplicate' => 0, 'error' => 0, 'partial_chunks' => 0], $end['counts']);
    }

    public function testASecondWorkerLeavesAHeldJobAlone(): void
    {
        $jobId = $this->submit(['x']);
        $this->redis->set("misp:async_lookup:{{$jobId}}:lease", 'other');
        $this->assertNull($this->tool()->run($jobId));
        $this->assertSame([], $this->attribute->db->queries);
    }

    public function testAFailedChunkIsRetriedOnceValueByValueThenReportedPartial(): void
    {
        $this->attribute->add(1, 'domain', 'good.example');
        $jobId = $this->submit(['good.example', 'bad.example', 'other.example']);
        $this->attribute->db->hook = function ($sql) {
            if (strpos($sql, "'bad.example'") !== false) {
                throw new PDOException('SQLSTATE[HY000]: secret table detail');
            }
        };
        $this->assertSame('partial', $this->tool()->run($jobId));
        $lines = $this->lines($jobId);
        $end = array_pop($lines);
        $this->assertSame(['match', 'error', 'no_match'], array_column($lines, 'status'));
        $this->assertSame('lookup_failed', $lines[1]['reason']);
        $this->assertSame(['partial', [[0, 3]], 1, 1], [$end['status'], $end['failed_ranges'], $end['counts']['partial_chunks'], $end['counts']['error']]);
        $this->assertStringNotContainsString('secret', json_encode($lines) . json_encode($this->tool()->poll($jobId, self::OWNER)));
        $this->assertStringContainsString('secret table detail', implode("\n", $this->logged), 'Details only reach the log.');
    }

    public function testChunksAfterADatabaseOutageAreLookedUpOnceItRecovers(): void
    {
        $values = array_map(function ($i) {
            return "v-$i.example";
        }, range(0, 2999));
        $this->attribute->add(1, 'domain', 'v-2500.example');
        $jobId = $this->submit($values);
        $down = true;
        $this->attribute->db->hook = function () use (&$down) {
            if ($down) {
                throw new PDOException('gone away');
            }
        };
        $tool = $this->tool();
        $probes = 0;
        $tool->sleep = function ($seconds) use (&$down, &$probes) {
            $this->time += $seconds;
            if (++$probes === 1) {
                $this->attribute->db->connected = false;
            } else {
                $this->attribute->db->connected = null;
                $down = false;
            }
        };
        $this->assertSame('partial', $tool->run($jobId));
        $this->assertSame(2, $this->attribute->db->reconnects, 'A failed reconnection skips the probe.');
        $lines = $this->lines($jobId);
        array_pop($lines);
        $this->assertSame('match', $lines[2500]['status']);
        $this->assertSame(['no_match'], array_values(array_unique(array_column(array_slice($lines, 2000, 500), 'status'))));
        $this->assertSame(['no_match'], array_values(array_unique(array_column(array_slice($lines, 2501), 'status'))));
        $this->assertLessThan(3 * 101 * 3 + 100, count($this->attribute->db->queries));
    }

    public function testADeadDatabaseFailsTheJobAndStopsQueryingAfterThreeChunks(): void
    {
        $values = array_map(function ($i) {
            return "v-$i.example";
        }, range(0, 499));
        $jobId = $this->submit($values);
        $this->attribute->db->hook = function () {
            throw new PDOException('gone away');
        };
        $this->assertSame('failed', $this->tool()->run($jobId));
        $lines = $this->lines($jobId);
        $end = array_pop($lines);
        $this->assertSame(['failed', 'database_unavailable', 500], [$end['status'], $end['error'], $end['counts']['error']]);
        $this->assertSame(['lookup_failed', 'aborted'], array_values(array_unique(array_column($lines, 'reason'))));
        $this->assertLessThan(3 * 101 * 3, count($this->attribute->db->queries));
    }

    public function testTooManyVisibleCidrsSkipsContainmentAndMarksThePartial(): void
    {
        $this->attribute->add(1, 'ip-dst', '10.0.0.0/8');
        $this->attribute->add(2, 'ip-dst', '11.0.0.0/8');
        $this->attribute->add(3, 'ip-dst', '10.1.1.1');
        $jobId = $this->submit(['10.1.1.1', 'evil.com']);
        $tool = $this->tool();
        $tool->maxRanges = 1;
        $this->assertSame('partial', $tool->run($jobId));
        [$ip, $domain, $end] = $this->lines($jobId);
        $this->assertSame(['uuid-3'], self::matched($ip), 'Exact matches are kept.');
        $this->assertSame(['ip_ranges'], $ip['incomplete']);
        $this->assertArrayNotHasKey('incomplete', $domain);
        $this->assertSame(['ip_ranges'], $end['partial_reasons']);
    }

    public function testOverlappingCidrsAreCappedPerValueBeforeTheyAreRead(): void
    {
        for ($id = 1; $id <= 300; ++$id) {
            $this->attribute->add($id, 'ip-dst', '10.0.0.0/8');
        }
        $jobId = $this->submit(['10.1.1.1', '10.2.2.2']);
        $this->assertSame('done', $this->tool()->run($jobId));
        [$first, $second] = $this->lines($jobId);
        $this->assertCount(100, $first['matches']);
        $this->assertTrue($first['truncated']);
        $this->assertTrue($second['truncated']);
        foreach ($this->attribute->db->queries as $sql) {
            if (preg_match('/`Attribute`.`id` IN \(([\d,]+)\)/', $sql, $ids)) {
                $this->assertLessThanOrEqual(100, count(explode(',', $ids[1])));
            }
        }
    }

    public function testAWorkerThatLostItsLeaseStopsWithoutCommitting(): void
    {
        $this->attribute->add(1, 'ip-dst', '10.0.0.0/8');
        $jobId = $this->submit(['10.1.1.1']);
        $this->attribute->db->hook = function ($sql) use ($jobId) {
            if (strpos($sql, 'LIKE') !== false) {
                $this->redis->strings["misp:async_lookup:{{$jobId}}:lease"] = 'other';
            }
        };
        $this->assertNull($this->tool()->run($jobId));
        $this->assertSame(0, $this->redis->commits);
        $this->assertSame('0', $this->redis->hashes["misp:async_lookup:{{$jobId}}:meta"]['cursor']);
    }

    public function testTooManyRowsFallBackToOneValueAtATimeWithTruncation(): void
    {
        for ($id = 1; $id <= 105; ++$id) {
            $this->attribute->add($id, 'filename', 'common.dll');
        }
        $this->attribute->add(200, 'filename', 'rare.dll');
        $jobId = $this->submit(['common.dll', 'rare.dll']);
        $tool = $this->tool();
        $tool->maxRows = 50;
        $this->assertSame('done', $tool->run($jobId));
        [$common, $rare] = $this->lines($jobId);
        $this->assertCount(100, $common['matches']);
        $this->assertTrue($common['truncated']);
        $this->assertSame('uuid-1', $common['matches'][0]['attribute_uuid'], 'Truncation keeps the lowest IDs.');
        $this->assertSame(['uuid-200'], self::matched($rare));
        $this->assertArrayNotHasKey('truncated', $rare);
    }

    public function testCancellingStopsTheWorkerAndDiscardingExpiresResults(): void
    {
        $queued = $this->submit(['a.example']);
        $this->assertSame('cancelled', $this->tool()->cancel($queued, self::OWNER)['status']);
        $this->assertNull($this->tool()->run($queued));
        $this->assertSame('cancelled', $this->tool()->cancel($queued, self::OWNER)['status'], 'Idempotent.');

        $values = array_map(function ($i) {
            return "v-$i.example";
        }, range(0, 299));
        $running = $this->submit($values);
        $this->redis->beforeCommit = function () use ($running) {
            if ($this->redis->commits === 1) {
                $this->tool()->cancel($running, self::OWNER);
            }
        };
        $this->assertNull($this->tool()->run($running));
        $this->redis->beforeCommit = null;
        $this->assertSame(1, $this->redis->commits);
        $this->assertSame([['end' => true, 'status' => 'cancelled']], array_map(function ($line) {
            return array_intersect_key($line, ['end' => 1, 'status' => 1]);
        }, $this->lines($running)));

        $done = $this->submit(['a.example']);
        $this->tool()->run($done);
        $this->assertSame('expired', $this->tool()->cancel($done, self::OWNER)['status']);
        $this->assertSame(['expired'], array_column($this->lines($done), 'status'));
    }

    public function testJobsExpireAfterTheirTtl(): void
    {
        $jobId = $this->submit(['a.example']);
        $this->time += 3600;
        $this->assertNull($this->tool()->run($jobId));
        $this->assertSame('expired', $this->tool()->poll($jobId, self::OWNER)['status']);
        $this->assertSame([$jobId], $this->enqueued, 'Expired jobs are not requeued.');
        $this->assertSame([['end' => true, 'status' => 'expired']], array_map(function ($line) {
            return array_intersect_key($line, ['end' => 1, 'status' => 1]);
        }, $this->lines($jobId)));
    }

    public function testResultsArePagedAndOnlyAFinishedJobEndsWithTheMarker(): void
    {
        $jobId = $this->submit(['a', 'b', 'c']);
        $page = $this->tool()->results($jobId, self::OWNER, 0, 10);
        $this->assertSame([[], 0, false, 'queued'], [$page['lines'], $page['next'], $page['end'], $page['status']]);
        $this->tool()->run($jobId);
        $first = $this->tool()->results($jobId, self::OWNER, 0, 2);
        $this->assertSame([2, 2, false], [count($first['lines']), $first['next'], $first['end']]);
        $second = $this->tool()->results($jobId, self::OWNER, 2, 2);
        $this->assertSame([3, true], [$second['next'], $second['end']]);
        $end = json_decode($second['lines'][1], true);
        $this->assertSame(['end', 'status', 'total', 'counts', 'partial_reasons', 'failed_ranges', 'lines'], array_keys($end));
        $this->assertSame(['match', 'no_match', 'invalid', 'duplicate', 'error', 'partial_chunks'], array_keys($end['counts']));
        $this->assertSame($second, $this->tool()->results($jobId, self::OWNER, 2, 2), 'Idempotent.');
        $this->assertSame(['{"index":2,"value":"c","status":"no_match"}'], array_slice($second['lines'], 0, 1));
    }

    public function testPollRestartsAStalledWorkerAFewTimesThenFails(): void
    {
        $jobId = $this->submit(['a']);
        $this->enqueued = [];
        $meta = "misp:async_lookup:{{$jobId}}:meta";
        $this->redis->hashes[$meta]['status'] = 'running';
        $tool = $this->tool();
        $this->assertSame('running', $tool->poll($jobId, self::OWNER)['status']);
        $this->assertSame([], $this->enqueued, 'Not stalled yet.');
        for ($i = 1; $i <= 3; ++$i) {
            $this->time += 301;
            $tool->poll($jobId, self::OWNER);
            $tool->poll($jobId, self::OWNER);
            $this->assertCount($i, $this->enqueued, 'One restart per stall.');
        }
        $this->time += 301;
        $status = $tool->poll($jobId, self::OWNER);
        $this->assertSame(['failed', 'worker_unavailable'], [$status['status'], $status['error']]);
    }

    /**
     * Every type's save-time spelling of a probe is one of its lookup forms,
     * so a new rule in modifyBeforeValidation() or refangValue() fails here.
     */
    public function testLookupFormsCoverEverySaveTimeNormalisation(): void
    {
        $probes = ['EVIL[.]com.', 'hxxp://Evil[.]com/A', 'Bad[at]Evil(dot)com', '192.0.2.1:80',
            '2001:DB8::1', '10.0.0.1/32', 'AS1.10', 'AA-BB-CC-DD-EE-FF', '0032 (0)2 1',
            'cve–2021-1', 'cwe-79', 'a.EXE|ABCDEF', 'www.Evil.com:8080', 'TRUE', 'be71 0961',
            '2020-01-01 10:00', 'AB:CD:EF:01', ' padded ', 'get', 'x|Y'];
        $types = AsyncLookupValueTool::scopeTypes(AsyncLookupTestAttribute::types(), null);
        $this->assertGreaterThan(150, count($types));
        foreach ([false, true] as $foldCase) {
            $this->assertFormsCover(new AsyncLookupValueTool($types, $foldCase), $types, $probes, $foldCase);
        }
    }

    private function assertFormsCover(AsyncLookupValueTool $tool, array $types, array $probes, bool $foldCase): void
    {
        foreach ($probes as $probe) {
            $forms = $tool->forms($probe);
            foreach ($types as $type) {
                $saved = AttributeValidationTool::modifyBeforeValidation($type,
                    ComplexTypeTool::refangValue(trim($probe), $type));
                $saved = $foldCase ? strtolower((string)$saved) : (string)$saved;
                $guard = AsyncLookupValueTool::GUARDS[$tool->familyOf($type)] ?? null;
                if ($guard !== null && preg_match($guard, trim($probe)) !== 1) {
                    continue;
                }
                if (strpos($type, '|') !== false) {
                    if (strpos($saved, '|') === false) {
                        continue;
                    }
                    $covered = isset($forms['composite'][$saved][2][$type]);
                } else {
                    $covered = isset($forms['single'][$saved])
                        && $tool->accepts($forms['single'][$saved], $type, 'value1');
                }
                $mode = $foldCase ? 'case-insensitive' : 'exact';
                $this->assertTrue($covered, "$type stores \"$probe\" as \"$saved\" ($mode)");
            }
        }
    }

    private static function stored(array $line, string $via): array
    {
        $stored = [];
        foreach ($line['matches'] ?? [] as $match) {
            if ($match['via'] === $via) {
                $stored[] = $match['stored'];
            }
        }
        return $stored;
    }

    /** @dataProvider networks */
    public function testACidrMatchesTheStoredAddressesInsideIt(string $input, array $inside, array $outside): void
    {
        $id = 0;
        foreach ($inside as $address) {
            $this->attribute->add(++$id, 'ip-dst', $address);
        }
        foreach ($outside as $address) {
            $this->attribute->add(++$id, 'ip-src', $address);
        }
        [$line] = $this->lookup([$input]);
        $this->assertSame($inside, self::stored($line, 'cidr_contains'));
        $this->assertSame(count($inside), count($line['matches'] ?? []), 'No address outside the network.');
        $this->assertSame($inside ? $inside : null, $line['addresses'] ?? null);
        $this->assertArrayNotHasKey('truncated', $line);
    }

    public function networks(): array
    {
        return [
            '/8' => ['10.0.0.0/8', ['10.0.0.0', '10.255.255.255', '10.1.2.3'], ['11.0.0.0', '9.255.255.255', '110.1.1.1', '1.10.0.1']],
            '/16 with host bits' => ['192.168.77.1/16', ['192.168.0.1', '192.168.255.1'], ['192.169.0.1', '192.16.8.1', '19.168.0.1']],
            '/24' => ['198.51.100.0/24', ['198.51.100.7'], ['198.51.101.7', '198.51.10.7']],
            '/20 not octet aligned' => ['172.16.16.0/20', ['172.16.16.1', '172.16.31.255'], ['172.16.15.255', '172.16.32.0', '172.16.160.1']],
            '/13 not octet aligned' => ['10.8.0.0/13', ['10.8.0.1', '10.15.255.255'], ['10.7.255.255', '10.16.0.0', '10.80.0.1']],
            '/10 read as its /8' => ['100.64.0.0/10', ['100.64.0.1', '100.127.255.254'], ['100.128.0.1', '100.63.0.1']],
            '/30' => ['203.0.113.4/30', ['203.0.113.4', '203.0.113.7'], ['203.0.113.3', '203.0.113.8', '203.0.113.40']],
            'IPv6 /32' => ['2001:DB8::/32', ['2001:db8::1', '2001:db8:ffff::', '2001:db8:0:1::5'], ['2001:db9::1', '2001::db8', '2001:db80::1']],
            'IPv6 /48, host bits' => ['2001:db8:1:ffff::1/48', ['2001:db8:1::1', '2001:db8:1:ffff::'], ['2001:db8:2::1', '2001:db8::1:0:0:1']],
            'IPv6 /64 after a zero group' => ['2001:db8:0:5::/64', ['2001:db8:0:5::1', '2001:db8:0:5:1:2:3:4'], ['2001:db8::5:0:0:1', '2001:db8:0:6::1']],
            'IPv6 /128 inside a /127' => ['2001:db8::/127', ['2001:db8::', '2001:db8::1'], ['2001:db8::2']],
            'IPv6 leading zero groups' => ['0:0:1::/48', ['0:0:1::5', '::1:2:3:4:5:6'], ['::2:0:0:0:0:1', '::1']],
            'IPv4-mapped' => ['::ffff:10.0.0.0/104', ['::ffff:10.1.2.3'], ['10.1.2.3', '::ffff:11.0.0.1', '::10.1.2.3']],
            'IPv4 does not match IPv4-mapped' => ['10.0.0.0/8', ['10.9.9.9'], ['::ffff:10.1.2.3']],
        ];
    }

    public function testCompositeAttributesAreMatchedOnTheirAddress(): void
    {
        $this->attribute->add(1, 'ip-src|port', '10.1.1.1', '443');
        $this->attribute->add(2, 'ip-dst|port', '2001:db8::1', '80');
        $this->attribute->add(3, 'domain|ip', 'evil.com', '10.2.2.2');
        $this->attribute->add(4, 'domain|ip', '10.3.3.3', '11.0.0.1');
        $this->attribute->add(5, 'filename|md5', '10.4.4.4', 'x');
        $this->attribute->add(6, 'text', '10.5.5.5');
        [$v4, $v6] = $this->lookup(['10.0.0.0/8', '2001:db8::/32']);
        $this->assertSame(['uuid-1', 'uuid-3'], self::matched($v4), 'Only the address part of each type.');
        $this->assertSame(['10.1.1.1', '10.2.2.2'], $v4['addresses']);
        $this->assertSame(['uuid-2'], self::matched($v6));
    }

    public function testACidrMatchesOverlappingStoredCidrs(): void
    {
        $this->attribute->add(1, 'ip-dst', '10.0.0.0/8');
        $this->attribute->add(2, 'ip-dst', '10.1.0.0/16');
        $this->attribute->add(3, 'ip-src', '10.1.2.0/24');
        $this->attribute->add(4, 'ip-dst', '10.1.255.255/16');
        $this->attribute->add(5, 'domain|ip', 'evil.com', '10.0.0.0/9');
        $this->attribute->add(6, 'ip-dst', '10.2.0.0/16');
        $this->attribute->add(7, 'ip-dst', '11.0.0.0/8');
        $this->attribute->add(8, 'ip-dst', '2001:db8::/32');
        $this->attribute->add(9, 'ip-dst', '2001:db8:1::/48');
        $this->attribute->add(10, 'ip-dst', '2001::/16');
        $this->attribute->add(11, 'ip-dst', '2001:db9::/32');
        [$v4, $v6, $none] = $this->lookup(['10.1.0.0/16', '2001:DB8::/32', '12.0.0.0/8']);
        $this->assertSame(['uuid-1', 'uuid-2', 'uuid-3', 'uuid-4', 'uuid-5'], self::matched($v4));
        $this->assertSame(['cidr_overlap', 'exact', 'cidr_overlap', 'cidr_overlap', 'cidr_overlap'],
            array_column($v4['matches'], 'via'), 'The identical string stays an exact match.');
        $overlaps = ['10.0.0.0/8', '10.1.2.0/24', '10.1.255.255/16', '10.0.0.0/9'];
        $this->assertSame($overlaps, self::stored($v4, 'cidr_overlap'));
        $this->assertSame($overlaps, $v4['ip_ranges']);
        $this->assertSame(['uuid-8', 'uuid-9', 'uuid-10'], self::matched($v6));
        $this->assertSame(['exact', 'cidr_overlap', 'cidr_overlap'], array_column($v6['matches'], 'via'));
        $this->assertSame('no_match', $none['status']);
    }

    public function testSlash32AndSlash128AreAddressesAsMispStoresThem(): void
    {
        $this->attribute->add(1, 'ip-dst', '10.0.0.1');
        $this->attribute->add(2, 'ip-dst', '10.0.0.0/8');
        $this->attribute->add(3, 'ip-src', '2001:db8::1');
        $this->attribute->add(4, 'ip-src', '::ffff:10.0.0.1');
        [$v4, $v6, $mapped] = $this->lookup(['10.0.0.1/32', '2001:DB8:0::1/128', '::ffff:10.0.0.1/32']);
        $this->assertSame(['exact', 'ip_range'], array_column($v4['matches'], 'via'));
        $this->assertSame(['uuid-3'], self::matched($v6));
        $this->assertSame(['uuid-4'], self::matched($mapped), 'MISP saves an IPv4-mapped /32 as the address.');
        foreach ($this->attribute->db->queries as $sql) {
            $this->assertStringNotContainsString('LIKE CONVERT', $sql, 'Addresses never scan.');
        }
    }

    public function testCidrMatchesKeepTheLowestIdsAndAreCappedPerValue(): void
    {
        for ($i = 1; $i <= 250; ++$i) {
            $this->attribute->add(1000 - $i, 'ip-dst', "10.0.0.$i");
            $this->attribute->add(2000 - $i, 'ip-dst', "10.0.1.$i/32");
        }
        for ($i = 0; $i < 150; ++$i) {
            $this->attribute->add(3000 + $i, 'ip-dst', sprintf('10.%d.0.0/16', 255 - $i));
        }
        [$addresses, $networks] = $this->lookup(['10.0.0.0/24', '10.0.0.0/8']);
        $this->assertCount(100, $addresses['matches']);
        $this->assertTrue($addresses['truncated']);
        $this->assertSame(range(750, 849), array_map(function ($uuid) {
            return (int)substr($uuid, 5);
        }, self::matched($addresses)), 'The lowest IDs, not the first addresses read.');
        $this->assertTrue($networks['truncated']);
        $this->assertSame('uuid-750', $networks['matches'][0]['attribute_uuid']);
        $this->assertSame(['cidr_contains'], array_values(array_unique(array_column($networks['matches'], 'via'))));
    }

    public function testCidrScansStopAtTheirRowBudget(): void
    {
        for ($i = 1; $i <= 30; ++$i) {
            $this->attribute->add($i, 'ip-dst', "10.0.0.$i");
            $this->attribute->add(100 + $i, 'ip-dst', "10.1.$i.0/24");
        }
        $this->attribute->add(200, 'ip-dst', '172.16.0.1');
        $jobId = $this->submit(['10.0.0.0/8', '172.16.0.0/12', '10.0.0.0/28']);
        $tool = $this->tool();
        $tool->maxScanRows = 20;
        $this->assertSame('done', $tool->run($jobId));
        [$wide, $other, $narrow] = $this->lines($jobId);
        $this->assertTrue($wide['truncated'], 'Over the budget of stored addresses and of stored networks.');
        $this->assertCount(20, self::stored($wide, 'cidr_contains'));
        $this->assertSame(['172.16.0.1'], self::stored($other, 'cidr_contains'));
        $this->assertArrayNotHasKey('truncated', $other);
        $this->assertSame(range(1, 15), array_map(function ($uuid) {
            return (int)substr($uuid, 5);
        }, self::matched($narrow)), 'A network under the budget is complete.');
        $this->assertArrayNotHasKey('truncated', $narrow);
        $scans = array_values(array_filter($this->attribute->db->queries, function ($sql) {
            return strpos($sql, 'LIKE CONVERT') !== false;
        }));
        $this->assertStringContainsString("'10.%'", $scans[0]);
        $this->assertStringContainsString("'172.16.%'", $scans[0], 'One statement for the chunk first.');
        $this->assertStringNotContainsString("'10.0.0.1'", $scans[0], 'Covered patterns are folded.');
        $this->assertStringContainsString("'10.0.0.15'", end($scans), 'Exact addresses for a /28.');
        $this->assertRegExp('/ LIMIT 21$/', $scans[0]);
    }

    public function testTheBatchDoesNotChangeTheResult(): void
    {
        for ($i = 1; $i <= 40; ++$i) {
            $this->attribute->add($i, 'ip-dst', sprintf('10.%d.0.1', $i % 3));
        }
        $values = ['10.0.0.0/16', '10.1.0.0/16', '10.2.0.0/16', '10.0.0.0/8'];
        $together = [];
        $alone = [];
        foreach ([5, 1000] as $budget) {
            $this->redis = new AsyncLookupTestRedis();
            $jobId = $this->submit($values);
            $tool = $this->tool();
            $tool->maxScanRows = $budget;
            $tool->run($jobId);
            $together[$budget] = $this->lines($jobId);
            foreach ($values as $value) {
                $this->redis = new AsyncLookupTestRedis();
                $jobId = $this->submit([$value]);
                $tool = $this->tool();
                $tool->maxScanRows = $budget;
                $tool->run($jobId);
                $alone[$budget][] = $this->lines($jobId)[0]['matches'];
            }
        }
        foreach ([5, 1000] as $budget) {
            foreach ($values as $i => $value) {
                $this->assertSame($alone[$budget][$i], $together[$budget][$i]['matches'], "$value, budget $budget");
            }
        }
        $this->assertCount(13, $together[1000][0]['matches']);
        $this->assertCount(5, $together[5][0]['matches']);
    }

    public function testOneNetworkSubmittedWithDifferentHostBitsIsReadOnce(): void
    {
        for ($i = 1; $i <= 30; ++$i) {
            $this->attribute->add($i, 'ip-dst', "10.0.0.$i");
        }
        $jobId = $this->submit(['10.0.0.0/24', '10.0.0.77/24', '10.0.0.0/16']);
        $tool = $this->tool();
        $tool->maxScanRows = 10;
        $tool->run($jobId);
        [$a, $b, $c] = $this->lines($jobId);
        $this->assertSame($a['matches'], $b['matches']);
        $this->assertTrue($a['truncated'] && $b['truncated'] && $c['truncated']);
        $scans = array_values(array_filter($this->attribute->db->queries, function ($sql) {
            return strpos($sql, 'LIKE CONVERT') !== false;
        }));
        $this->assertCount(5, $scans, 'The batch stops on value1, then one read per network and column.');
        $this->assertStringContainsString('`Attribute` FORCE INDEX (`value1`)', $scans[0]);
    }

    public function testAScanCutOffBeforeAnyMatchIsNotAPlainNoMatch(): void
    {
        for ($i = 1; $i <= 30; ++$i) {
            $this->attribute->add($i, 'ip-dst', "10.0.0.$i");
        }
        $this->attribute->add(100, 'ip-dst', '10.200.0.1');
        $jobId = $this->submit(['10.128.0.0/9']);
        $tool = $this->tool();
        $tool->maxScanRows = 10;
        $tool->run($jobId);
        [$line] = $this->lines($jobId);
        $this->assertSame(['no_match', true], [$line['status'], $line['truncated']], 'The /9 reads its /8 in address order.');
    }

    public function testDenseNetworksAreReadOncePerJobAndCountOnceAgainstTheCap(): void
    {
        for ($i = 1; $i <= 30; ++$i) {
            $this->attribute->add($i, 'ip-dst', "10.0.0.$i");
        }
        $values = [];
        for ($i = 0; $i < 250; ++$i) {
            $values[] = "10.0.0.$i/24";
        }
        $values[] = '10.1.0.0/16';
        $tool = $this->tool(null, ['max_cidr_scans' => 2]);
        $jobId = $this->submit($values, null, self::OWNER, $tool);
        $tool->maxScanRows = 10;
        $this->assertSame('done', $tool->run($jobId));
        $lines = $this->lines($jobId);
        $end = array_pop($lines);
        $this->assertSame([], $end['partial_reasons'], 'Host-bit variants of one network use one slot.');
        $this->assertSame(1, count(array_unique(array_map(function ($line) {
            return json_encode($line['matches']);
        }, array_slice($lines, 0, 250)))));
        $this->assertLessThanOrEqual(8, count(array_filter($this->attribute->db->queries, function ($sql) {
            return strpos($sql, 'LIKE CONVERT') !== false;
        })), 'Three chunks, the truncated /24 read once.');
    }

    public function testWithoutTheValueIndexesScansRunWithoutTheHint(): void
    {
        $this->attribute->add(1, 'ip-dst', '10.0.0.1');
        $this->attribute->add(2, 'domain|ip', 'evil.com', '172.16.0.1');
        $this->attribute->db->hook = function ($sql) {
            if (strpos($sql, 'FORCE INDEX') !== false) {
                throw new PDOException("SQLSTATE[42000]: Key 'value1' doesn't exist");
            }
        };
        $jobId = $this->submit(['10.0.0.0/8', '172.16.0.0/12']);
        $this->assertSame('done', $this->tool()->run($jobId));
        [$a, $b] = $this->lines($jobId);
        $this->assertSame([['uuid-1'], ['uuid-2']], [self::matched($a), self::matched($b)]);
        $hinted = array_filter($this->attribute->db->queries, function ($sql) {
            return strpos($sql, 'FORCE INDEX') !== false;
        });
        $this->assertCount(1, $hinted, 'The hint is tried once per run.');
        $this->assertStringContainsString('Index hint dropped', implode("\n", $this->logged));
    }

    public function testOnlyASiteAdminLoadsNetworksThroughTheTypeIndex(): void
    {
        $this->attribute->add(1, 'ip-dst', '10.0.0.0/8');
        $this->attribute->add(2, 'domain|ip', 'evil.com', '172.16.0.0/12', ['orgs' => [8]]);
        $admin = ['id' => 9, 'org_id' => 1, 'Role' => ['perm_site_admin' => true]];
        $loader = function ($id) use ($admin) {
            return [9 => $admin, self::OWNER['id'] => self::OWNER][$id] ?? null;
        };
        $loads = function () {
            return array_values(array_filter($this->attribute->db->queries, function ($sql) {
                return strpos($sql, "LIKE '%/%'") !== false;
            }));
        };
        foreach ([[self::OWNER, ['uuid-1'], 0], [$admin, ['uuid-1', 'uuid-2'], 2]] as [$user, $want, $hinted]) {
            $this->attribute->db->queries = [];
            $jobId = $this->submit(['10.1.2.3', '172.16.0.1'], null, $user);
            $this->assertSame('done', $this->tool($loader)->run($jobId));
            $lines = $this->lines($jobId, $user);
            $this->assertSame($want, array_merge(self::matched($lines[0]), self::matched($lines[1])));
            $this->assertCount($hinted, array_filter($loads(), function ($sql) {
                return strpos($sql, '`Attribute` FORCE INDEX (`type`)') !== false;
            }));
        }
        $this->attribute->db->queries = [];
        $this->attribute->db->hook = function ($sql) {
            if (strpos($sql, 'FORCE INDEX') !== false) {
                throw new PDOException("SQLSTATE[42000]: Key 'type' doesn't exist");
            }
        };
        $jobId = $this->submit(['10.1.2.3', '172.16.0.1'], null, $admin);
        $this->assertSame('done', $this->tool($loader)->run($jobId));
        $lines = $this->lines($jobId, $admin);
        $this->assertSame(['uuid-1', 'uuid-2'], array_merge(self::matched($lines[0]), self::matched($lines[1])));
        $this->assertCount(3, $loads(), 'The hinted load is retried once without the hint.');
        $this->assertStringContainsString('Index hint dropped', implode("\n", $this->logged));
    }

    public function testCidrScansAreScopedToTheOwner(): void
    {
        for ($i = 1; $i <= 150; ++$i) {
            $this->attribute->add($i, 'ip-dst', "10.0.0.$i", '', ['orgs' => [8]]);
            $this->attribute->add(200 + $i, 'ip-dst', "10.0.1.$i/32", '', ['orgs' => [8]]);
        }
        $this->attribute->add(400, 'ip-dst', '10.0.2.1');
        $this->attribute->add(401, 'ip-dst', '10.0.2.2', '', ['deleted' => 1]);
        $this->attribute->add(402, 'ip-dst', '10.0.3.0/24', '', ['deleted' => 1]);
        $this->attribute->add(403, 'ip-dst', '10.0.4.0/24', '', ['orgs' => [8]]);
        $jobId = $this->submit(['10.0.0.0/16']);
        $tool = $this->tool();
        $tool->maxScanRows = 100;
        $tool->run($jobId);
        [$line] = $this->lines($jobId);
        $this->assertSame(['uuid-400'], self::matched($line));
        $this->assertArrayNotHasKey('truncated', $line, 'Invisible attributes are not counted.');
        $other = ['id' => 3, 'org_id' => 8, 'Role' => ['perm_site_admin' => false]];
        $jobId = $this->submit(['10.0.0.0/16'], null, $other);
        $this->tool()->run($jobId);
        [$line] = $this->lines($jobId, $other);
        $this->assertTrue($line['truncated']);
        $this->assertNotContains('uuid-400', self::matched($line));
        $this->assertSame([7, 8], array_values(array_unique(array_map(function ($user) {
            return $user['org_id'];
        }, $this->attribute->users))));
    }

    /** @dataProvider tooBroad */
    public function testCidrsBroaderThanTheMinimumPrefixAreInvalid(string $value, array $limits, bool $accepted): void
    {
        $tool = $this->tool(null, AttributeAsyncLookupTool::limits($limits + self::LIMITS));
        $jobId = $this->submit([$value], null, self::OWNER, $tool);
        $this->tool()->run($jobId);
        [$line] = $this->lines($jobId);
        if ($accepted) {
            $this->assertSame('no_match', $line['status']);
            return;
        }
        $this->assertSame(['value' => $value, 'status' => 'invalid', 'reason' => 'cidr_too_broad'],
            array_diff_key($line, ['index' => 1]));
        $this->assertSame([], $this->attribute->db->queries);
    }

    public function tooBroad(): array
    {
        return [
            'IPv4 /0' => ['0.0.0.0/0', [], false],
            'IPv4 /7' => ['10.0.0.0/7', [], false],
            'IPv4 /8' => ['10.0.0.0/8', [], true],
            'defanged' => ['10[.]0[.]0[.]0/7', [], false],
            'IPv6 /0' => ['::/0', [], false],
            'IPv6 /31' => ['2001:db8::/31', [], false],
            'IPv6 /32' => ['2001:db8::/32', [], true],
            'IPv4-mapped is IPv6' => ['::ffff:10.0.0.0/104', ['min_prefix_ipv6' => 112], false],
            'raised IPv4 minimum' => ['10.0.0.0/15', ['min_prefix_ipv4' => 16], false],
            'minimum clamped to /8' => ['10.0.0.0/7', ['min_prefix_ipv4' => 0], false],
            'minimum clamped to /16' => ['2001::/15', ['min_prefix_ipv6' => 1], false],
        ];
    }

    public function testCidrsBeyondTheScanCapAreMarkedIncomplete(): void
    {
        $this->attribute->add(1, 'ip-dst', '10.0.0.1');
        $this->attribute->add(2, 'ip-dst', '10.0.0.0/8');
        $this->attribute->add(3, 'ip-dst', '10.0.0.0/30');
        $this->attribute->add(4, 'ip-dst', '10.0.0.0/24');
        $tool = $this->tool(null, ['max_cidr_scans' => 1]);
        $jobId = $this->submit(['10.0.0.0/24', '10.0.0.0/24', 'evil.com', '10.0.0.0/16', '10.0.0.5'], null, self::OWNER, $tool);
        $this->assertSame('partial', $this->tool()->run($jobId));
        [$first, $duplicate, , $capped, $ip, $end] = $this->lines($jobId);
        $this->assertArrayNotHasKey('incomplete', $first, 'A duplicate does not use the cap.');
        $this->assertSame(['uuid-1', 'uuid-2', 'uuid-3', 'uuid-4'], self::matched($first));
        $this->assertSame('duplicate', $duplicate['status']);
        $this->assertSame(['cidr_contains'], $capped['incomplete']);
        $this->assertSame(['uuid-2'], self::matched($capped), 'Containing stored networks are still matched.');
        $this->assertArrayNotHasKey('incomplete', $ip);
        $this->assertSame(['cidr_contains'], $end['partial_reasons']);
        $this->assertSame(2, count(array_filter($this->attribute->db->queries, function ($sql) {
            return strpos($sql, 'LIKE CONVERT') !== false;
        })), 'value1 and value2 of the one network in the cap.');
    }

    public function testCidrLinesAreIncompleteWhenStoredCidrsAreSkipped(): void
    {
        $this->attribute->add(1, 'ip-dst', '10.0.0.0/8');
        $this->attribute->add(2, 'ip-dst', '11.0.0.0/8');
        $this->attribute->add(3, 'ip-dst', '10.1.1.1');
        $jobId = $this->submit(['10.1.0.0/16']);
        $tool = $this->tool();
        $tool->maxRanges = 1;
        $this->assertSame('partial', $tool->run($jobId));
        [$line, $end] = $this->lines($jobId);
        $this->assertSame(['uuid-3'], self::matched($line), 'Stored addresses are still scanned.');
        $this->assertSame(['ip_ranges'], $line['incomplete']);
        $this->assertSame(['ip_ranges'], $end['partial_reasons']);
    }

    public function testAFailedCidrScanIsRetriedThenReportedAsAnError(): void
    {
        $this->attribute->add(1, 'ip-dst', '10.0.0.1');
        $this->attribute->add(2, 'ip-dst', '172.16.0.1');
        $jobId = $this->submit(['10.0.0.0/8', '172.16.0.0/12', 'evil.com']);
        $this->attribute->db->hook = function ($sql) {
            if (strpos($sql, "CONVERT('10.%'") !== false) {
                throw new PDOException('scan failed');
            }
        };
        $this->assertSame('partial', $this->tool()->run($jobId));
        [$failed, $other, $domain, $end] = $this->lines($jobId);
        $this->assertSame(['error', 'lookup_failed'], [$failed['status'], $failed['reason']]);
        $this->assertSame(['uuid-2'], self::matched($other));
        $this->assertSame('no_match', $domain['status']);
        $this->assertSame([[0, 3]], $end['failed_ranges']);
    }

    public function testAChunkRetriedValueByValueDoesNotScanAgain(): void
    {
        for ($id = 1; $id <= 60; ++$id) {
            $this->attribute->add($id, 'filename', 'common.dll');
        }
        $this->attribute->add(100, 'ip-dst', '10.0.0.1');
        $jobId = $this->submit(['10.0.0.0/8', '172.16.0.0/12', 'common.dll']);
        $tool = $this->tool();
        $tool->maxRows = 50;
        $this->assertSame('done', $tool->run($jobId));
        [$network, , $common] = $this->lines($jobId);
        $this->assertSame(['uuid-100'], self::matched($network));
        $this->assertCount(60, $common['matches']);
        $this->assertCount(2, array_filter($this->attribute->db->queries, function ($sql) {
            return strpos($sql, 'LIKE CONVERT') !== false;
        }), 'One batch per column, kept for the retry.');
    }

    /** @dataProvider prefixes */
    public function testLikePrefixes(string $cidr, array $expected): void
    {
        $this->assertSame($expected, AsyncLookupValueTool::likePrefixes(...AsyncLookupValueTool::cidr($cidr)));
    }

    public function prefixes(): array
    {
        $octets = function ($base, $from, $count, $suffix = '.%') {
            return array_map(function ($i) use ($base, $suffix) {
                return "$base$i$suffix";
            }, range($from, $from + $count - 1));
        };
        return [
            '/8' => ['10.0.0.0/8', ['10.%']],
            '/9 widened to /8' => ['10.128.0.0/9', ['10.%']],
            '/11' => ['10.32.0.0/11', $octets('10.', 32, 32)],
            '/13' => ['10.8.0.0/13', $octets('10.', 8, 8)],
            '/16' => ['10.1.0.0/16', ['10.1.%']],
            '/20' => ['10.1.16.0/20', $octets('10.1.', 16, 16)],
            '/24' => ['10.1.2.0/24', ['10.1.2.%']],
            '/26 widened to /24' => ['10.1.2.64/26', ['10.1.2.%']],
            '/27' => ['10.1.2.32/27', $octets('10.1.2.', 32, 32, '')],
            '/31' => ['10.1.2.4/31', ['10.1.2.4', '10.1.2.5']],
            'IPv6 /32' => ['2001:db8::/32', ['2001:db8:%']],
            'IPv6 /20' => ['2001:db0::/20', ['2001:%']],
            'IPv6 /64 with a zero group' => ['2001:db8:0:1::/64', ['2001:db8:%']],
            'IPv6 /96 mapped' => ['::ffff:0:0/96', ['::ffff:%', '0:0:0:0:0:ffff:%']],
            'IPv6 /112 mapped' => ['::ffff:10.1.0.0/112', ['::ffff:%', '0:0:0:0:0:ffff:%']],
            'IPv6 leading zeros' => ['0:0:1::/48', ['::1:%', '0:0:1:%']],
            'IPv6 all zero' => ['::/32', ['::%', '0:%']],
        ];
    }

    /** Every address of a network, in its stored spelling, has one of the prefixes. */
    public function testLikePrefixesCoverEveryStoredSpelling(): void
    {
        mt_srand(11328);
        for ($n = 0; $n < 3000; ++$n) {
            $v6 = $n % 2 === 1;
            $bytes = '';
            for ($i = 0; $i < ($v6 ? 16 : 4); ++$i) {
                $bytes .= chr(mt_rand(0, 3) === 0 ? 0 : mt_rand(0, 255));
            }
            if ($v6 && $n % 6 === 1) {
                $bytes = str_repeat("\0", 10) . "\xff\xff" . substr($bytes, 12);
            }
            $prefix = mt_rand($v6 ? 16 : 8, $v6 ? 127 : 31);
            $network = AsyncLookupValueTool::masked($bytes, $prefix);
            $last = AsyncLookupValueTool::last($network, $prefix);
            $prefixes = AsyncLookupValueTool::likePrefixes($network, $prefix);
            foreach ([$network, $last, $bytes] as $address) {
                $text = inet_ntop($address);
                $this->assertNotEmpty(array_filter($prefixes, function ($like) use ($text) {
                    return substr($like, -1) === '%' ? strpos($text, substr($like, 0, -1)) === 0 : $text === $like;
                }), "$text in " . inet_ntop($network) . "/$prefix: " . implode(' ', $prefixes));
                $this->assertSame($network, AsyncLookupValueTool::masked($address, $prefix));
            }
            $this->assertSame($network, AsyncLookupValueTool::masked($last, $prefix));
            if ($prefix < 8 * strlen($network) && strcmp($last, str_repeat("\xff", strlen($last))) < 0) {
                $after = inet_pton(inet_ntop($last));
                for ($i = strlen($after) - 1; $i >= 0 && $after[$i] === "\xff"; --$i) {
                    $after[$i] = "\0";
                }
                $after[$i] = chr(ord($after[$i]) + 1);
                $this->assertNotSame($network, AsyncLookupValueTool::masked($after, $prefix));
            }
        }
    }
}
