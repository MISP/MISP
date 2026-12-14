<?php
require_once __DIR__ . '/../Lib/Tools/CidrTool.php';

use PHPUnit\Framework\TestCase;

class CidrToolTest extends TestCase
{
    public function testValidate(): void
    {
        $this->assertTrue(CidrTool::validate('1.2.3.4'));
        $this->assertTrue(CidrTool::validate('1.2.3.4/32'));
        $this->assertTrue(CidrTool::validate('::1'));
        $this->assertTrue(CidrTool::validate('::1/128'));
        $this->assertFalse(CidrTool::validate('::1/a'));
        $this->assertFalse(CidrTool::validate('1.2.3.4/a'));
        $this->assertFalse(CidrTool::validate('1.2.3.4/32, 1.2.3.4'));
    }

    public function testEmptyList(): void
    {
        $cidrTool = new CidrTool([]);
        $this->assertFalse($cidrTool->contains('1.2.3.4'));
    }

    public function testIpv4Fullmask(): void
    {
        $cidrTool = new CidrTool(['1.2.3.4/32']);
        $this->assertEquals('1.2.3.4/32', $cidrTool->contains('1.2.3.4'));
    }

    public function testIpv4WithoutNetmask(): void
    {
        $cidrTool = new CidrTool(['1.2.3.4']);
        $this->assertEquals('1.2.3.4/32', $cidrTool->contains('1.2.3.4'));
    }

    public function testIpv4(): void
    {
        $cidrTool = new CidrTool(['10.0.0.0/8', '8.0.0.0/8', '9.0.0.0/8']);
        $this->assertEquals('8.0.0.0/8', $cidrTool->contains('8.8.8.8'));
        $this->assertFalse($cidrTool->contains('::1'));
        $this->assertFalse($cidrTool->contains('7.1.2.3'));
    }

    public function testIpv6(): void
    {
        $cidrTool = new CidrTool(['2001:0db8:1234::/48']);
        $this->assertEquals('2001:db8:1234::/48', $cidrTool->contains('2001:0db8:1234:0000:0000:0000:0000:0000'));
        $this->assertEquals('2001:db8:1234::/48', $cidrTool->contains('2001:0db8:1234:ffff:ffff:ffff:ffff:ffff'));
        $this->assertFalse($cidrTool->contains('2002:0db8:1234:ffff:ffff:ffff:ffff:ffff'));
    }

    public function testIpv4WithHostBits(): void
    {
        $cidrTool = new CidrTool(['192.168.1.10/24']);
        $this->assertEquals('192.168.1.0/24', $cidrTool->contains('192.168.1.10'));
        $this->assertEquals('192.168.1.0/24', $cidrTool->contains('192.168.1.200'));
        $this->assertEquals('192.168.1.0/24', $cidrTool->contains('192.168.1.0/25'));
        $this->assertFalse($cidrTool->contains('192.168.2.10'));
        $this->assertFalse($cidrTool->contains('192.168.1.0/0'));
    }

    public function testIpv6NetworkInNestedNetworks(): void
    {
        $cidrTool = new CidrTool(['2001:db8::/32', '2001:db8:1::/48']);
        $this->assertEquals('2001:db8::/32', $cidrTool->contains('2001:db8:1::/40'));

        $cidrTool = new CidrTool(['2001:db8:1::/48', '2001:db8::/32']);
        $this->assertEquals('2001:db8::/32', $cidrTool->contains('2001:db8:1::/40'));
    }
}
