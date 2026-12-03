<?php declare(strict_types=1);

/**
 * This file is part of the NetDNS2 package.
 *
 * (c) Mike Pultz <mike@mikepultz.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 *
 */

namespace NetDNS2\Tests;

/**
 * Offline tests for the NSEC/NSEC3 denial-of-existence proof logic and the RFC 4034 §6.2
 * canonical down-casing. These exercise the pure proof/encoding logic directly (via
 * reflection for the private methods) without any network traffic or signature validation.
 *
 */
class DenialTest extends \PHPUnit\Framework\TestCase
{
    private \NetDNS2\DNSSEC\Validator $validator;

    public function setUp(): void
    {
        $this->validator = new \NetDNS2\DNSSEC\Validator(
            new \NetDNS2\Resolver([ 'nameservers' => [ '127.0.0.1' ] ])
        );
    }

    /**
     * call a private method on the validator via reflection.
     *
     */
    private function call(string $_method, mixed ...$_args): mixed
    {
        $m = new \ReflectionMethod($this->validator, $_method);

        return $m->invoke($this->validator, ...$_args);
    }

    /**
     * NSEC3 hashing must match the RFC 5155 Appendix A test vectors (SHA-1, 12 iterations,
     * salt "aabbccdd").
     *
     */
    public function testNsec3HashRfc5155Vectors(): void
    {
        $vectors = [

            'example'     => '0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM',
            'a.example'   => '35MTHGPGCU1QG68FAB165KLNSNK3DPVL',
            'ai.example'  => 'GJEQE526PLBF1G8MKLP59ENFD789NJGI',
            'ns1.example' => '2T7B4G4VSA5SMI47K61MV5BV1A22BOJR',
        ];

        foreach ($vectors as $name => $expected)
        {
            $this->assertSame($expected, $this->validator->nsec3Hash($name, 12, 'aabbccdd'));
        }
    }

    /**
     * NSEC NODATA: a matching NSEC whose bitmap lacks the queried type proves NODATA; if the
     * type is present, the proof must fail.
     *
     */
    public function testNsecNodata(): void
    {
        /** @var \NetDNS2\RR\NSEC $nsec */
        $nsec = \NetDNS2\RR::fromString('example.com. 3600 IN NSEC a.example.com. A RRSIG NSEC');

        $this->assertTrue($this->call('proveNsec', 'example.com', 'MX', [ $nsec ]));
        $this->assertFalse($this->call('proveNsec', 'example.com', 'A', [ $nsec ]));
    }

    /**
     * RFC 6840 §4.3: a parent-side delegation NSEC (NS bit set, SOA bit clear) must NOT prove
     * NODATA for a non-DS type (the other types live in the child zone), but it may prove a
     * NODATA for DS (an insecure delegation).
     *
     */
    public function testNsecDelegationDoesNotProveNodata(): void
    {
        /** @var \NetDNS2\RR\NSEC $nsec */
        $nsec = \NetDNS2\RR::fromString('child.example.com. 3600 IN NSEC z.example.com. NS RRSIG NSEC');

        $this->assertFalse($this->call('proveNsec', 'child.example.com', 'A', [ $nsec ]));
        $this->assertTrue($this->call('proveNsec', 'child.example.com', 'DS', [ $nsec ]));
    }

    /**
     * RFC 9824 Compact Denial of Existence: an NSEC for the exact queried name whose bitmap
     * contains the NXNAME pseudo-type proves the name does not exist, denying any query type.
     *
     */
    public function testNxnameCompactDenial(): void
    {
        /** @var \NetDNS2\RR\NSEC $nsec */
        $nsec = \NetDNS2\RR::fromString('nx.example.com. 3600 IN NSEC a.example.com. RRSIG NSEC NXNAME');

        $this->assertTrue($this->call('proveNsec', 'nx.example.com', 'A', [ $nsec ]));
        $this->assertTrue($this->call('proveNsec', 'nx.example.com', 'TXT', [ $nsec ]));
    }

    /**
     * NSEC NXDOMAIN: requires both an NSEC covering the queried name and an NSEC covering the
     * wildcard at the closest encloser. Missing the wildcard proof must fail (fail-closed).
     *
     */
    public function testNsecNxdomain(): void
    {
        /** @var \NetDNS2\RR\NSEC $cover_name */
        $cover_name = \NetDNS2\RR::fromString('m.example.com. 3600 IN NSEC z.example.com. A RRSIG NSEC');

        /** @var \NetDNS2\RR\NSEC $cover_wildcard */
        $cover_wildcard = \NetDNS2\RR::fromString('example.com. 3600 IN NSEC a.example.com. A RRSIG NSEC');

        $this->assertTrue($this->call('proveNsec', 'nx.example.com', 'A', [ $cover_name, $cover_wildcard ]));

        //
        // name covered but no wildcard proof -> must not be accepted
        //
        $this->assertFalse($this->call('proveNsec', 'nx.example.com', 'A', [ $cover_name ]));
    }

    /**
     * NSEC3 NODATA: a matching NSEC3 (owner hash == H(qname)) whose bitmap lacks the type.
     *
     */
    public function testNsec3Nodata(): void
    {
        $hash = $this->validator->nsec3Hash('example.com', 5, 'ab');
        $next = base64_encode(str_repeat("\xff", 20));

        /** @var \NetDNS2\RR\NSEC3 $nsec3 */
        $nsec3 = \NetDNS2\RR::fromString(
            strtolower($hash) . '.example.com. 3600 IN NSEC3 1 0 5 ab ' . $next . ' A RRSIG'
        );

        $this->assertTrue($this->call('proveNsec3', 'example.com', 'MX', [ $nsec3 ]));
        $this->assertFalse($this->call('proveNsec3', 'example.com', 'A', [ $nsec3 ]));
    }

    /**
     * Canonical name ordering (RFC 4034 §6.1): the zone apex sorts before its subdomains,
     * and labels compare as octet strings.
     *
     */
    public function testCanonicalNameCompare(): void
    {
        $this->assertSame(-1, $this->call('canonicalNameCompare', 'example.com', 'a.example.com'));
        $this->assertSame(1, $this->call('canonicalNameCompare', 'b.example.com', 'a.example.com'));
        $this->assertSame(0, $this->call('canonicalNameCompare', 'Example.COM', 'example.com'));
    }

    /**
     * Wildcard owner reconstruction: when the RRSIG labels count is smaller than the owner's,
     * the signed name is "*.<last labels>".
     *
     */
    public function testWildcardOwner(): void
    {
        $name = new \NetDNS2\Data\Domain(\NetDNS2\Data::DATA_TYPE_CANON, 'Host.Example.com');

        $this->assertSame("\x01*\x07example\x03com\x00", $this->call('canonicalName', $name, 2));
        $this->assertSame("\x04host\x07example\x03com\x00", $this->call('canonicalName', $name, 3));
        $this->assertSame("\x04host\x07example\x03com\x00", $this->call('canonicalName', $name));
    }

    /**
     * RFC 4034 §6.2 canonical down-casing: a domain name embedded in the RDATA of a listed
     * type (MX) is lower-cased in the canonical form, and the global flag is reset afterward.
     *
     */
    public function testCanonicalDowncasing(): void
    {
        /** @var \NetDNS2\RR\MX $mx */
        $mx = \NetDNS2\RR::fromString('example.com. 300 IN MX 10 mail.example.com.');

        //
        // force a mixed-case embedded name (simulating a non-intl environment, where the name
        // is not lower-cased on input)
        //
        $exchange = new \ReflectionProperty($mx, 'exchange');
        $domain = $exchange->getValue($mx);

        $value = new \ReflectionProperty($domain, 'm_value');
        $value->setValue($domain, 'Mail.Example.COM');

        $canon = $mx->canonicalRdata();

        $this->assertStringContainsString('mail', $canon);
        $this->assertStringNotContainsString('Mail', $canon);
        $this->assertFalse(\NetDNS2\Data::$canonicalize);
    }
}
