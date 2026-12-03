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
 * Known-answer DNSSEC tests using the published RFC 6605 ECDSA P-256 vector. Because the
 * signature was produced by an independent implementation, this validates that NetDNS2's
 * canonical signed-data construction (signedData), key tag, DS digest, and ECDSA
 * verification all match the spec - a self-signed/round-trip test cannot catch a symmetric
 * canonical-form bug, but an external vector can.
 *
 */
class DNSSECVectorTest extends \PHPUnit\Framework\TestCase
{
    private \NetDNS2\DNSSEC\Validator $validator;

    //
    // RFC 6605 Section 6.1 - ECDSA P-256 / SHA-256 worked example
    //
    private const DNSKEY = 'example.net. 3600 IN DNSKEY 257 3 13 '
        . 'GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==';

    private const A = 'www.example.net. 3600 IN A 192.0.2.1';

    private const RRSIG = 'www.example.net. 3600 IN RRSIG A 13 3 3600 20100909100439 20100812100439 55648 example.net. '
        . 'qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==';

    private const DS_DIGEST = 'b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17';
    private const KEY_TAG   = 55648;

    public function setUp(): void
    {
        if (extension_loaded('openssl') == false)
        {
            $this->markTestSkipped('the openssl extension is required for DNSSEC vector tests.');
        }

        $this->validator = new \NetDNS2\DNSSEC\Validator(
            new \NetDNS2\Resolver([ 'nameservers' => [ '127.0.0.1' ] ])
        );
    }

    private function call(string $_method, mixed ...$_args): mixed
    {
        $m = new \ReflectionMethod($this->validator, $_method);

        return $m->invoke($this->validator, ...$_args);
    }

    /**
     * keyTag() must produce the published key tag for the example DNSKEY.
     *
     */
    public function testKeyTag(): void
    {
        /** @var \NetDNS2\RR\DNSKEY $dnskey */
        $dnskey = \NetDNS2\RR::fromString(self::DNSKEY);

        $this->assertSame(self::KEY_TAG, $this->validator->keyTag($dnskey));
    }

    /**
     * dsDigest() must produce the published SHA-256 DS digest for the example DNSKEY.
     *
     */
    public function testDsDigest(): void
    {
        /** @var \NetDNS2\RR\DNSKEY $dnskey */
        $dnskey = \NetDNS2\RR::fromString(self::DNSKEY);

        $dummy      = 0;
        $owner_wire = (new \NetDNS2\Data\Domain(\NetDNS2\Data::DATA_TYPE_CANON, 'example.net'))->encode($dummy);

        $this->assertSame(
            self::DS_DIGEST,
            strtolower($this->validator->dsDigest($dnskey, $owner_wire, \NetDNS2\ENUM\DNSSEC\Digest::SHA256))
        );
    }

    /**
     * the published ECDSA P-256 signature must verify against the canonical signed-data that
     * NetDNS2 builds for the RRset - the core canonical-form / crypto conformance check.
     *
     */
    public function testSignatureVerifies(): void
    {
        /** @var \NetDNS2\RR\DNSKEY $dnskey */
        $dnskey = \NetDNS2\RR::fromString(self::DNSKEY);

        /** @var \NetDNS2\RR\RRSIG $rrsig */
        $rrsig = \NetDNS2\RR::fromString(self::RRSIG);

        /** @var \NetDNS2\RR\A $a */
        $a = \NetDNS2\RR::fromString(self::A);

        $signed_data = $this->call('signedData', $rrsig, [ $a ]);

        $this->assertTrue($this->call('verifySignature', $rrsig, $dnskey, $signed_data),
            'the RFC 6605 P-256 signature must verify against the canonical signed data');
    }

    /**
     * if the signed RRset is altered, the published signature must NOT verify (proves the
     * canonical data actually covers the RDATA, not just that openssl returns true).
     *
     */
    public function testTamperedRRsetFailsVerification(): void
    {
        /** @var \NetDNS2\RR\DNSKEY $dnskey */
        $dnskey = \NetDNS2\RR::fromString(self::DNSKEY);

        /** @var \NetDNS2\RR\RRSIG $rrsig */
        $rrsig = \NetDNS2\RR::fromString(self::RRSIG);

        /** @var \NetDNS2\RR\A $a */
        $a = \NetDNS2\RR::fromString('www.example.net. 3600 IN A 192.0.2.2');     // address changed

        $signed_data = $this->call('signedData', $rrsig, [ $a ]);

        $this->assertFalse($this->call('verifySignature', $rrsig, $dnskey, $signed_data));
    }
}
