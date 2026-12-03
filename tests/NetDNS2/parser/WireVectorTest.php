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
 * Known-wire-byte conformance tests using the published RFC 9460 Appendix D SVCB/HTTPS test
 * vectors. A round-trip (encode->decode->encode) can hide a symmetric bug; comparing the
 * encoded RDATA against externally-specified wire bytes cannot.
 *
 */
class WireVectorTest extends \PHPUnit\Framework\TestCase
{
    /**
     * RFC 9460 Appendix D vectors: presentation form => expected RDATA wire hex.
     *
     * @return array<string,array{0:string,1:string}>
     */
    public static function svcbProvider(): array
    {
        return [
            // D.1 AliasMode
            'aliasmode' => [
                'example.com. 300 IN HTTPS 0 foo.example.com.',
                '000003666f6f076578616d706c6503636f6d00',
            ],
            // D.2 ServiceMode, "." target
            'root-target' => [
                'example.com. 300 IN SVCB 1 .',
                '000100',
            ],
            // D.2 ServiceMode with port=53
            'port' => [
                'example.com. 300 IN SVCB 16 foo.example.com. port=53',
                '001003666f6f076578616d706c6503636f6d00000300020035',
            ],
            // D.2 ipv6hint with two addresses
            'ipv6hint' => [
                'example.com. 300 IN SVCB 1 foo.example.com. ipv6hint="2001:db8::1,2001:db8::53:1"',
                '000103666f6f076578616d706c6503636f6d000006002020010db800000000'
                . '00000000000000012001' . '0db8000000000000000000530001',
            ],
        ];
    }

    /**
     * the RDATA NetDNS2 encodes for each vector must equal the RFC 9460 wire bytes.
     *
     * @dataProvider svcbProvider
     */
    public function testSvcbWireFormat(string $_presentation, string $_expected_hex): void
    {
        $rr = \NetDNS2\RR::fromString($_presentation);

        $this->assertSame($_expected_hex, bin2hex($rr->canonicalRdata()),
            sprintf('SVCB/HTTPS RDATA wire bytes must match RFC 9460 for: %s', $_presentation));
    }
}
