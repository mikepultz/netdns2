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
 * Offline tests for resolver-level behaviour that doesn't require network traffic:
 * EDNS(0) auto-padding (RFC 8467) and the CNAME-chasing no-op guards.
 *
 */
class ResolverOfflineTest extends \PHPUnit\Framework\TestCase
{
    /**
     * applyEdnsPadding() must round the serialized query up to a 128-octet block boundary.
     *
     */
    public function testEdnsPaddingRoundsTo128(): void
    {
        $resolver = new \NetDNS2\Resolver([ 'nameservers' => [ '127.0.0.1' ] ]);

        $packet = new \NetDNS2\Packet\Request('example.com', 'A', 'IN');

        \NetDNS2\Data::$compressed = [];

        $method = new \ReflectionMethod($resolver, 'applyEdnsPadding');
        $method->invoke($resolver, $packet);

        \NetDNS2\Data::$compressed = [];
        $wire = $packet->get();

        $this->assertSame(0, strlen($wire) % 128, 'padded query should be a multiple of 128 octets');
        $this->assertGreaterThan(0, strlen($wire));
    }

    /**
     * padding must round to 128 octets regardless of the starting query size (so every
     * residue mod 128 is exercised), and must always result in a non-zero, aligned packet.
     *
     */
    public function testEdnsPaddingAlignsAllSizes(): void
    {
        $resolver = new \NetDNS2\Resolver([ 'nameservers' => [ '127.0.0.1' ] ]);

        $method = new \ReflectionMethod($resolver, 'applyEdnsPadding');

        //
        // vary the qname length so the pre-padding size lands on many different residues
        //
        for ($n = 1; $n <= 60; $n++)
        {
            $name = str_repeat('a', $n) . '.example.com';     // single label kept under 63 octets

            $packet = new \NetDNS2\Packet\Request($name, 'A', 'IN');

            \NetDNS2\Data::$compressed = [];
            $method->invoke($resolver, $packet);

            \NetDNS2\Data::$compressed = [];
            $size = strlen($packet->get());

            $this->assertSame(0, $size % 128, sprintf('qname length %d should pad to a 128-octet boundary', $n));
        }
    }

    /**
     * applyEdnsPadding() serializes the request once to measure it; that must not leave the
     * packet offset advanced, or the real serialization in sendPacket() records every
     * compression target too high and emits pointers past the end of the packet.
     *
     * A TSIG-signed query is the case that shows it: the TSIG owner name compresses against
     * the question name.
     *
     */
    public function testEdnsPaddingDoesNotCorruptCompressionPointers(): void
    {
        $resolver = new \NetDNS2\Resolver([ 'nameservers' => [ '127.0.0.1' ] ]);

        $packet = new \NetDNS2\Packet\Request('www.example.com', 'A', 'IN');

        //
        // an auth signature is added to the additional section before the OPT record, the
        // same order \NetDNS2\Resolver::query() builds it in
        //
        $packet->additional[]    = \NetDNS2\RR::fromString('key.example.com. TSIG hmac-sha256. 0 300 0 AAAA 0 0');
        $packet->header->arcount = count($packet->additional);

        $method = new \ReflectionMethod($resolver, 'applyEdnsPadding');
        $method->invoke($resolver, $packet);

        //
        // serialize exactly the way sendPacket() does - get() clears the compression table
        // itself, so nothing is reset here
        //
        $wire = $packet->get();

        $this->assertSame(0, strlen($wire) % 128, 'padded query should be a multiple of 128 octets');

        //
        // the TSIG owner name must still resolve back to its full value; a stale offset makes
        // its compression pointer aim past the end of the packet
        //
        $response = new \NetDNS2\Packet\Response($wire, strlen($wire));

        $tsig = null;

        foreach($response->additional as $rr)
        {
            if ($rr instanceof \NetDNS2\RR\TSIG)
            {
                $tsig = $rr;
                break;
            }
        }

        $this->assertNotNull($tsig, 'the TSIG record should survive the round trip');
        $this->assertSame('key.example.com', (string)$tsig->name);
    }

    /**
     * chaseCNAME() must be a no-op when the requested type is already in the answer.
     *
     */
    public function testCnameChaseNoOpWhenTypePresent(): void
    {
        $resolver = new \NetDNS2\Resolver([ 'nameservers' => [ '127.0.0.1' ] ]);

        $req = new \NetDNS2\Packet\Request('example.com.', 'A', 'IN');
        $req->answer[]        = \NetDNS2\RR::fromString('example.com. 300 IN A 192.0.2.1');
        $req->header->ancount = 1;

        $data     = $req->get();
        $response = new \NetDNS2\Packet\Response($data, strlen($data));

        $method = new \ReflectionMethod($resolver, 'chaseCNAME');
        $method->invoke($resolver, $response, \NetDNS2\ENUM\RR\Type::A->value, 'IN');

        $this->assertCount(1, $response->answer);
    }

    /**
     * chaseCNAME() must be a no-op when the answer contains no CNAME to follow.
     *
     */
    public function testCnameChaseNoOpWithoutCname(): void
    {
        $resolver = new \NetDNS2\Resolver([ 'nameservers' => [ '127.0.0.1' ] ]);

        $req = new \NetDNS2\Packet\Request('example.com.', 'A', 'IN');
        $req->answer[]        = \NetDNS2\RR::fromString('example.com. 300 IN TXT "no cname here"');
        $req->header->ancount = 1;

        $data     = $req->get();
        $response = new \NetDNS2\Packet\Response($data, strlen($data));

        $method = new \ReflectionMethod($resolver, 'chaseCNAME');
        $method->invoke($resolver, $response, \NetDNS2\ENUM\RR\Type::A->value, 'IN');

        $this->assertCount(1, $response->answer);
    }

    /**
     * the OPT that padding adds goes before a TSIG already in the additional section, which has to stay last
     *
     */
    public function testEdnsPaddingKeepsTsigLast(): void
    {
        $resolver = new \NetDNS2\Resolver([ 'nameservers' => [ '127.0.0.1' ] ]);

        $tsig = new \NetDNS2\RR\TSIG();
        $tsig->factory('test-key', \NetDNS2\RR\TSIG::HMAC_SHA256, base64_encode('test-secret'));

        $packet = new \NetDNS2\Packet\Request('example.com', 'A', 'IN');
        $packet->additional[]    = $tsig;
        $packet->header->arcount = 1;

        \NetDNS2\Data::$compressed = [];

        (new \ReflectionMethod($resolver, 'applyEdnsPadding'))->invoke($resolver, $packet);

        $this->assertCount(2, $packet->additional);
        $this->assertInstanceOf(\NetDNS2\RR\OPT::class, $packet->additional[0]);
        $this->assertSame($tsig, $packet->additional[1]);
    }
}
