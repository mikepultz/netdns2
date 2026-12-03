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
 * test class to exercise the IPSECKEY error paths - the gateway type and algorithm values
 * that RFC 4025 does not define. The valid combinations are round-tripped by
 * ParserTest::testParser(); this covers what happens when they are out of range, on each of
 * the three code paths that has to reject them (rrFromString, rrSet and rrGet).
 *
 */
class IPSECKEYTest extends \PHPUnit\Framework\TestCase
{
    /**
     * the IANA type value for IPSECKEY
     */
    private const TYPE_IPSECKEY = 45;

    /**
     * a valid RSA public key, in the presentation format
     */
    private const KEY = 'AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==';

    /**
     * build a response packet carrying a single IPSECKEY answer with the given RDATA.
     *
     */
    private function packet(string $_rdata): string
    {
        //
        // header: response, qdcount=1, ancount=1
        //
        $data  = pack('n6', 0x1234, 0x8180, 1, 1, 0, 0);

        //
        // question: example.com IPSECKEY IN
        //
        $data .= "\x07example\x03com\x00" . pack('nn', self::TYPE_IPSECKEY, 1);

        //
        // answer: the name is a compression pointer back to the question name at offset 12
        //
        $data .= "\xc0\x0c" . pack('nnN', self::TYPE_IPSECKEY, 1, 300);
        $data .= pack('n', strlen($_rdata)) . $_rdata;

        return $data;
    }

    /**
     * serialize an IPSECKEY whose gateway type or algorithm has been put out of range after
     * it was built, and return the resulting wire data.
     *
     */
    private function wireWithInvalid(string $_property): string
    {
        /** @var \NetDNS2\RR\IPSECKEY $rr */
        $rr = \NetDNS2\RR::fromString('example.com. 300 IN IPSECKEY 10 1 2 192.0.2.38 ' . self::KEY);

        $rr->$_property = 9;

        $request = new \NetDNS2\Packet\Request('example.com', 'IPSECKEY', 'IN');

        $request->answer[]        = $rr;
        $request->header->ancount = 1;

        return $request->get();
    }

    /**
     * a gateway type outside 0-3 must be rejected when parsing a zone file line.
     *
     */
    public function testUndefinedGatewayTypeFromStringThrows(): void
    {
        $this->expectException(\NetDNS2\Exception::class);
        $this->expectExceptionCode(\NetDNS2\ENUM\Error::INT_PARSE_ERROR->value);

        \NetDNS2\RR::fromString('example.com. 300 IN IPSECKEY 10 9 2 . ' . self::KEY);
    }

    /**
     * an algorithm outside 0-2 must be rejected when parsing a zone file line.
     *
     */
    public function testUndefinedAlgorithmFromStringThrows(): void
    {
        $this->expectException(\NetDNS2\Exception::class);
        $this->expectExceptionCode(\NetDNS2\ENUM\Error::INT_INVALID_ALGORITHM->value);

        \NetDNS2\RR::fromString('example.com. 300 IN IPSECKEY 10 1 9 192.0.2.38 ' . self::KEY);
    }

    /**
     * the same gateway type check applies to records read off the wire; rrSet() returns false,
     * which the \NetDNS2\RR constructor turns into a catchable exception.
     *
     */
    public function testUndefinedGatewayTypeOnWireThrows(): void
    {
        $data = $this->packet(pack('CCC', 10, 9, 2));

        $this->expectException(\NetDNS2\Exception::class);
        $this->expectExceptionCode(\NetDNS2\ENUM\Error::INT_PARSE_ERROR->value);

        new \NetDNS2\Packet\Response($data, strlen($data));
    }

    /**
     * and to the algorithm; the gateway here is a well formed IPv4 address, so the record is
     * rejected on the algorithm alone.
     *
     */
    public function testUndefinedAlgorithmOnWireThrows(): void
    {
        $gateway = inet_pton('192.0.2.38');

        $this->assertIsString($gateway);

        $data = $this->packet(pack('CCC', 10, 1, 9) . $gateway);

        $this->expectException(\NetDNS2\Exception::class);
        $this->expectExceptionCode(\NetDNS2\ENUM\Error::INT_PARSE_ERROR->value);

        new \NetDNS2\Packet\Response($data, strlen($data));
    }

    /**
     * an out of range gateway type must not be written to the wire either: rrGet() emits no
     * RDATA at all, rather than a record a peer would have to guess at.
     *
     */
    public function testUndefinedGatewayTypeIsNotSerialized(): void
    {
        $data = $this->wireWithInvalid('gateway_type');

        //
        // the answer is present but carries no RDATA, so reading it back fails cleanly
        //
        $this->assertSame(0, $this->answerRdlength($data));

        $this->expectException(\NetDNS2\Exception::class);
        $this->expectExceptionCode(\NetDNS2\ENUM\Error::INT_PARSE_ERROR->value);

        new \NetDNS2\Packet\Response($data, strlen($data));
    }

    /**
     * the same for an out of range algorithm.
     *
     */
    public function testUndefinedAlgorithmIsNotSerialized(): void
    {
        $data = $this->wireWithInvalid('algorithm');

        $this->assertSame(0, $this->answerRdlength($data));

        $this->expectException(\NetDNS2\Exception::class);
        $this->expectExceptionCode(\NetDNS2\ENUM\Error::INT_PARSE_ERROR->value);

        new \NetDNS2\Packet\Response($data, strlen($data));
    }

    /**
     * read the RDLENGTH of the (single) answer record out of a wire packet: the last two
     * octets of the header, name, type, class and TTL that precede the RDATA.
     *
     */
    private function answerRdlength(string $_data): int
    {
        $val = unpack('n', substr($_data, -2));

        $this->assertNotFalse($val);

        return $val[1];
    }
}
