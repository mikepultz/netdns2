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
 * test class to exercise truncated EUI48/EUI64 wire parsing (audit finding M1)
 *
 */
class EUITest extends \PHPUnit\Framework\TestCase
{
    /**
     * function to test that a truncated EUI48 record fails with a catchable
     * \NetDNS2\Exception rather than an uncaught ValueError.
     *
     * A valid EUI48 carries 6 octets; here we supply only 3, which makes unpack('C6', ...)
     * return false. Before the fix this reached vsprintf() with too few arguments and threw
     * a raw ValueError that callers catching \NetDNS2\Exception would not catch.
     *
     */
    public function testTruncatedEUI48Rejected(): void
    {
        //
        // header: response, qdcount=1, ancount=1
        //
        $data  = pack('n6', 0x1234, 0x8180, 1, 1, 0, 0);

        //
        // question: root name, QTYPE=A(1), QCLASS=IN(1)
        //
        $data .= "\x00" . pack('nn', 1, 1);

        //
        // answer: root name, TYPE=EUI48(108), CLASS=IN(1), TTL=300, RDLENGTH=3, 3 rdata bytes
        //
        $data .= "\x00" . pack('nnNn', 108, 1, 300, 3) . "\x01\x02\x03";

        $this->expectException(\NetDNS2\Exception::class);
        $this->expectExceptionCode(\NetDNS2\ENUM\Error::INT_PARSE_ERROR->value);

        new \NetDNS2\Packet\Response($data, strlen($data));
    }

    /**
     * the same for EUI64: 3 octets where 8 are required must be refused
     *
     */
    public function testTruncatedEUI64Rejected(): void
    {
        $data  = pack('n6', 0x1234, 0x8180, 1, 1, 0, 0);
        $data .= "\x07example\x03com\x00" . pack('nn', 109, 1);
        $data .= "\xc0\x0c" . pack('nnNn', 109, 1, 300, 3) . "\x01\x02\x03";

        $this->expectException(\NetDNS2\Exception::class);

        new \NetDNS2\Packet\Response($data, strlen($data));
    }

    /**
     * an EUI48 record one octet longer than 6, or an EUI64 one octet longer than 8, is malformed too
     *
     */
    public function testOverlongEUIRejected(): void
    {
        foreach([ 108 => 7, 109 => 9 ] as $type => $length)
        {
            $data  = pack('n6', 0x1234, 0x8180, 1, 1, 0, 0);
            $data .= "\x07example\x03com\x00" . pack('nn', $type, 1);
            $data .= "\xc0\x0c" . pack('nnNn', $type, 1, 300, $length) . str_repeat("\x01", $length);

            try
            {
                new \NetDNS2\Packet\Response($data, strlen($data));

                $this->fail(sprintf('an RR type %d record of %d octets should be refused', $type, $length));

            } catch (\NetDNS2\Exception $e)
            {
                $this->assertGreaterThan(0, $e->getCode());
            }
        }
    }
}
