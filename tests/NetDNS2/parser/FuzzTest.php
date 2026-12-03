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
 * Robustness tests: parsing attacker-controlled (malformed) bytes must only ever fail with a
 * catchable \NetDNS2\Exception - never an uncaught Error/TypeError/ValueError, a PHP warning,
 * an infinite loop, or a crash. We build valid packets, then truncate and corrupt them.
 *
 */
class FuzzTest extends \PHPUnit\Framework\TestCase
{
    public function setUp(): void
    {
        //
        // malformed input must be refused with a \NetDNS2\Exception, never with a PHP warning or notice: turn any
        // of them into an \ErrorException, which the tests below report as a failure with its source
        //
        set_error_handler(function(int $_severity, string $_message, string $_file, int $_line): bool
        {
            throw new \ErrorException($_message, 0, $_severity, $_file, $_line);
        });
    }

    public function tearDown(): void
    {
        restore_error_handler();
    }

    /**
     * build a valid response packet carrying a mix of representative RR types.
     *
     */
    private function validPacket(): string
    {
        $req = new \NetDNS2\Packet\Request('example.com.', 'A', 'IN');

        $rrs = [
            'example.com. 300 IN A 192.0.2.1',
            'example.com. 300 IN AAAA 2001:db8::1',
            'example.com. 300 IN MX 10 mail.example.com.',
            'example.com. 300 IN SOA ns.example.com. admin.example.com. 1 2 3 4 5',
            'example.com. 300 IN TXT "hello" "world"',
            'example.com. 300 IN SRV 1 2 443 target.example.com.',
            'example.com. 300 IN NSEC a.example.com. A MX RRSIG NSEC',
            'example.com. 300 IN HTTPS 1 . alpn="h2,h3" port=443',
            'example.com. 300 IN CAA 0 issue "ca.example.net"',
            'example.com. 300 IN TYPE61440 \\# 4 0A000001',
            'example.com. 300 IN SVCB 1 . docpath="a\\,b,c" pvd key12="\\004do53d"',
            'example.com. 300 IN RRSIG TYPE61440 13 2 300 20300101000000 20200101000000 12345 example.com. AAAA',
            'example.com. 300 IN EUI48 00-00-5e-00-53-2a',
            'example.com. 300 IN EUI64 00-00-5e-ef-10-00-00-2a',
            'example.com. 300 IN LOC 42 21 54 N 71 06 18 W -24m 30m',
            'example.com. 300 IN NSEC3 1 1 12 aabbccdd 2vptu5timamqttgl4luu9kg21e0aor3s A RRSIG',
            'example.com. 300 IN IPSECKEY 10 1 2 192.0.2.38 AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==',
            'example.com. 300 IN APL 1:192.168.32.0/21 !1:192.168.38.0/28',
            'example.com. 300 IN WKS 192.0.2.1 6 25 80',
        ];

        foreach($rrs as $line)
        {
            $req->answer[] = \NetDNS2\RR::fromString($line);
        }

        $req->header->ancount = count($req->answer);

        //
        // a TSIG, so its length fields are fuzzed too
        //
        $tsig = new \NetDNS2\RR\TSIG();
        $tsig->factory('fuzz-key', \NetDNS2\RR\TSIG::HMAC_SHA256, base64_encode('fuzz-secret'));

        $req->additional[]    = $tsig;
        $req->header->arcount = 1;

        //
        // the additional section: a DNSKEY of an algorithm with no case (kept as an unknown record), and an OPT holding
        // the newer options and one with no case
        //
        $dnskey  = pack('nCC', 257, 3, 200) . 'abcd';
        $options = pack('nnnn', 20, 4, 28, 65) . pack('nn', 23, 3) . 'abc' . pack('nn', 26, 0) . pack('nnn', 15, 2, 33) . pack('nn', 65001, 1) . 'x';

        $data  = $req->get();
        $data .= "\x00" . pack('nnNn', 48, 1, 300, strlen($dnskey)) . $dnskey;
        $data .= "\x00" . pack('nnNn', 41, 1232, 0, strlen($options)) . $options;

        return substr_replace($data, pack('n', 3), 10, 2);
    }

    /**
     * truncating the packet at every possible length must never crash the parser.
     *
     */
    public function testTruncationIsSafe(): void
    {
        $data = $this->validPacket();
        $len  = strlen($data);

        for ($i = 0; $i <= $len; $i++)
        {
            $slice = substr($data, 0, $i);

            try
            {
                new \NetDNS2\Packet\Response($slice, strlen($slice));

            } catch (\NetDNS2\Exception $e)
            {
                // a catchable library exception is the acceptable failure mode

            } catch (\Throwable $t)
            {
                $this->fail(sprintf('truncation at %d/%d threw %s: %s', $i, $len, get_class($t), $t->getMessage()));
            }
        }

        $this->assertGreaterThan(\NetDNS2\Header::DNS_HEADER_SIZE, $len);
    }

    /**
     * corrupting individual bytes must never crash the parser.
     *
     */
    public function testCorruptionIsSafe(): void
    {
        $data = $this->validPacket();
        $len  = strlen($data);

        $patterns = [ 0x00, 0xff, 0xc0, 0x3f ];

        for ($i = \NetDNS2\Header::DNS_HEADER_SIZE; $i < $len; $i++)
        {
            foreach($patterns as $byte)
            {
                $corrupt    = $data;
                $corrupt[$i] = chr($byte);

                try
                {
                    new \NetDNS2\Packet\Response($corrupt, strlen($corrupt));

                } catch (\NetDNS2\Exception $e)
                {
                    // acceptable

                } catch (\Throwable $t)
                {
                    $this->fail(sprintf('corrupting byte %d to 0x%02x threw %s: %s', $i, $byte, get_class($t), $t->getMessage()));
                }
            }
        }

        $this->assertGreaterThan(\NetDNS2\Header::DNS_HEADER_SIZE, $len);
    }
}
