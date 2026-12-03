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
 * Tests for the 2025-2026 IANA registry additions and for values the library has no definition for: RFC 3597 unknown
 * RR types, unknown algorithm values and EDNS option codes, the new EDNS options, EDE names, and the SVCB docpath and
 * pvd keys.
 *
 */
class RegistryTest extends \PHPUnit\Framework\TestCase
{
    /**
     * parses a single record from its wire form
     *
     * @throws \NetDNS2\Exception
     */
    private function parseWire(string $_wire): \NetDNS2\RR
    {
        $packet           = new \NetDNS2\Packet();
        $packet->rdata    = $_wire;
        $packet->rdlength = strlen($_wire);
        $packet->offset   = 0;

        $rr = \NetDNS2\RR::parse($packet);

        $this->assertNotNull($rr);

        return $rr;
    }

    /**
     * encodes a single record to its wire form
     *
     * @throws \NetDNS2\Exception
     */
    private function toWire(\NetDNS2\RR $_rr): string
    {
        \NetDNS2\Data::$compressed = [];

        $packet = new \NetDNS2\Packet();

        return $_rr->get($packet);
    }

    /**
     * builds a record in wire form, owned by a.example
     */
    private function record(int $_type, string $_rdata, int $_class = 1): string
    {
        return "\x01a\x07example\x00" . pack('nnNn', $_type, $_class, 60, strlen($_rdata)) . $_rdata;
    }

    /**
     * builds a response with one question and the given additional section records
     */
    private function response(string $_additional, int $_arcount): string
    {
        return pack('nnnnnn', 1, 0x8180, 1, 0, 0, $_arcount) . "\x07example\x00" . pack('nn', 1, 1) . $_additional;
    }

    /**
     * builds an OPT record in wire form holding the given option bytes
     */
    private function opt(string $_options): string
    {
        return "\x00" . pack('nnNn', 41, 1232, 0, strlen($_options)) . $_options;
    }

    //
    // RFC 3597 unknown RR types
    //

    /**
     * a type with no class here parses as an unknown record and re-encodes to the same octets
     */
    public function testUnknownTypeFromWire(): void
    {
        $wire = $this->record(61440, "\x01\x02\x03\x04");
        $rr   = $this->parseWire($wire);

        $this->assertInstanceOf(\NetDNS2\RR\UNKNOWN::class, $rr);
        $this->assertSame(61440, $rr->typeValue());
        $this->assertSame('TYPE61440', $rr->typeLabel());
        $this->assertSame('a.example. 60 IN TYPE61440 \# 4 01020304', (string)$rr);
        $this->assertSame($wire, $this->toWire($rr));
    }

    /**
     * a response holding an unknown type no longer fails; the other records parse as usual
     */
    public function testUnknownTypeInResponse(): void
    {
        $data = $this->response($this->record(69, 'abcd') . $this->record(1, "\x01\x02\x03\x04"), 2);
        $res  = new \NetDNS2\Packet\Response($data, strlen($data));

        $this->assertCount(2, $res->additional);
        $this->assertInstanceOf(\NetDNS2\RR\UNKNOWN::class, $res->additional[0]);
        $this->assertInstanceOf(\NetDNS2\RR\A::class, $res->additional[1]);
    }

    /**
     * the RFC 3597 text form round-trips, and a length that doesn't match the data is refused
     */
    public function testUnknownTypeFromText(): void
    {
        foreach([ 'x.example. 300 IN TYPE61440 \# 4 0A000001', 'x.example. 300 IN TYPE54 \# 0' ] as $line)
        {
            $rr   = \NetDNS2\RR::fromString($line);
            $back = $this->parseWire($this->toWire($rr));

            $this->assertInstanceOf(\NetDNS2\RR\UNKNOWN::class, $rr);
            $this->assertSame($line, (string)$rr);
            $this->assertSame($line, (string)$back);
        }

        $this->expectException(\NetDNS2\Exception::class);

        \NetDNS2\RR::fromString('x.example. 300 IN TYPE61440 \# 3 0A000001');
    }

    /**
     * TYPEnnn for a type the library knows is read with that type's own class
     */
    public function testTypeNumberForKnownType(): void
    {
        $rr = \NetDNS2\RR::fromString('x.example. 300 IN TYPE1 192.0.2.1');

        $this->assertInstanceOf(\NetDNS2\RR\A::class, $rr);
        $this->assertSame('x.example. 300 IN A 192.0.2.1', (string)$rr);
    }

    /**
     * a type with a mnemonic but no class keeps the mnemonic and uses the generic RDATA form
     */
    public function testKnownTypeWithoutClass(): void
    {
        $wire = $this->record(\NetDNS2\ENUM\RR\Type::MD->value, "\x01\x02\x03");
        $rr   = $this->parseWire($wire);

        $this->assertInstanceOf(\NetDNS2\RR\UNKNOWN::class, $rr);
        $this->assertSame(\NetDNS2\ENUM\RR\Type::MD, $rr->type);
        $this->assertSame('a.example. 60 IN MD \# 3 010203', (string)$rr);
        $this->assertSame($wire, $this->toWire($rr));
    }

    /**
     * an RRSIG covering a type with no mnemonic re-encodes its type covered field
     */
    public function testRRSIGCoveringUnknownType(): void
    {
        $line = 'x.example. 300 IN RRSIG TYPE61440 13 2 300 20300101000000 20200101000000 12345 example. AAAA';
        $rr   = \NetDNS2\RR::fromString($line);
        $back = $this->parseWire($this->toWire($rr));

        $this->assertInstanceOf(\NetDNS2\RR\RRSIG::class, $back);
        $this->assertSame('TYPE61440', $back->typecovered);
        $this->assertSame((string)$rr, (string)$back);
    }

    //
    // unknown values inside known records
    //

    /**
     * a DNSKEY with an algorithm the library has no case for is kept as an unknown record with its octets intact
     */
    public function testUnknownAlgorithmKeepsRecord(): void
    {
        $wire = $this->record(\NetDNS2\ENUM\RR\Type::DNSKEY->value, pack('nCC', 257, 3, 200) . str_repeat("\x01", 32));
        $rr   = $this->parseWire($wire);

        $this->assertInstanceOf(\NetDNS2\RR\UNKNOWN::class, $rr);
        $this->assertSame(\NetDNS2\ENUM\RR\Type::DNSKEY, $rr->type);
        $this->assertStringStartsWith('a.example. 60 IN DNSKEY \# 36 010103C8', (string)$rr);
        $this->assertSame($wire, $this->toWire($rr));
    }

    /**
     * a malformed record still fails; only an unknown value is kept
     */
    public function testMalformedRecordStillFails(): void
    {
        $this->expectException(\NetDNS2\Exception::class);

        $this->parseWire($this->record(\NetDNS2\ENUM\RR\Type::A->value, "\x01\x02\x03"));
    }

    /**
     * EDNS options with no case, first or later in the record, are kept and re-encoded exactly
     */
    public function testUnknownEdnsOption(): void
    {
        foreach([ pack('nn', 65001, 2) . 'ab' . pack('nnn', 15, 2, 3), pack('nnn', 15, 2, 3) . pack('nn', 0, 1) . 'z' . pack('nn', 3, 0) ] as $options)
        {
            $wire = $this->opt($options);
            $rr   = $this->parseWire($wire);

            $this->assertInstanceOf(\NetDNS2\RR\OPT::class, $rr);
            $this->assertSame($wire, $this->toWire($rr));
        }

        $data = $this->response($this->opt(pack('nn', 26, 0) . pack('nn', 65001, 1) . 'x'), 1);
        $res  = new \NetDNS2\Packet\Response($data, strlen($data));

        /** @var \NetDNS2\RR\OPT $opt */
        $opt = $res->additional[0];

        $this->assertCount(2, $opt->allOptions());
    }

    //
    // new EDNS options
    //

    /**
     * MQTYPE-Query is built by the EDNS helper and parses back with the same types; an odd length stays a generic option
     */
    public function testMQTYPE(): void
    {
        $edns = new \NetDNS2\EDNS();
        $edns->multiple_qtypes(true, [ 'AAAA', 'HTTPS' ]);

        $built = $edns->build(1232);

        $this->assertNotNull($built);

        /** @var \NetDNS2\RR\OPT\MQTYPE $rr */
        $rr = $this->parseWire($this->toWire($built));

        $this->assertInstanceOf(\NetDNS2\RR\OPT\MQTYPE::class, $rr);
        $this->assertSame(\NetDNS2\ENUM\EDNS\Opt::MQTYPEQUERY, $rr->option_code);
        $this->assertSame([ 28, 65 ], $rr->qtypes);
        $this->assertSame('. 0 NONE OPT MQTYPE-QUERY 4 AAAA HTTPS', (string)$rr);

        $response = $this->parseWire($this->opt(pack('nn', 21, 2) . pack('n', 1)));

        $this->assertInstanceOf(\NetDNS2\RR\OPT\MQTYPE::class, $response);
        $this->assertSame(\NetDNS2\ENUM\EDNS\Opt::MQTYPERESPONSE, $response->option_code);

        $odd = $this->parseWire($this->opt(pack('nn', 20, 3) . 'abc'));

        $this->assertNotInstanceOf(\NetDNS2\RR\OPT\MQTYPE::class, $odd);
    }

    /**
     * the filtering text options parse, and their text is quoted and escaped when printed
     */
    public function testFilteringOptions(): void
    {
        $cases = [

            22 => \NetDNS2\RR\OPT\EDETEXTLANG::class,
            23 => \NetDNS2\RR\OPT\FILTERCONTACT::class,
            24 => \NetDNS2\RR\OPT\FILTERORG::class,
            25 => \NetDNS2\RR\OPT\FILTERDB::class
        ];

        foreach($cases as $code => $class)
        {
            $wire = $this->opt(pack('nn', $code, 8) . "a \"b\"\x01cd");

            /** @var \NetDNS2\RR\OPT\TextOption $rr */
            $rr = $this->parseWire($wire);

            $this->assertInstanceOf($class, $rr);
            $this->assertSame("a \"b\"\x01cd", $rr->text);
            $this->assertStringEndsWith(' 8 "a \"b\"\001cd"', (string)$rr);
            $this->assertSame($wire, $this->toWire($rr));
        }
    }

    /**
     * SDE is sent empty; data received with it is ignored
     */
    public function testSDE(): void
    {
        $edns = new \NetDNS2\EDNS();
        $edns->structured_error(true);

        $built = $edns->build(1232);

        $this->assertNotNull($built);
        $this->assertSame(pack('nn', 26, 0), $built->packOption());

        $rr = $this->parseWire($this->opt(pack('nn', 26, 2) . 'xy'));

        $this->assertInstanceOf(\NetDNS2\RR\OPT\SDE::class, $rr);
        $this->assertSame(pack('nn', 26, 0), $rr->packOption());
    }

    /**
     * EDE codes print their IANA name; a code with no name prints only the number
     */
    public function testEDENames(): void
    {
        /** @var \NetDNS2\RR\OPT\EDE $rr */
        $rr = $this->parseWire($this->opt(pack('nnn', 15, 2, 33)));

        $this->assertSame('Negative Trust Anchor', $rr->infoCodeName());
        $this->assertSame('. 0 NONE OPT EDE 2 33 (Negative Trust Anchor) ', (string)$rr);

        /** @var \NetDNS2\RR\OPT\EDE $rr */
        $rr = $this->parseWire($this->opt(pack('nnn', 15, 2, 999)));

        $this->assertSame('', $rr->infoCodeName());
        $this->assertSame('. 0 NONE OPT EDE 2 999 ', (string)$rr);
    }

    //
    // SVCB
    //

    /**
     * the RFC 9953 docpath examples decode to the published text and encode to the published octets
     */
    public function testDocpathVectors(): void
    {
        $vectors = [

            '045f646e73076578616d706c65036f726700004000010000062800 1e0001 03646e73076578616d706c65036f726700 000100030263 6f000a0000' => '_dns.example.org. 1576 IN SVCB 1 dns.example.org. alpn="co" docpath=""',
            '045f646e73076578616d706c65036f726700004000010000005500 220001 03646e73076578616d706c65036f726700 000100030263 6f000a000403646e73' => '_dns.example.org. 85 IN SVCB 1 dns.example.org. alpn="co" docpath="dns"'
        ];

        foreach($vectors as $hex => $text)
        {
            $wire = (string)hex2bin(str_replace(' ', '', $hex));
            $rr   = $this->parseWire($wire);

            $this->assertSame($text, (string)$rr);
            $this->assertSame(bin2hex($wire), bin2hex($this->toWire(\NetDNS2\RR::fromString($text))));
        }
    }

    /**
     * docpath segments with commas round-trip; an empty segment is refused in text and kept generic from the wire
     */
    public function testDocpathSegments(): void
    {
        $line = '_dns.example.org. 300 IN SVCB 1 dns.example.org. alpn="co" docpath="a\,b,c"';
        $rr   = \NetDNS2\RR::fromString($line);

        $this->assertSame($line, (string)$rr);
        $this->assertSame($line, (string)$this->parseWire($this->toWire($rr)));

        $wire = $this->record(64, pack('n', 1) . "\x00" . pack('nn', 10, 4) . "\x02ab\x00");
        $rr   = $this->parseWire($wire);

        $this->assertSame('a.example. 60 IN SVCB 1 . key10="\002ab\000"', (string)$rr);
        $this->assertSame($wire, $this->toWire($rr));

        $this->expectException(\NetDNS2\Exception::class);

        \NetDNS2\RR::fromString('_dns.example.org. 300 IN SVCB 1 dns.example.org. docpath=a,,b');
    }

    /**
     * pvd is a flag; a value on the wire makes the record malformed
     */
    public function testPvd(): void
    {
        $line = 'proxy.example.org. 3600 IN HTTPS 1 . alpn="h3,h2" pvd';
        $rr   = \NetDNS2\RR::fromString($line);

        $this->assertSame($line, (string)$rr);
        $this->assertSame($line, (string)$this->parseWire($this->toWire($rr)));

        $this->expectException(\NetDNS2\Exception::class);

        $this->parseWire($this->record(64, pack('n', 1) . "\x00" . pack('nn', 11, 1) . 'x'));
    }

    /**
     * a key with no name here is kept in the generic keyNNNNN form, from the wire and from text
     */
    public function testGenericSvcbKey(): void
    {
        $wire = $this->record(64, pack('n', 1) . "\x00" . pack('nn', 12, 6) . "\x04do53d" . pack('nn', 9999, 0));
        $rr   = $this->parseWire($wire);

        $this->assertSame('a.example. 60 IN SVCB 1 . key12="\004do53d" key9999=""', (string)$rr);
        $this->assertSame($wire, $this->toWire($rr));

        $line = 'ns.example.net. 300 IN SVCB 1 . key12="\004do53d"';

        $this->assertSame($line, (string)$this->parseWire($this->toWire(\NetDNS2\RR::fromString($line))));
    }

    //
    // limits of the unknown-record fallback
    //

    /**
     * a CLASS value with no case still fails the record; only RDATA values fall back to the generic form
     */
    public function testUnknownClassStillFails(): void
    {
        $this->expectException(\NetDNS2\Exception::class);

        $this->parseWire($this->record(\NetDNS2\ENUM\RR\Type::A->value, "\x01\x02\x03\x04", 1000));
    }

    /**
     * an OPT record is never replaced by an unknown record, whatever its class field (the UDP size) holds
     */
    public function testOptIsNeverUnknown(): void
    {
        $wire = "\x00" . pack('nnNn', 41, 65000, 0, 6) . pack('nn', 65001, 2) . 'ab';
        $rr   = $this->parseWire($wire);

        $this->assertInstanceOf(\NetDNS2\RR\OPT::class, $rr);
        $this->assertSame($wire, $this->toWire($rr));
    }

    /**
     * the type name helpers accept mnemonics and TYPEnnn in any case, and refuse numbers past 65535 and other text
     */
    public function testTypeNameHelpers(): void
    {
        $this->assertSame(1, \NetDNS2\ENUM\RR\Type::valueOf('A'));
        $this->assertSame(61440, \NetDNS2\ENUM\RR\Type::valueOf('type61440'));
        $this->assertSame(65535, \NetDNS2\ENUM\RR\Type::valueOf('TYPE65535'));
        $this->assertSame('A', \NetDNS2\ENUM\RR\Type::labelOf(1));
        $this->assertSame('TYPE61440', \NetDNS2\ENUM\RR\Type::labelOf(61440));

        foreach([ 'TYPE65536', 'TYPE123456', 'TYPE', 'TYPEx', 'NOTATYPE', '' ] as $bad)
        {
            try
            {
                \NetDNS2\ENUM\RR\Type::valueOf($bad);

                $this->fail(sprintf('valueOf("%s") should throw', $bad));

            } catch (\NetDNS2\Exception $e)
            {
                $this->assertSame(\NetDNS2\ENUM\Error::INT_INVALID_TYPE->value, $e->getCode());
            }
        }
    }

    /**
     * an unknown record can be built empty with a type number, and encodes with that number
     */
    public function testBuildUnknownRecord(): void
    {
        $rr       = new \NetDNS2\RR\UNKNOWN(null, 61440);
        $rr->name = new \NetDNS2\Data\Domain(\NetDNS2\Data::DATA_TYPE_CANON, 'x.example');

        $this->assertSame(61440, $rr->typeValue());
        $this->assertSame(\NetDNS2\ENUM\RR\Type::UNKNOWN, $rr->type);
        $this->assertSame('x.example. 86400 IN TYPE61440 \# 0', (string)$rr);
        $this->assertSame('x.example. 86400 IN TYPE61440 \# 0', (string)$this->parseWire($this->toWire($rr)));
    }

    /**
     * the generic RDATA form needs the \# marker, a decimal length, and whole hex octets; hex may be split into words
     */
    public function testGenericRdataSyntax(): void
    {
        $rr = \NetDNS2\RR::fromString('x.example. 300 IN TYPE61440 \# 4 0A00 0001');

        $this->assertSame('x.example. 300 IN TYPE61440 \# 4 0A000001', (string)$rr);

        foreach([ 'TYPE61440 0A000001', 'TYPE61440 \# x 0A', 'TYPE61440 \# 2 0A0', 'TYPE61440 \# 1 ZZ', 'TYPE61440 \#' ] as $bad)
        {
            try
            {
                \NetDNS2\RR::fromString('x.example. 300 IN ' . $bad);

                $this->fail(sprintf('"%s" should be refused', $bad));

            } catch (\NetDNS2\Exception $e)
            {
                $this->assertGreaterThan(0, $e->getCode());
            }
        }
    }

    //
    // questions for types with no case (RFC 3597 section 5)
    //

    /**
     * a query for a TYPEnnn name carries that type number, and a response to it parses with the number kept
     */
    public function testQuestionForUnknownType(): void
    {
        $request = new \NetDNS2\Packet\Request('example.com', 'type61440', 'IN');

        $this->assertSame(\NetDNS2\ENUM\RR\Type::UNKNOWN, $request->question[0]->qtype);
        $this->assertSame(61440, $request->question[0]->typeValue());
        $this->assertSame('TYPE61440', $request->question[0]->typeLabel());

        $request->answer[]        = \NetDNS2\RR::fromString('example.com. 300 IN TYPE61440 \# 1 2A');
        $request->header->qr      = 1;
        $request->header->ancount = 1;

        $data = $request->get();

        $this->assertSame(pack('nn', 61440, 1), substr($data, 12 + 13, 4));

        $response = new \NetDNS2\Packet\Response($data, strlen($data));

        $this->assertSame(61440, $response->question[0]->typeValue());
        $this->assertStringContainsString('example.com. TYPE61440 IN', (string)$response->question[0]);
        $this->assertSame($data, $response->get());
    }

    /**
     * two questions for different types with no case are different questions; a known type keeps its own number
     */
    public function testQuestionTypeNumbers(): void
    {
        $a = new \NetDNS2\Question();
        $b = new \NetDNS2\Question();

        $a->setType(61440);
        $b->setType('TYPE61441');

        $this->assertSame($a->qtype, $b->qtype);
        $this->assertNotSame($a->typeValue(), $b->typeValue());

        $b->setType('TYPE1');

        $this->assertSame(\NetDNS2\ENUM\RR\Type::A, $b->qtype);
        $this->assertSame('A', $b->typeLabel());

        $b->qtype = \NetDNS2\ENUM\RR\Type::MX;

        $this->assertSame(15, $b->typeValue());

        $this->expectException(\NetDNS2\Exception::class);

        $a->setType(65536);
    }

    /**
     * the multiple QTYPEs option accepts TYPEnnn names
     */
    public function testMQTYPEWithTypeNumber(): void
    {
        $edns = new \NetDNS2\EDNS();
        $edns->multiple_qtypes(true, [ 'TYPE61440' ]);

        $built = $edns->build(1232);

        $this->assertNotNull($built);
        $this->assertSame(pack('nnn', 20, 2, 61440), $built->packOption());
    }
}
