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
 * A Resolver that serves one canned DNSKEY response (no network), used to drive the DNSSEC
 * Validator's chain walk offline.
 *
 */
class MockDnskeyResolver extends \NetDNS2\Resolver
{
    public \NetDNS2\Packet\Response $dnskey_response;

    /**
     * the response for DS queries; null answers them with an exception
     */
    public ?\NetDNS2\Packet\Response $ds_response = null;

    /**
     * DNSKEY responses for other zones, by lower-case zone name without the trailing dot
     *
     * @var array<string,\NetDNS2\Packet\Response>
     */
    public array $dnskey_by_zone = [];

    protected function sendPacket(\NetDNS2\Packet\Request $_request, bool $_use_tcp = false): \NetDNS2\Packet\Response
    {
        $zone = strtolower(rtrim((string)$_request->question[0]->qname, '.'));

        if ( ($_request->question[0]->qtype == \NetDNS2\ENUM\RR\Type::DNSKEY) && (isset($this->dnskey_by_zone[$zone]) == true) )
        {
            return $this->dnskey_by_zone[$zone];
        }

        if ($_request->question[0]->qtype == \NetDNS2\ENUM\RR\Type::DS)
        {
            if (is_null($this->ds_response) == true)
            {
                throw new \NetDNS2\Exception('no DS response configured.', \NetDNS2\ENUM\Error::INT_FAILED_SOCKET);
            }

            return $this->ds_response;
        }

        return $this->dnskey_response;
    }
}

/**
 * End-to-end DNSSEC chain validation, fully offline: a KSK/ZSK are generated, an RRset and the
 * DNSKEY RRset are signed, a DS is built as the trust anchor, and validate() walks the whole
 * chain (RRSIG -> ZSK -> RRSIG(DNSKEY) -> KSK -> DS anchor) using a mock resolver. We anchor at
 * the root zone so the chain terminates at the configured trust anchor without a DS query.
 *
 */
class DNSSECChainTest extends \PHPUnit\Framework\TestCase
{
    private MockDnskeyResolver $resolver;
    private \NetDNS2\DNSSEC\Validator $validator;
    private \OpenSSLAsymmetricKey $key;

    public function setUp(): void
    {
        if (extension_loaded('openssl') == false)
        {
            $this->markTestSkipped('the openssl extension is required for DNSSEC chain tests.');
        }

        $this->resolver  = new MockDnskeyResolver([ 'nameservers' => [ '127.0.0.1' ] ]);
        $this->validator = new \NetDNS2\DNSSEC\Validator($this->resolver);

        $res = openssl_pkey_new([ 'private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048 ]);
        $this->assertNotFalse($res);
        $this->key = $res;
    }

    private function call(string $_method, mixed ...$_args): mixed
    {
        $m = new \ReflectionMethod($this->validator, $_method);

        return $m->invoke($this->validator, ...$_args);
    }

    /**
     * the RFC 3110 RSA public-key field (1-octet exponent length, exponent, modulus), base64.
     *
     */
    private function dnskeyKeyField(): string
    {
        $d = openssl_pkey_get_details($this->key);
        $this->assertNotFalse($d);

        return base64_encode(chr(strlen($d['rsa']['e']) & 0xff) . $d['rsa']['e'] . $d['rsa']['n']);
    }

    /**
     * build an RRSIG covering $_rrset, signed (RSA/SHA-256) with the test key.
     *
     * @param list<\NetDNS2\RR> $_rrset
     */
    private function sign(string $_type_covered, array $_rrset, int $_keytag, string $_owner = '.', int $_labels = 0, string $_signer = '.'): \NetDNS2\RR\RRSIG
    {
        $exp   = gmdate('YmdHis', time() + 86400);
        $incep = gmdate('YmdHis', time() - 86400);

        /** @var \NetDNS2\RR\RRSIG $rrsig */
        $rrsig = \NetDNS2\RR::fromString(
            sprintf('%s 300 IN RRSIG %s 8 %d 300 %s %s %d %s AAAA', $_owner, $_type_covered, $_labels, $exp, $incep, $_keytag, $_signer)
        );

        $signed_data = $this->call('signedData', $rrsig, $_rrset);

        $sig = '';
        $this->assertTrue(openssl_sign($signed_data, $sig, $this->key, OPENSSL_ALGO_SHA256));

        $rrsig->signature = base64_encode($sig);

        return $rrsig;
    }

    /**
     * @param list<\NetDNS2\RR> $_rrs       the answer section
     * @param list<\NetDNS2\RR> $_authority the authority section
     */
    private function response(array $_rrs, string $_qname = '.', string $_qtype = 'DNSKEY', array $_authority = []): \NetDNS2\Packet\Response
    {
        $req = new \NetDNS2\Packet\Request($_qname, $_qtype, 'IN');

        foreach($_rrs as $rr)
        {
            $req->answer[] = $rr;
        }
        foreach($_authority as $rr)
        {
            $req->authority[] = $rr;
        }

        $req->header->qr      = 1;
        $req->header->ancount = count($req->answer);
        $req->header->nscount = count($req->authority);

        $data = $req->get();

        return new \NetDNS2\Packet\Response($data, strlen($data));
    }

    /**
     * a correctly-signed chain anchored at the root trust anchor must validate as SECURE.
     *
     */
    public function testValidChainIsSecure(): void
    {
        $keyfield = $this->dnskeyKeyField();

        /** @var \NetDNS2\RR\DNSKEY $ksk */
        $ksk = \NetDNS2\RR::fromString('. 3600 IN DNSKEY 257 3 8 ' . $keyfield);   // SEP (KSK)
        /** @var \NetDNS2\RR\DNSKEY $zsk */
        $zsk = \NetDNS2\RR::fromString('. 3600 IN DNSKEY 256 3 8 ' . $keyfield);   // ZSK

        $ksk_tag = $this->validator->keyTag($ksk);
        $zsk_tag = $this->validator->keyTag($zsk);

        //
        // the answer RRset (root TXT), signed by the ZSK
        //
        /** @var \NetDNS2\RR\TXT $txt */
        $txt       = \NetDNS2\RR::fromString('. 300 IN TXT "chain-test"');
        $txt_rrsig = $this->sign('TXT', [ $txt ], $zsk_tag);

        //
        // the DNSKEY RRset, signed by the KSK
        //
        $dnskey_rrsig = $this->sign('DNSKEY', [ $ksk, $zsk ], $ksk_tag);

        //
        // the resolver serves the signed DNSKEY RRset for the chain walk
        //
        $this->resolver->dnskey_response = $this->response([ $ksk, $zsk, $dnskey_rrsig ]);

        //
        // trust anchor: the DS of the KSK at the root
        //
        $dummy      = 0;
        $owner_wire = (new \NetDNS2\Data\Domain(\NetDNS2\Data::DATA_TYPE_CANON, ''))->encode($dummy);
        $digest     = $this->validator->dsDigest($ksk, $owner_wire, \NetDNS2\ENUM\DNSSEC\Digest::SHA256);

        /** @var \NetDNS2\RR\DS $ds */
        $ds = \NetDNS2\RR::fromString(sprintf('. 0 IN DS %d 8 2 %s', $ksk_tag, $digest));
        $this->validator->addTrustAnchor($ds);

        //
        // validate the answer
        //
        $answer = $this->response([ $txt, $txt_rrsig ], '.', 'TXT');

        $this->assertSame(\NetDNS2\ENUM\DNSSEC\State::SECURE, $this->validator->state($answer));
    }

    /**
     * the same chain with a wrong trust anchor digest must be BOGUS (the chain doesn't reach
     * the anchor).
     *
     */
    public function testWrongAnchorIsBogus(): void
    {
        $keyfield = $this->dnskeyKeyField();

        /** @var \NetDNS2\RR\DNSKEY $ksk */
        $ksk = \NetDNS2\RR::fromString('. 3600 IN DNSKEY 257 3 8 ' . $keyfield);
        /** @var \NetDNS2\RR\DNSKEY $zsk */
        $zsk = \NetDNS2\RR::fromString('. 3600 IN DNSKEY 256 3 8 ' . $keyfield);

        $ksk_tag = $this->validator->keyTag($ksk);
        $zsk_tag = $this->validator->keyTag($zsk);

        /** @var \NetDNS2\RR\TXT $txt */
        $txt       = \NetDNS2\RR::fromString('. 300 IN TXT "chain-test"');
        $txt_rrsig = $this->sign('TXT', [ $txt ], $zsk_tag);

        $dnskey_rrsig = $this->sign('DNSKEY', [ $ksk, $zsk ], $ksk_tag);

        $this->resolver->dnskey_response = $this->response([ $ksk, $zsk, $dnskey_rrsig ]);

        //
        // trust anchor with the correct key tag but a WRONG digest
        //
        /** @var \NetDNS2\RR\DS $ds */
        $ds = \NetDNS2\RR::fromString(sprintf('. 0 IN DS %d 8 2 %s', $ksk_tag, str_repeat('00', 32)));
        $this->validator->addTrustAnchor($ds);

        $answer = $this->response([ $txt, $txt_rrsig ], '.', 'TXT');

        $this->assertSame(\NetDNS2\ENUM\DNSSEC\State::BOGUS, $this->validator->state($answer));
    }

    /**
     * build the signed root keys, serve them, and install the root trust anchor; returns the ZSK key tag.
     *
     */
    private function signedRoot(): int
    {
        $keyfield = $this->dnskeyKeyField();

        /** @var \NetDNS2\RR\DNSKEY $ksk */
        $ksk = \NetDNS2\RR::fromString('. 3600 IN DNSKEY 257 3 8 ' . $keyfield);
        /** @var \NetDNS2\RR\DNSKEY $zsk */
        $zsk = \NetDNS2\RR::fromString('. 3600 IN DNSKEY 256 3 8 ' . $keyfield);

        $ksk_tag = $this->validator->keyTag($ksk);

        $this->resolver->dnskey_response = $this->response([ $ksk, $zsk, $this->sign('DNSKEY', [ $ksk, $zsk ], $ksk_tag) ]);

        $dummy  = 0;
        $digest = $this->validator->dsDigest($ksk, (new \NetDNS2\Data\Domain(\NetDNS2\Data::DATA_TYPE_CANON, ''))->encode($dummy), \NetDNS2\ENUM\DNSSEC\Digest::SHA256);

        /** @var \NetDNS2\RR\DS $ds */
        $ds = \NetDNS2\RR::fromString(sprintf('. 0 IN DS %d 8 2 %s', $ksk_tag, $digest));
        $this->validator->addTrustAnchor($ds);

        return $this->validator->keyTag($zsk);
    }

    /**
     * an unsigned answer below a delegation that the signed root proves to be insecure (a signed NSEC
     * for "com" with NS set and DS clear) is INSECURE.
     *
     */
    public function testProvenInsecureDelegation(): void
    {
        $zsk_tag = $this->signedRoot();

        /** @var \NetDNS2\RR\NSEC $nsec */
        $nsec       = \NetDNS2\RR::fromString('com. 300 IN NSEC net. NS RRSIG NSEC');
        $nsec_rrsig = $this->sign('NSEC', [ $nsec ], $zsk_tag, 'com.', 1);

        $this->resolver->ds_response = $this->response([], 'com', 'DS', [ $nsec, $nsec_rrsig ]);

        /** @var \NetDNS2\RR\A $a */
        $a = \NetDNS2\RR::fromString('example.com. 300 IN A 192.0.2.1');

        $this->assertSame(\NetDNS2\ENUM\DNSSEC\State::INSECURE, $this->validator->state($this->response([ $a ], 'example.com', 'A')));
    }

    /**
     * the same unsigned answer is BOGUS when the DS response carries no denial records.
     *
     */
    public function testUnprovenUnsignedAnswerIsBogus(): void
    {
        $this->signedRoot();

        /** @var \NetDNS2\RR\A $a */
        $a = \NetDNS2\RR::fromString('example.com. 300 IN A 192.0.2.1');

        $this->resolver->ds_response = $this->response([], 'com', 'DS');

        $this->assertSame(\NetDNS2\ENUM\DNSSEC\State::BOGUS, $this->validator->state($this->response([ $a ], 'example.com', 'A')));
    }

    /**
     * the same unsigned answer is BOGUS when the signed NSEC says the delegation is signed (DS set).
     *
     */
    public function testSignedDelegationUnsignedAnswerIsBogus(): void
    {
        $zsk_tag = $this->signedRoot();

        /** @var \NetDNS2\RR\A $a */
        $a      = \NetDNS2\RR::fromString('example.com. 300 IN A 192.0.2.1');
        $answer = $this->response([ $a ], 'example.com', 'A');

        /** @var \NetDNS2\RR\NSEC $nsec */
        $nsec       = \NetDNS2\RR::fromString('com. 300 IN NSEC net. NS DS RRSIG NSEC');
        $nsec_rrsig = $this->sign('NSEC', [ $nsec ], $zsk_tag, 'com.', 1);

        $this->resolver->ds_response = $this->response([], 'com', 'DS', [ $nsec, $nsec_rrsig ]);

        $this->assertSame(\NetDNS2\ENUM\DNSSEC\State::BOGUS, $this->validator->state($answer));
    }

    /**
     * a record parsed from the wire, so a value this library doesn't know (an algorithm, a digest type) is kept as an
     * unknown record, as it would be in a real response
     *
     */
    private function wireRecord(string $_owner_wire, int $_type, string $_rdata): \NetDNS2\RR
    {
        $packet           = new \NetDNS2\Packet();
        $packet->rdata    = $_owner_wire . pack('nnNn', $_type, 1, 3600, strlen($_rdata)) . $_rdata;
        $packet->rdlength = strlen($packet->rdata);
        $packet->offset   = 0;

        $rr = \NetDNS2\RR::parse($packet);

        $this->assertInstanceOf(\NetDNS2\RR\UNKNOWN::class, $rr);

        return $rr;
    }

    /**
     * during an algorithm rollover the DNSKEY RRset holds a key of an algorithm this library doesn't know; the RRset is
     * still signed as a whole, so the chain must validate with that key included.
     *
     */
    public function testDnskeySetWithUnknownAlgorithmIsSecure(): void
    {
        $keyfield = $this->dnskeyKeyField();

        /** @var \NetDNS2\RR\DNSKEY $ksk */
        $ksk = \NetDNS2\RR::fromString('. 3600 IN DNSKEY 257 3 8 ' . $keyfield);
        /** @var \NetDNS2\RR\DNSKEY $zsk */
        $zsk = \NetDNS2\RR::fromString('. 3600 IN DNSKEY 256 3 8 ' . $keyfield);

        $new = $this->wireRecord("\x00", \NetDNS2\ENUM\RR\Type::DNSKEY->value, pack('nCC', 257, 3, 200) . str_repeat("\x2a", 64));

        $ksk_tag = $this->validator->keyTag($ksk);

        $this->resolver->dnskey_response = $this->response([ $ksk, $zsk, $new, $this->sign('DNSKEY', [ $ksk, $zsk, $new ], $ksk_tag) ]);

        $dummy  = 0;
        $digest = $this->validator->dsDigest($ksk, (new \NetDNS2\Data\Domain(\NetDNS2\Data::DATA_TYPE_CANON, ''))->encode($dummy), \NetDNS2\ENUM\DNSSEC\Digest::SHA256);

        /** @var \NetDNS2\RR\DS $ds */
        $ds = \NetDNS2\RR::fromString(sprintf('. 0 IN DS %d 8 2 %s', $ksk_tag, $digest));
        $this->validator->addTrustAnchor($ds);

        /** @var \NetDNS2\RR\TXT $txt */
        $txt    = \NetDNS2\RR::fromString('. 300 IN TXT "rollover"');
        $answer = $this->response([ $txt, $this->sign('TXT', [ $txt ], $this->validator->keyTag($zsk)) ], '.', 'TXT');

        $this->assertSame(\NetDNS2\ENUM\DNSSEC\State::SECURE, $this->validator->state($answer));
    }

    /**
     * the same at the parent: the DS RRset for a child holds a DS of an algorithm this library doesn't know, next to
     * the DS for the child's key; the DS RRset signature must still verify.
     *
     */
    public function testDsSetWithUnknownAlgorithmIsSecure(): void
    {
        $root_zsk_tag = $this->signedRoot();
        $keyfield     = $this->dnskeyKeyField();

        /** @var \NetDNS2\RR\DNSKEY $ksk */
        $ksk = \NetDNS2\RR::fromString('example. 3600 IN DNSKEY 257 3 8 ' . $keyfield);
        /** @var \NetDNS2\RR\DNSKEY $zsk */
        $zsk = \NetDNS2\RR::fromString('example. 3600 IN DNSKEY 256 3 8 ' . $keyfield);

        $ksk_tag = $this->validator->keyTag($ksk);

        $this->resolver->dnskey_by_zone['example'] = $this->response(
            [ $ksk, $zsk, $this->sign('DNSKEY', [ $ksk, $zsk ], $ksk_tag, 'example.', 1, 'example.') ], 'example', 'DNSKEY'
        );

        //
        // the child's DS, plus a DS for a key of an unknown algorithm, signed together by the root
        //
        $dummy  = 0;
        $digest = $this->validator->dsDigest($ksk, (new \NetDNS2\Data\Domain(\NetDNS2\Data::DATA_TYPE_CANON, 'example'))->encode($dummy), \NetDNS2\ENUM\DNSSEC\Digest::SHA256);

        /** @var \NetDNS2\RR\DS $ds */
        $ds  = \NetDNS2\RR::fromString(sprintf('example. 3600 IN DS %d 8 2 %s', $ksk_tag, $digest));
        $new = $this->wireRecord("\x07example\x00", \NetDNS2\ENUM\RR\Type::DS->value, pack('nCC', 4321, 200, 2) . str_repeat("\x2a", 32));

        $this->resolver->ds_response = $this->response([ $ds, $new, $this->sign('DS', [ $ds, $new ], $root_zsk_tag, 'example.', 1) ], 'example', 'DS');

        /** @var \NetDNS2\RR\TXT $txt */
        $txt    = \NetDNS2\RR::fromString('example. 300 IN TXT "rollover"');
        $answer = $this->response([ $txt, $this->sign('TXT', [ $txt ], $this->validator->keyTag($zsk), 'example.', 1, 'example.') ], 'example', 'TXT');

        $this->assertSame(\NetDNS2\ENUM\DNSSEC\State::SECURE, $this->validator->state($answer));
    }

    /**
     * a signed RRset of a type with no mnemonic, asked for by its TYPEnnn name, validates, and fails once its data is
     * changed.
     *
     */
    public function testUnknownTypeRRsetIsSecure(): void
    {
        $zsk_tag = $this->signedRoot();

        $rr    = \NetDNS2\RR::fromString('. 300 IN TYPE61440 \# 4 0A000001');
        $rrsig = $this->sign('TYPE61440', [ $rr ], $zsk_tag);

        $this->assertSame(\NetDNS2\ENUM\DNSSEC\State::SECURE, $this->validator->state($this->response([ $rr, $rrsig ], '.', 'TYPE61440')));

        $changed = \NetDNS2\RR::fromString('. 300 IN TYPE61440 \# 4 0A000002');

        $this->assertSame(\NetDNS2\ENUM\DNSSEC\State::BOGUS, $this->validator->state($this->response([ $changed, $rrsig ], '.', 'TYPE61440')));
    }

    /**
     * serves the signed DS RRset for "example" (signed by the root ZSK) holding the given DS records
     *
     * @param list<\NetDNS2\RR> $_ds
     */
    private function serveExampleDs(array $_ds, int $_root_zsk_tag): void
    {
        $this->resolver->ds_response = $this->response(array_merge($_ds, [ $this->sign('DS', $_ds, $_root_zsk_tag, 'example.', 1) ]), 'example', 'DS');
    }

    /**
     * RFC 4035 section 5.2: a zone whose validated DS RRset lists only algorithms this library can't verify (ED448
     * here) is INSECURE, and its ED448-signed answer is reported that way instead of BOGUS.
     *
     */
    public function testUnsupportedAlgorithmZoneIsInsecure(): void
    {
        $root_zsk_tag = $this->signedRoot();

        /** @var \NetDNS2\RR\DS $ds */
        $ds = \NetDNS2\RR::fromString('example. 3600 IN DS 1234 16 2 ' . str_repeat('AB', 32));
        $this->serveExampleDs([ $ds ], $root_zsk_tag);

        $txt   = \NetDNS2\RR::fromString('example. 300 IN TXT "ed448"');
        $rrsig = \NetDNS2\RR::fromString('example. 300 IN RRSIG TXT 16 1 300 20300101000000 20200101000000 1234 example. ' . base64_encode(str_repeat("\x01", 114)));

        $this->assertSame(\NetDNS2\ENUM\DNSSEC\State::INSECURE, $this->validator->state($this->response([ $txt, $rrsig ], 'example', 'TXT')));
    }

    /**
     * the same answer is BOGUS when the zone's DS RRset lists a supported algorithm: changing the signature's
     * algorithm field can't turn a signed zone insecure
     *
     */
    public function testUnsupportedSignatureInSupportedZoneIsBogus(): void
    {
        $root_zsk_tag = $this->signedRoot();

        /** @var \NetDNS2\RR\DS $ds */
        $ds = \NetDNS2\RR::fromString('example. 3600 IN DS 1234 8 2 ' . str_repeat('AB', 32));
        $this->serveExampleDs([ $ds ], $root_zsk_tag);

        $txt   = \NetDNS2\RR::fromString('example. 300 IN TXT "ed448"');
        $rrsig = \NetDNS2\RR::fromString('example. 300 IN RRSIG TXT 16 1 300 20300101000000 20200101000000 1234 example. ' . base64_encode(str_repeat("\x01", 114)));

        $this->assertSame(\NetDNS2\ENUM\DNSSEC\State::BOGUS, $this->validator->state($this->response([ $txt, $rrsig ], 'example', 'TXT')));
    }

    /**
     * a trust anchor for a zone below the root ends the chain at that zone: no DS is asked for, and no root anchor is
     * needed. An anchor that doesn't match the zone's key is not accepted.
     *
     */
    public function testNonRootTrustAnchor(): void
    {
        $keyfield = $this->dnskeyKeyField();

        /** @var \NetDNS2\RR\DNSKEY $ksk */
        $ksk = \NetDNS2\RR::fromString('internal. 3600 IN DNSKEY 257 3 8 ' . $keyfield);
        /** @var \NetDNS2\RR\DNSKEY $zsk */
        $zsk = \NetDNS2\RR::fromString('internal. 3600 IN DNSKEY 256 3 8 ' . $keyfield);

        $ksk_tag = $this->validator->keyTag($ksk);

        $this->resolver->dnskey_by_zone['internal'] = $this->response(
            [ $ksk, $zsk, $this->sign('DNSKEY', [ $ksk, $zsk ], $ksk_tag, 'internal.', 1, 'internal.') ], 'internal', 'DNSKEY'
        );

        /** @var \NetDNS2\RR\TXT $txt */
        $txt    = \NetDNS2\RR::fromString('internal. 300 IN TXT "split horizon"');
        $answer = $this->response([ $txt, $this->sign('TXT', [ $txt ], $this->validator->keyTag($zsk), 'internal.', 1, 'internal.') ], 'internal', 'TXT');

        /** @var \NetDNS2\RR\DS $wrong */
        $wrong = \NetDNS2\RR::fromString(sprintf('internal. 0 IN DS %d 8 2 %s', $ksk_tag, str_repeat('00', 32)));
        $this->validator->addTrustAnchor($wrong);

        $this->assertSame(\NetDNS2\ENUM\DNSSEC\State::BOGUS, $this->validator->state($answer), 'a non-matching anchor must not be accepted');

        $this->validator->addTrustAnchor($ksk);

        $this->assertSame(\NetDNS2\ENUM\DNSSEC\State::SECURE, $this->validator->state($answer));
    }

    /**
     * an answer at a literal wildcard owner ("*.example") is not a wildcard expansion: RFC 4034 section 3.1.3 leaves
     * the "*" label out of the RRSIG labels count
     *
     */
    public function testAnswerAtWildcardOwnerIsSecure(): void
    {
        $zsk_tag = $this->signedRoot();

        $txt = \NetDNS2\RR::fromString('*. 300 IN TXT "literal wildcard"');

        $this->assertSame(\NetDNS2\ENUM\DNSSEC\State::SECURE,
            $this->validator->state($this->response([ $txt, $this->sign('TXT', [ $txt ], $zsk_tag, '*.', 0) ], '*', 'TXT')));
    }

    /**
     * zone ancestry is decided on labels: a label holding an escaped period does not make a name part of the zone its
     * text ends with
     *
     */
    public function testZoneAncestryUsesLabels(): void
    {
        $this->assertTrue((bool)$this->call('inZone', 'www.example.com', 'example.com'));
        $this->assertTrue((bool)$this->call('inZone', 'example.com', 'example.com'));
        $this->assertFalse((bool)$this->call('inZone', 'a\.example.com', 'example.com'));
        $this->assertFalse((bool)$this->call('inZone', 'notexample.com', 'example.com'));
    }
}
