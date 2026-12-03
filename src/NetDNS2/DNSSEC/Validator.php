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

namespace NetDNS2\DNSSEC;

/**
 * DNSSEC signature validator.
 *
 * Validates that the RRsets in a DNS response are cryptographically signed
 * by a key chain that leads back to a configured trust anchor.
 *
 * Usage:
 *
 *   $resolver = new \NetDNS2\Resolver(['nameservers' => ['1.1.1.1']]);
 *   $resolver->dnssec = true;
 *
 *   $validator = new \NetDNS2\DNSSEC\Validator($resolver);
 *   $validator->useRootTrustAnchor();
 *
 *   $response = $resolver->query('example.com', 'A');
 *   $validator->validate($response);   // throws \NetDNS2\Exception on failure
 *
 * Supports RSA (5/7/8/10) and ECDSA (13/14) algorithms; RSAMD5 (1) is refused (RFC 8624).
 * ED25519 (15) is supported via ext-sodium or OpenSSL 1.1.1+.
 * MLDSA44 (18) is supported with OpenSSL 3.5+.
 * ED448 (16), GOST and other algorithms are not supported: a zone signed only with them is
 * INSECURE when a validated DS RRset proves it (RFC 4035 section 5.2), and never SECURE.
 *
 */
final class Validator
{
    /**
     * resolver used for DNSKEY/DS lookups during chain validation
     */
    private \NetDNS2\Resolver $m_resolver;

    /**
     * configured trust anchors, keyed by owner name, key tag, algorithm and digest type, so anchors for different zones
     * (or several digests of one key) never replace each other
     *
     * @var array<string,\NetDNS2\RR\DS>
     */
    private array $m_trust_anchors = [];

    /**
     * DNSKEY cache to avoid duplicate lookups during chain walks, keyed by zone name
     *
     * @var array<string,list<\NetDNS2\RR\DNSKEY>>
     */
    private array $m_key_cache = [];

    /**
     * Full DNSKEY response cache (answer + RRSIGs); used by validateChain to avoid
     * re-fetching when walking the ZSK → KSK path. Keyed by lowercase zone name.
     *
     * @var array<string,\NetDNS2\Packet\Response>
     */
    private array $m_dnskey_response_cache = [];

    /**
     * the most covering RRSIGs tried for one RRset; a zone in an algorithm or key rollover
     * publishes two or three, so anything beyond this is refused rather than verified
     */
    private const MAX_RRSIG_CANDIDATES = 8;

    /**
     * the most DNSKEY and DS queries one validate() call may make
     */
    private const MAX_CHAIN_QUERIES = 64;

    /**
     * outcome of the chain walks made during the current validate() call, keyed by
     * "zone|keytag|algorithm|key": true, or the exception the walk ended with. validate() resets it
     * so validity periods are evaluated again for each response.
     *
     * @var array<string,true|\NetDNS2\Exception>
     */
    private array $m_chain_results = [];

    /**
     * failed DNSKEY lookups during the current validate() call, keyed by zone name
     *
     * @var array<string,\NetDNS2\Exception>
     */
    private array $m_lookup_failures = [];

    /**
     * the owner names of the answer RRsets that validate() found without any RRSIG, or the name
     * of a negative answer it could not prove; state() uses them to decide between INSECURE and
     * BOGUS
     *
     * @var list<string>
     */
    private array $m_unsigned_names = [];

    /**
     * whether this OpenSSL has ML-DSA; probed once, see algorithmSupported()
     *
     */
    private static ?bool $m_mldsa_supported = null;

    /**
     * delegationStatus() results: no proof, not a zone cut, or a provably insecure delegation
     */
    private const CUT_UNPROVEN = 0;
    private const CUT_NONE     = 1;
    private const CUT_INSECURE = 2;

    /**
     * DNSKEY and DS queries left for the current validate() call
     */
    private int $m_queries_left = self::MAX_CHAIN_QUERIES;

    /**
     * @param \NetDNS2\Resolver $_resolver resolver used for DNSKEY and DS queries
     */
    public function __construct(\NetDNS2\Resolver $_resolver)
    {
        $this->m_resolver = $_resolver;
    }

    /**
     * Install the built-in IANA root-zone trust anchors.
     *
     * KSK-2017 (key tag 20326) and KSK-2024 (key tag 38696) are both loaded.
     * Source: https://data.iana.org/root-anchors/root-anchors.xml
     *
     * @throws \NetDNS2\Exception
     */
    public function useRootTrustAnchor(): void
    {
        //
        // KSK-2017 — RSASHA256 / SHA-256
        // Source: IANA root-anchors / /etc/trusted-key.key keytag=20326
        //
        /** @var \NetDNS2\RR\DS $ds */
        $ds = \NetDNS2\RR::fromString(
            '. 0 IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D'
        );
        $this->storeTrustAnchor($ds);

        //
        // KSK-2024 — RSASHA256 / SHA-256
        //
        /** @var \NetDNS2\RR\DS $ds */
        $ds = \NetDNS2\RR::fromString(
            '. 0 IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16'
        );
        $this->storeTrustAnchor($ds);
    }

    /**
     * Add a trust anchor. A DNSKEY anchor is converted to a synthetic DS (SHA-256).
     *
     * @throws \NetDNS2\Exception
     */
    public function addTrustAnchor(\NetDNS2\RR\DS|\NetDNS2\RR\DNSKEY $_anchor): void
    {
        if ($_anchor instanceof \NetDNS2\RR\DNSKEY)
        {
            $off        = 0;
            $owner_wire = (new \NetDNS2\Data\Domain(\NetDNS2\Data::DATA_TYPE_CANON, (string)$_anchor->name))->encode($off);
            $digest_hex = $this->dsDigest($_anchor, $owner_wire, \NetDNS2\ENUM\DNSSEC\Digest::SHA256);
            $key_tag    = $this->keyTag($_anchor);

            /** @var \NetDNS2\RR\DS $ds */
            $ds = \NetDNS2\RR::fromString(sprintf(
                '%s 0 IN DS %d %d %d %s',
                (string)$_anchor->name,
                $key_tag,
                $_anchor->algorithm->value,
                \NetDNS2\ENUM\DNSSEC\Digest::SHA256->value,
                strtoupper($digest_hex)
            ));

            $this->storeTrustAnchor($ds);

        } else
        {
            $this->storeTrustAnchor($_anchor);
        }
    }

    /**
     * stores a DS trust anchor under its owner name, key tag, algorithm and digest type
     *
     */
    private function storeTrustAnchor(\NetDNS2\RR\DS $_ds): void
    {
        $owner = strtolower(rtrim((string)$_ds->name, '.'));

        $this->m_trust_anchors[$owner . '|' . $_ds->keytag . '|' . $_ds->algorithm->value . '|' . $_ds->digesttype->value] = $_ds;
    }

    /**
     * Validate a response and return its DNSSEC state (RFC 4035 section 4.3) instead of throwing:
     * SECURE (validated), INSECURE (unsigned, and every unsigned name lies at or below a delegation
     * proven insecure by a validated chain of DS and NSEC/NSEC3 records), BOGUS (signatures, chain
     * or proof failed, including signatures stripped from a signed zone), or INDETERMINATE (no
     * trust anchor configured). This wraps validate(); callers that want the exception detail
     * should use validate() directly.
     *
     * A DS or DNSKEY lookup that fails during the chain walk (timeout, SERVFAIL, refused) is also
     * BOGUS: the validator fails closed. validate() tells it apart: a failed DNSKEY lookup throws the
     * resolver's own error, and a failed DS lookup throws INT_DNSSEC_CHAIN ("DS query for zone ...").
     *
     */
    public function state(\NetDNS2\Packet\Response $_response): \NetDNS2\ENUM\DNSSEC\State
    {
        try
        {
            $this->validate($_response);

            return \NetDNS2\ENUM\DNSSEC\State::SECURE;

        } catch (\NetDNS2\Exception $e)
        {
            if ($e->getCode() == \NetDNS2\ENUM\Error::INT_DNSSEC_NO_ANCHOR->value)
            {
                return \NetDNS2\ENUM\DNSSEC\State::INDETERMINATE;
            }

            if ($e->getCode() != \NetDNS2\ENUM\Error::INT_DNSSEC_UNSIGNED->value)
            {
                return \NetDNS2\ENUM\DNSSEC\State::BOGUS;
            }

            //
            // missing signatures are INSECURE only when EVERY unsigned name lies at or below a
            // provably insecure delegation (RFC 4035 section 4.3); one unsigned name below a secure
            // delegation makes the response BOGUS, whatever order the sender put the RRsets in.
            // copy the list first: provenInsecure() calls validate(), which resets it.
            //
            $names = $this->m_unsigned_names;

            if (count($names) == 0)
            {
                return \NetDNS2\ENUM\DNSSEC\State::BOGUS;
            }

            foreach ($names as $name)
            {
                if ($this->provenInsecure($name) == false)
                {
                    return \NetDNS2\ENUM\DNSSEC\State::BOGUS;
                }
            }

            return \NetDNS2\ENUM\DNSSEC\State::INSECURE;
        }
    }

    /**
     * Validate DNSSEC signatures on the RRsets of the answer section (which must answer the question),
     * or the NSEC/NSEC3 denial proof of a negative answer. Records in the authority and additional
     * sections are not validated (apart from the denial proof), and are left as received; a validated
     * TTL above the signed original TTL is lowered to it.
     *
     * Throws \NetDNS2\Exception on the first validation failure.
     * Returns void silently on success.
     *
     * @throws \NetDNS2\Exception
     */
    public function validate(\NetDNS2\Packet\Response $_response): void
    {
        //
        // chain results, failed lookups and the query budget last for one validate() call
        //
        $this->m_chain_results   = [];
        $this->m_lookup_failures = [];
        $this->m_unsigned_names  = [];
        $this->m_queries_left    = self::MAX_CHAIN_QUERIES;

        //
        // the DNSKEY caches only de-duplicate lookups inside one validation; never carry unauthenticated
        // or stale key material from one validation to the next
        //
        $this->m_key_cache             = [];
        $this->m_dnskey_response_cache = [];

        if (count($this->m_trust_anchors) == 0)
        {
            throw new \NetDNS2\Exception(
                'no trust anchors configured; call useRootTrustAnchor() or addTrustAnchor() first.',
                \NetDNS2\ENUM\Error::INT_DNSSEC_NO_ANCHOR
            );
        }

        if (extension_loaded('openssl') == false)
        {
            throw new \NetDNS2\Exception(
                'ext-openssl is required for DNSSEC signature verification.',
                \NetDNS2\ENUM\Error::INT_INVALID_EXTENSION
            );
        }

        //
        // group answer RRs by (owner_name, type), excluding RRSIG entries themselves
        //
        /** @var array<string,list<\NetDNS2\RR>> $rrsets */
        $rrsets = [];

        /** @var list<\NetDNS2\RR\RRSIG> $rrsigs */
        $rrsigs = [];

        foreach ($_response->answer as $rr)
        {
            if ($rr instanceof \NetDNS2\RR\RRSIG)
            {
                $rrsigs[] = $rr;
                continue;
            }

            //
            // an RRSIG with an algorithm number this library has no case for is kept as an unknown record; it is a
            // signature, not an answer, and can't verify anything
            //
            if ($rr->typeValue() == \NetDNS2\ENUM\RR\Type::RRSIG->value)
            {
                continue;
            }

            $key          = strtolower((string)$rr->name) . '|' . $rr->typeValue();
            $rrsets[$key][] = $rr;
        }

        //
        // no positive answer RRset to validate (NXDOMAIN, NODATA, a referral, or a stripped
        // answer): authenticate the negative/empty response via an NSEC/NSEC3 denial-of-
        // existence proof. proveNegative() throws if it cannot be proven (fail-closed), so a
        // forged or stripped negative answer is never reported as secure.
        //
        if (count($rrsets) == 0)
        {
            $this->proveNegative($_response);
            return;
        }

        //
        // RFC 4035 section 5: the authenticated RRsets must answer the question. walk from the
        // question name through the CNAME RRsets in the answer; every answer RRset has to sit on
        // that walk, as a CNAME link or as the queried type at the end of it.
        //
        if (count($_response->question) == 0)
        {
            throw new \NetDNS2\Exception(
                'cannot authenticate a response with no question section.',
                \NetDNS2\ENUM\Error::INT_DNSSEC_BOGUS
            );
        }

        $qtype    = $_response->question[0]->qtype;
        $current  = strtolower((string)$_response->question[0]->qname);
        $on_chain = [];
        $answered = false;

        if ($qtype == \NetDNS2\ENUM\RR\Type::ANY)
        {
            //
            // ANY has no single answer type: every RRset has to be owned by the question name
            //
            foreach ($rrsets as $key => $rrset)
            {
                if (strtolower((string)$rrset[0]->name) === $current)
                {
                    $on_chain[$key] = true;
                    $answered       = true;
                }
            }

        } else
        {
            while (count($on_chain) < count($rrsets))
            {
                $key = $current . '|' . $_response->question[0]->typeValue();

                if (isset($rrsets[$key]) == true)
                {
                    $on_chain[$key] = true;
                    $answered       = true;
                    break;
                }

                $key = $current . '|' . \NetDNS2\ENUM\RR\Type::CNAME->value;

                if ( (isset($rrsets[$key]) == false) || (isset($on_chain[$key]) == true) || (count($rrsets[$key]) != 1) )
                {
                    break;
                }

                $on_chain[$key] = true;

                /** @var \NetDNS2\RR\CNAME $cname */
                $cname   = $rrsets[$key][0];
                $current = strtolower((string)$cname->cname);
            }
        }

        if (count($on_chain) != count($rrsets))
        {
            throw new \NetDNS2\Exception(
                sprintf('the answer section holds RRsets that do not answer the question %s %s.', (string)$_response->question[0]->qname, $_response->question[0]->typeLabel()),
                \NetDNS2\ENUM\Error::INT_DNSSEC_BOGUS
            );
        }

        /** @var list<string> $unsigned_labels */
        $unsigned_labels = [];

        foreach ($rrsets as $rrset)
        {
            $rr_sample = reset($rrset);
            if ($rr_sample === false)
            {
                continue;
            }

            $owner = strtolower((string)$rr_sample->name);
            $type  = $rr_sample->typeLabel();

            //
            // collect covering RRSIGs from the answer and authority sections
            //
            /** @var list<\NetDNS2\RR\RRSIG> $covering */
            $covering = [];

            foreach ($rrsigs as $sig)
            {
                if ( (strtolower((string)$sig->name) == $owner) && ($sig->typecovered == $type) )
                {
                    $covering[] = $sig;
                }
            }

            foreach ($_response->authority as $rr)
            {
                if ($rr instanceof \NetDNS2\RR\RRSIG)
                {
                    if ( (strtolower((string)$rr->name) == $owner) && ($rr->typecovered == $type) )
                    {
                        $covering[] = $rr;
                    }
                }
            }

            //
            // an RRset without any RRSIG doesn't end the loop: it is recorded and the loop goes on, so
            // every signed RRset is still verified (and a failing one still throws BOGUS) before the
            // response can be reported as unsigned
            //
            //
            // RFC 4035 section 5.2 and RFC 6840 section 5.2: signatures made only with algorithms this library can't
            // verify are treated as if the RRset were unsigned. that is never SECURE; state() reports INSECURE only if
            // a validated DS RRset shows the zone has no supported algorithm, so a signature whose algorithm field was
            // altered in a zone with a supported algorithm is still BOGUS
            //
            $covering = array_values(array_filter($covering, fn(\NetDNS2\RR\RRSIG $_sig): bool => $this->algorithmSupported($_sig->algorithm)));

            if (count($covering) == 0)
            {
                $this->m_unsigned_names[] = rtrim($owner, '.');
                $unsigned_labels[]        = $owner . ' ' . $type;
                continue;
            }

            //
            // try each covering RRSIG; the first that validates passes the RRset
            //
            $last_exception  = null;
            $validated_rrsig = null;

            foreach (array_slice($covering, 0, self::MAX_RRSIG_CANDIDATES) as $rrsig)
            {
                try
                {
                    $this->verifyRRSIG($rrsig, $rrset);
                    $validated_rrsig = $rrsig;
                    break;

                } catch (\NetDNS2\Exception $e)
                {
                    $last_exception = $e;
                }
            }

            if (is_null($validated_rrsig) == false)
            {
                $this->clampTtl($validated_rrsig, $rrset);

                //
                // RFC 4035 §5.3.4: if the answer was synthesised from a wildcard (the RRSIG
                // labels count is smaller than the owner's, not counting a leading "*" label, which
                // RFC 4034 section 3.1.3 leaves out of the count), require an NSEC/NSEC3 proof that
                // the next closer name does not exist - otherwise an attacker could replay a
                // wildcard signature for a name that has its own explicit (different) record.
                //
                if ($validated_rrsig->labels < ($this->labelCount($owner) - (($this->isWildcardOwner($owner) == true) ? 1 : 0)))
                {
                    if ($this->proveWildcardExpansion($_response, $owner, $validated_rrsig->labels,
                        strtolower(rtrim((string)$validated_rrsig->signname, '.'))) == false)
                    {
                        throw new \NetDNS2\Exception(
                            sprintf('wildcard-expanded answer for %s lacks an NSEC/NSEC3 no-closer-match proof.', $owner),
                            \NetDNS2\ENUM\Error::INT_DNSSEC_BOGUS
                        );
                    }
                }

            } else
            {
                if (is_null($last_exception) == false)
                {
                    throw $last_exception;
                }

                throw new \NetDNS2\Exception(
                    sprintf('all RRSIGs failed for %s %s', $owner, $type),
                    \NetDNS2\ENUM\Error::INT_DNSSEC_BOGUS
                );
            }
        }

        if (count($this->m_unsigned_names) > 0)
        {
            throw new \NetDNS2\Exception(
                sprintf('no RRSIG found for %s', implode(', ', $unsigned_labels)),
                \NetDNS2\ENUM\Error::INT_DNSSEC_UNSIGNED
            );
        }

        //
        // a CNAME chain that ends without the queried type is a negative answer for the name at
        // the end of the chain, and needs the same denial proof as an empty answer. this runs after
        // the loop, so the CNAME links are verified (or recorded as unsigned) first.
        //
        if ($answered == false)
        {
            $this->proveNegative($_response, rtrim($current, '.'));
        }
    }

    /**
     * an authenticated RRset and its RRSIG must not keep a TTL above the signed original TTL: the received TTL
     * is not covered by the signature, and only a modified or broken response raises it above that value.
     *
     * @param list<\NetDNS2\RR> $_rrset
     */
    private function clampTtl(\NetDNS2\RR\RRSIG $_rrsig, array $_rrset): void
    {
        $limit = $_rrsig->origttl;

        foreach ($_rrset as $rr)
        {
            if ($rr->ttl > $limit)
            {
                $rr->ttl = $limit;
            }
        }

        if ($_rrsig->ttl > $limit)
        {
            $_rrsig->ttl = $limit;
        }
    }

    /**
     * Verify a single RRSIG: time window, DNSKEY lookup, signature, and chain.
     *
     * @param list<\NetDNS2\RR> $_rrset
     *
     * @throws \NetDNS2\Exception
     */
    private function verifyRRSIG(\NetDNS2\RR\RRSIG $_rrsig, array $_rrset): void
    {
        //
        // RFC 4035 §5.3.1 - the RRSIG's signer's name MUST be the name of the zone
        // that contains the RRset; i.e. the signer must be the owner itself or an
        // ancestor of it. without this binding, any attacker-controlled zone that
        // chains to a trust anchor could sign records for an unrelated owner name and
        // have them accepted as secure (cross-zone forgery).
        //
        $sample = reset($_rrset);
        if ($sample === false)
        {
            throw new \NetDNS2\Exception('empty RRset passed to verifyRRSIG().', \NetDNS2\ENUM\Error::INT_DNSSEC_BOGUS);
        }

        $owner  = strtolower(rtrim((string)$sample->name, '.'));
        $signer = strtolower(rtrim((string)$_rrsig->signname, '.'));

        if ($this->inZone($owner, $signer) == false)
        {
            throw new \NetDNS2\Exception(
                sprintf('RRSIG signer "%s" does not cover RRset owner "%s".', $signer, $owner),
                \NetDNS2\ENUM\Error::INT_DNSSEC_BOGUS
            );
        }

        //
        // RFC 4035 §5.3.1: the RRSIG labels field must not exceed the owner's label count
        // (a larger value is malformed; a smaller value indicates wildcard expansion, handled
        // when reconstructing the signed data and enforced by the caller's no-closer proof)
        //
        if ($_rrsig->labels > $this->labelCount($owner))
        {
            throw new \NetDNS2\Exception(
                sprintf('RRSIG labels (%d) exceeds owner label count for "%s".', $_rrsig->labels, $owner),
                \NetDNS2\ENUM\Error::INT_DNSSEC_BOGUS
            );
        }

        //
        // validate the signature time window
        //
        $this->checkValidityPeriod($_rrsig);

        //
        // fetch the DNSKEY RRset for the signer's zone
        //
        $keys = $this->fetchDNSKEY((string)$_rrsig->signname);

        $dnskey = null;
        foreach ($keys as $k)
        {
            if ( ($this->keyTag($k) == $_rrsig->keytag) && ($k->algorithm == $_rrsig->algorithm) )
            {
                $dnskey = $k;
                break;
            }
        }

        if (is_null($dnskey) == true)
        {
            throw new \NetDNS2\Exception(
                sprintf(
                    'DNSKEY keytag=%d alg=%s not found in zone %s',
                    $_rrsig->keytag, $_rrsig->algorithm->label(), (string)$_rrsig->signname
                ),
                \NetDNS2\ENUM\Error::INT_DNSSEC_NO_KEY
            );
        }

        //
        // build the RFC 4034 §6.2 signed-data block and verify the signature
        //
        $signed_data = $this->signedData($_rrsig, $_rrset);

        if ($this->verifySignature($_rrsig, $dnskey, $signed_data) == false)
        {
            throw new \NetDNS2\Exception(
                sprintf('RRSIG cryptographic verification failed for keytag=%d', $_rrsig->keytag),
                \NetDNS2\ENUM\Error::INT_DNSSEC_BOGUS
            );
        }

        //
        // walk the DNSKEY chain of trust up to the trust anchor
        //
        $this->validateChain($dnskey, (string)$_rrsig->signname);
    }

    /**
     * Build the RFC 4034 §6.2 signed-data block for an RRset and its covering RRSIG.
     *
     * signed_data = rrsig_rdata_without_sig | canonical_rrset
     *
     * @param list<\NetDNS2\RR> $_rrset
     *
     * @throws \NetDNS2\Exception
     */
    private function signedData(\NetDNS2\RR\RRSIG $_rrsig, array $_rrset): string
    {
        //
        // parse the YmdHis timestamps from the RRSIG fields
        //
        if (preg_match('/(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})/', $_rrsig->sigexp, $e) !== 1)
        {
            throw new \NetDNS2\Exception('invalid RRSIG sigexp format.', \NetDNS2\ENUM\Error::INT_DNSSEC_BOGUS);
        }
        if (preg_match('/(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})/', $_rrsig->sigincep, $i) !== 1)
        {
            throw new \NetDNS2\Exception('invalid RRSIG sigincep format.', \NetDNS2\ENUM\Error::INT_DNSSEC_BOGUS);
        }

        $sigexp_epoch   = (int)gmmktime(intval($e[4]), intval($e[5]), intval($e[6]), intval($e[2]), intval($e[3]), intval($e[1]));
        $sigincep_epoch = (int)gmmktime(intval($i[4]), intval($i[5]), intval($i[6]), intval($i[2]), intval($i[3]), intval($i[1]));

        //
        // RRSIG header (type covered through key tag) — no signature bytes
        //
        $rrsig_header = pack(
            'nCCNNNn',
            \NetDNS2\ENUM\RR\Type::valueOf($_rrsig->typecovered),
            $_rrsig->algorithm->value,
            $_rrsig->labels,
            $_rrsig->origttl,
            $sigexp_epoch,
            $sigincep_epoch,
            $_rrsig->keytag
        );

        //
        // signer's name in canonical (uncompressed, lowercase) wire form
        //
        $rrsig_header .= $this->canonicalName($_rrsig->signname);

        //
        // build a canonical wire-format entry for each RR in the RRset
        //
        /** @var list<array{entry:string,rdata:string}> $entries */
        $entries = [];

        foreach ($_rrset as $rr)
        {
            //
            // RFC 4035 §5.3.2: when the RRSIG labels count is less than the owner's, the RR was
            // wildcard-expanded and the signed owner name is "*.<closest encloser>", not the
            // literal owner. reconstruct it so the signature verifies. the name is built from the
            // labels as received, never from a string round trip through IDNA.
            //
            $owner_wire = $this->canonicalName($rr->name, $_rrsig->labels);
            $rdata      = $rr->canonicalRdata(true);

            $entries[] = [
                'entry' => $owner_wire
                         . pack('nnN', $rr->typeValue(), $rr->class->value, $_rrsig->origttl)
                         . pack('n', strlen($rdata))
                         . $rdata,
                'rdata' => $rdata,
            ];
        }

        //
        // sort by canonical RDATA (RFC 4034 §6.3: left-justified unsigned octet sequence)
        //
        usort($entries, function(array $a, array $b): int {
            return strcmp((string)$a['rdata'], (string)$b['rdata']);
        });

        //
        // concatenate RRSIG header with sorted RR entries
        //
        $signed_data = $rrsig_header;
        foreach ($entries as $entry)
        {
            $signed_data .= (string)$entry['entry'];
        }

        return $signed_data;
    }

    /**
     * Canonical wire form of a name for RRSIG signed data, built from its labels (never from a
     * string round trip); with $_labels >= 0 the RFC 4035 section 5.3.2 wildcard form.
     *
     * @throws \NetDNS2\Exception
     */
    private function canonicalName(\NetDNS2\Data\Domain $_name, int $_labels = -1): string
    {
        $labels = $_name->wireLabels();

        if ( ($_labels >= 0) && ($_labels < count($labels)) )
        {
            $labels = array_merge([ '*' ], array_slice($labels, count($labels) - $_labels));
        }

        $wire = '';

        foreach ($labels as $label)
        {
            if ( (strlen($label) == 0) || (strlen($label) > 63) )
            {
                throw new \NetDNS2\Exception('invalid label in a name used for signed data.', \NetDNS2\ENUM\Error::INT_DNSSEC_BOGUS);
            }

            $wire .= pack('C', strlen($label)) . $label;
        }

        return $wire . pack('C', 0);
    }

    /**
     * Walk the DNSKEY → DS chain of trust from $_zone up to the root trust anchor.
     *
     * The chain has two cases:
     *  - ZSK (SEP bit not set): does not have a DS in the parent zone; the parent
     *    DS covers the KSK instead.  We find the KSK via the RRSIG on the DNSKEY
     *    RRset, verify it, and recurse with the KSK.  This applies at every level
     *    including the root zone.
     *  - KSK (SEP bit set): has a DS in the parent zone (or is verified against
     *    a configured trust anchor at the root).
     *
     * @throws \NetDNS2\Exception
     */
    private function validateChain(\NetDNS2\RR\DNSKEY $_dnskey, string $_zone, int $_depth = 0): void
    {
        $memo = strtolower(rtrim($_zone, '.')) . '|' . $this->keyTag($_dnskey) . '|' . $_dnskey->algorithm->value . '|' . $_dnskey->key;

        if (isset($this->m_chain_results[$memo]) == true)
        {
            if ($this->m_chain_results[$memo] instanceof \NetDNS2\Exception)
            {
                throw $this->m_chain_results[$memo];
            }

            return;
        }

        try
        {
            $this->walkChain($_dnskey, $_zone, $_depth);

            $this->m_chain_results[$memo] = true;

        } catch (\NetDNS2\Exception $e)
        {
            $this->m_chain_results[$memo] = $e;

            throw $e;
        }
    }

    /**
     * The chain walk behind validateChain(), which memoises its outcome per (zone, key).
     *
     * @throws \NetDNS2\Exception
     */
    private function walkChain(\NetDNS2\RR\DNSKEY $_dnskey, string $_zone, int $_depth): void
    {
        //
        // every DS step must move to a strict ancestor, so a walk never needs more steps than a
        // name has labels (at most 127); anything deeper is a loop
        //
        if ($_depth > 127)
        {
            throw new \NetDNS2\Exception(
                sprintf('DNSSEC chain of trust for zone %s is too deep.', $_zone),
                \NetDNS2\ENUM\Error::INT_DNSSEC_CHAIN
            );
        }

        $key_tag    = $this->keyTag($_dnskey);
        $zone_lower = strtolower(rtrim($_zone, '.'));
        $zone_qname = ($zone_lower === '') ? '.' : $zone_lower;

        //
        // ZSK path: the DNSKEY has no DS in the parent zone because the parent DS
        // covers the KSK, not the ZSK.  Walk the DNSKEY RRset to find the KSK
        // (identified by the RRSIG typecovered=DNSKEY), verify the KSK signed it,
        // then recurse with the KSK.  This applies at every zone level.
        //
        if ($_dnskey->sep == false)
        {
            $this->validateChainViaKSK($_zone, $zone_lower, $zone_qname, $_depth);
            return;
        }

        //
        // KSK path: the DNSKEY has the SEP bit set.
        //

        $dummy      = 0;
        $owner_wire = (new \NetDNS2\Data\Domain(\NetDNS2\Data::DATA_TYPE_CANON, $zone_lower))->encode($dummy);

        //
        // a zone with a configured trust anchor (the root, or a private / split-horizon zone) ends the chain there: the
        // KSK must match one of that zone's anchors, and no DS is looked up in its parent
        //
        $anchor_zone = ($zone_lower == '.') ? '' : $zone_lower;
        $has_anchor  = false;

        foreach ($this->m_trust_anchors as $anchor)
        {
            if (strtolower(rtrim((string)$anchor->name, '.')) !== $anchor_zone)
            {
                continue;
            }

            $has_anchor = true;

            if ( ($anchor->keytag == $key_tag) && ($anchor->algorithm == $_dnskey->algorithm) &&
                ($this->digestSupported($anchor->digesttype) == true) && ($this->dsDigest($_dnskey, $owner_wire, $anchor->digesttype) === strtolower($anchor->digest)) )
            {
                return;
            }
        }

        if ( ($has_anchor == true) || ($anchor_zone === '') )
        {
            throw new \NetDNS2\Exception(
                sprintf('no trust anchor for zone %s matches KSK keytag=%d', $zone_qname, $key_tag),
                \NetDNS2\ENUM\Error::INT_DNSSEC_CHAIN
            );
        }

        //
        // non-root zone: find the DS record in the parent zone that covers this KSK. the
        // signing parent zone is determined later from the DS RRSIG signer name rather than
        // being assumed to be the immediate label parent.
        //
        $prev_dnssec              = $this->m_resolver->dnssec;
        $this->m_resolver->dnssec = true;

        $this->spendQuery();

        try
        {
            $ds_response = $this->m_resolver->query($zone_lower, 'DS');

        } catch (\NetDNS2\Exception $e)
        {
            $this->m_resolver->dnssec = $prev_dnssec;
            throw new \NetDNS2\Exception(
                sprintf('DS query for zone %s failed: %s', $_zone, $e->getMessage()),
                \NetDNS2\ENUM\Error::INT_DNSSEC_CHAIN
            );
        }

        $this->m_resolver->dnssec = $prev_dnssec;

        //
        // collect the DS RRset and its covering RRSIGs, and find the DS record matching this KSK by
        // key tag and algorithm. only records owned by the zone being validated may authenticate
        // its key (RFC 4035 section 5.2); every other record in the DS response is ignored.
        //
        $matching_ds = null;

        /** @var list<\NetDNS2\RR> $ds_rrset */
        $ds_rrset = [];

        /** @var list<\NetDNS2\RR\RRSIG> $ds_rrsigs */
        $ds_rrsigs = [];

        foreach ($ds_response->answer as $rr)
        {
            if (strtolower(rtrim((string)$rr->name, '.')) !== $zone_lower)
            {
                continue;
            }

            if ($rr instanceof \NetDNS2\RR\RRSIG)
            {
                $ds_rrsigs[] = $rr;

            } elseif ($rr instanceof \NetDNS2\RR\DS)
            {
                $ds_rrset[] = $rr;

                if ( (is_null($matching_ds) == true) && ($rr->keytag == $key_tag) && ($rr->algorithm == $_dnskey->algorithm) )
                {
                    $matching_ds = $rr;
                }

            } elseif ( ($rr instanceof \NetDNS2\RR\UNKNOWN) && ($rr->type == \NetDNS2\ENUM\RR\Type::DS) )
            {
                //
                // a DS with an algorithm or digest type this library doesn't know (one being rolled in) can't match a
                // key, but the signature covers the whole RRset, so it is signed with the others
                //
                $ds_rrset[] = $rr;
            }
        }

        if (is_null($matching_ds) == true)
        {
            throw new \NetDNS2\Exception(
                sprintf('no DS record found for KSK keytag=%d in zone %s', $key_tag, $_zone),
                \NetDNS2\ENUM\Error::INT_DNSSEC_CHAIN
            );
        }

        //
        // verify DNSKEY digest matches the DS record
        //
        $computed = $this->dsDigest($_dnskey, $owner_wire, $matching_ds->digesttype);
        if ($computed !== strtolower($matching_ds->digest))
        {
            throw new \NetDNS2\Exception(
                sprintf('DS digest mismatch for zone %s keytag=%d', $_zone, $key_tag),
                \NetDNS2\ENUM\Error::INT_DNSSEC_CHAIN
            );
        }

        foreach ($ds_response->authority as $rr)
        {
            if ($rr instanceof \NetDNS2\RR\RRSIG)
            {
                $ds_rrsigs[] = $rr;
            }
        }

        //
        // collect every covering RRSIG for the DS RRset. during a parent rollover (or
        // with multiple parent signers) more than one may be present, and not all of them
        // necessarily chain to a trust anchor, so we try each candidate until one fully
        // validates rather than committing to the first match.
        //
        $ds_owner = $zone_lower;

        /** @var list<\NetDNS2\RR\RRSIG> $ds_candidates */
        $ds_candidates = [];

        foreach ($ds_rrsigs as $sig)
        {
            if ( (strtolower(rtrim((string)$sig->name, '.')) == $ds_owner) && ($sig->typecovered == 'DS') )
            {
                $ds_candidates[] = $sig;
            }
        }

        if (count($ds_candidates) == 0)
        {
            throw new \NetDNS2\Exception(
                sprintf('no RRSIG found for DS RRset in zone %s', $_zone),
                \NetDNS2\ENUM\Error::INT_DNSSEC_CHAIN
            );
        }

        $last_exception = null;

        foreach (array_slice($ds_candidates, 0, self::MAX_RRSIG_CANDIDATES) as $ds_rrsig)
        {
            //
            // the DS RRset is signed by the actual parent zone, identified by the RRSIG
            // signer name - which is not always the immediate label parent (e.g. many
            // reverse-DNS zone cuts under ip6.arpa span several labels). use the signer
            // name to locate the signing DNSKEY set rather than assuming a single label.
            //
            $signer = strtolower(rtrim((string)$ds_rrsig->signname, '.'));

            //
            // SECURITY: a DS RRset is parent-side data, so its signer must be a strict ancestor
            // of the zone being validated (never the zone itself, never another zone). without
            // this binding, an attacker-controlled zone that chains to a trust anchor could sign
            // a forged DS RRset for an unrelated child and have the whole delegation accepted
            // (the same cross-zone forgery class guarded against in verifyRRSIG()).
            //
            if ( ($signer === $ds_owner) || ($this->inZone($ds_owner, $signer) == false) )
            {
                $last_exception = new \NetDNS2\Exception(
                    sprintf('DS RRSIG signer "%s" is not a parent zone of "%s".', $signer, $ds_owner),
                    \NetDNS2\ENUM\Error::INT_DNSSEC_CHAIN
                );
                continue;
            }

            $parent_name = ($signer === '') ? '.' : $signer;

            try
            {
                $parent_keys = $this->fetchDNSKEY($parent_name);

                $parent_dnskey = null;
                foreach ($parent_keys as $k)
                {
                    if ( ($this->keyTag($k) == $ds_rrsig->keytag) && ($k->algorithm == $ds_rrsig->algorithm) )
                    {
                        $parent_dnskey = $k;
                        break;
                    }
                }

                if (is_null($parent_dnskey) == true)
                {
                    throw new \NetDNS2\Exception(
                        sprintf('parent DNSKEY keytag=%d not found for zone %s', $ds_rrsig->keytag, $parent_name),
                        \NetDNS2\ENUM\Error::INT_DNSSEC_CHAIN
                    );
                }

                //
                // the DS RRSIG must be inside its validity period, and a DS RRset is never synthesised
                // from a wildcard, so the labels field must equal the label count of the DS owner
                //
                $this->checkValidityPeriod($ds_rrsig);

                if ($ds_rrsig->labels != $this->labelCount($ds_owner))
                {
                    throw new \NetDNS2\Exception(
                        sprintf('DS RRSIG labels field does not match the DS owner "%s".', $ds_owner),
                        \NetDNS2\ENUM\Error::INT_DNSSEC_CHAIN
                    );
                }

                if ($this->verifySignature($ds_rrsig, $parent_dnskey, $this->signedData($ds_rrsig, $ds_rrset)) == false)
                {
                    throw new \NetDNS2\Exception(
                        sprintf('DS RRSIG verification failed for zone %s', $_zone),
                        \NetDNS2\ENUM\Error::INT_DNSSEC_CHAIN
                    );
                }

                //
                // recurse: verify the parent zone's DNSKEY chain up to the root. if this
                // candidate's parent doesn't chain to an anchor, fall through to the next.
                //
                $this->validateChain($parent_dnskey, $parent_name, $_depth + 1);
                return;

            } catch (\NetDNS2\Exception $e)
            {
                $last_exception = $e;
            }
        }

        //
        // every candidate failed (none verified, chained to an anchor, or passed the
        // signer-coverage check); surface the most recent failure
        //
        throw $last_exception;
    }

    /**
     * ZSK path: find the KSK that signed the DNSKEY RRset for $_zone, verify the
     * signature, and recurse with the KSK via validateChain().
     *
     * Called when the current DNSKEY has sep=false (ZSK) and therefore has no DS
     * record in the parent zone.
     *
     * @throws \NetDNS2\Exception
     */
    private function validateChainViaKSK(string $_zone, string $_zone_lower, string $_zone_qname, int $_depth): void
    {
        $dnskey_response = $this->fetchDNSKEYResponse($_zone_qname);

        //
        // collect the DNSKEY RRset and the covering RRSIG (typecovered=DNSKEY)
        //
        /** @var list<\NetDNS2\RR\DNSKEY> $dnskey_rrset */
        $dnskey_rrset = [];

        //
        // the RRset the signature covers: every DNSKEY record, including one with an algorithm this library doesn't
        // know (a key being rolled in), which is kept as \NetDNS2\RR\UNKNOWN and can never be a signing key
        //
        /** @var list<\NetDNS2\RR> $dnskey_signed */
        $dnskey_signed = [];

        /** @var list<\NetDNS2\RR\RRSIG> $dnskey_rrsigs */
        $dnskey_rrsigs = [];

        //
        // keep only DNSKEY records owned by the zone, and RRSIG(DNSKEY) records whose owner and
        // signer are the zone
        //
        foreach ($dnskey_response->answer as $rr)
        {
            if (strtolower(rtrim((string)$rr->name, '.')) !== $_zone_lower)
            {
                continue;
            }

            if ($rr instanceof \NetDNS2\RR\DNSKEY)
            {
                $dnskey_rrset[]  = $rr;
                $dnskey_signed[] = $rr;

            } elseif ( ($rr instanceof \NetDNS2\RR\UNKNOWN) && ($rr->type == \NetDNS2\ENUM\RR\Type::DNSKEY) )
            {
                $dnskey_signed[] = $rr;

            } elseif ( ($rr instanceof \NetDNS2\RR\RRSIG) && ($rr->typecovered == 'DNSKEY') && (strtolower(rtrim((string)$rr->signname, '.')) === $_zone_lower) )
            {
                $dnskey_rrsigs[] = $rr;
            }
        }

        foreach ($dnskey_response->authority as $rr)
        {
            if ( ($rr instanceof \NetDNS2\RR\RRSIG) && ($rr->typecovered == 'DNSKEY') &&
                (strtolower(rtrim((string)$rr->name, '.')) === $_zone_lower) && (strtolower(rtrim((string)$rr->signname, '.')) === $_zone_lower) )
            {
                $dnskey_rrsigs[] = $rr;
            }
        }

        if (count($dnskey_rrsigs) == 0)
        {
            throw new \NetDNS2\Exception(
                sprintf('no RRSIG for DNSKEY RRset in zone %s', $_zone),
                \NetDNS2\ENUM\Error::INT_DNSSEC_CHAIN
            );
        }

        //
        // try each RRSIG(DNSKEY) until one verifies — zones doing algorithm
        // rollovers publish multiple RRSIGs, one per active KSK.
        //
        $last_exception = null;

        foreach (array_slice($dnskey_rrsigs, 0, self::MAX_RRSIG_CANDIDATES) as $dnskey_rrsig)
        {
            //
            // find the KSK whose key tag matches this RRSIG
            //
            /** @var \NetDNS2\RR\DNSKEY|null $ksk */
            $ksk = null;

            foreach ($dnskey_rrset as $k)
            {
                if ( ($this->keyTag($k) == $dnskey_rrsig->keytag) && ($k->algorithm == $dnskey_rrsig->algorithm) )
                {
                    $ksk = $k;
                    break;
                }
            }

            if (is_null($ksk) == true)
            {
                $last_exception = new \NetDNS2\Exception(
                    sprintf('KSK keytag=%d not found in DNSKEY RRset for zone %s', $dnskey_rrsig->keytag, $_zone),
                    \NetDNS2\ENUM\Error::INT_DNSSEC_CHAIN
                );
                continue;
            }

            //
            // guard against infinite recursion: the key that signed the DNSKEY
            // RRset must itself be a KSK (SEP bit set)
            //
            if ($ksk->sep == false)
            {
                $last_exception = new \NetDNS2\Exception(
                    sprintf('DNSKEY RRSIG keytag=%d in zone %s does not identify a KSK', $dnskey_rrsig->keytag, $_zone),
                    \NetDNS2\ENUM\Error::INT_DNSSEC_CHAIN
                );
                continue;
            }

            //
            // verify the time window for the DNSKEY RRSIG
            //
            try
            {
                $this->checkValidityPeriod($dnskey_rrsig);

            } catch (\NetDNS2\Exception $e)
            {
                $last_exception = $e;
                continue;
            }

            //
            // verify the DNSKEY RRset cryptographic signature using the KSK
            //
            $ksk_signed_data = $this->signedData($dnskey_rrsig, $dnskey_signed);

            try
            {
                if ($this->verifySignature($dnskey_rrsig, $ksk, $ksk_signed_data) == false)
                {
                    $last_exception = new \NetDNS2\Exception(
                        sprintf('DNSKEY RRSIG cryptographic verification failed for zone %s', $_zone),
                        \NetDNS2\ENUM\Error::INT_DNSSEC_CHAIN
                    );
                    continue;
                }

            } catch (\NetDNS2\Exception $e)
            {
                $last_exception = $e;
                continue;
            }

            //
            // this RRSIG verified — recurse with the matching KSK. if this KSK doesn't
            // chain to a trust anchor (e.g. it's published for a rollover but the parent DS
            // doesn't cover it yet), try the next candidate instead of failing outright.
            //
            try
            {
                $this->validateChain($ksk, $_zone, $_depth);
                return;

            } catch (\NetDNS2\Exception $e)
            {
                $last_exception = $e;
                continue;
            }
        }

        //
        // all RRSIGs failed; the list is never empty here, so every pass of the loop left its reason
        //
        throw $last_exception;
    }

    /**
     * Take one DNSKEY or DS query from the budget of the current validate() call.
     *
     * @throws \NetDNS2\Exception
     */
    private function spendQuery(): void
    {
        if ($this->m_queries_left <= 0)
        {
            throw new \NetDNS2\Exception(
                sprintf('DNSSEC validation needs more than %d DNSKEY/DS queries.', self::MAX_CHAIN_QUERIES),
                \NetDNS2\ENUM\Error::INT_DNSSEC_CHAIN
            );
        }

        $this->m_queries_left--;
    }

    /**
     * Fetch and cache DNSKEY records for the given zone name.
     *
     * @return list<\NetDNS2\RR\DNSKEY>
     *
     * @throws \NetDNS2\Exception
     */
    private function fetchDNSKEY(string $_zone): array
    {
        $zone_key = strtolower(rtrim($_zone, '.'));
        $zone_key = ($zone_key === '') ? '.' : $zone_key;

        if (isset($this->m_key_cache[$zone_key]) == true)
        {
            return $this->m_key_cache[$zone_key];
        }

        $response = $this->fetchDNSKEYResponse($zone_key);

        /** @var list<\NetDNS2\RR\DNSKEY> $keys */
        $keys = [];

        //
        // keep only keys owned by the zone
        //
        $zone_owner = ($zone_key === '.') ? '' : $zone_key;

        foreach ($response->answer as $rr)
        {
            if ( ($rr instanceof \NetDNS2\RR\DNSKEY) && (strtolower(rtrim((string)$rr->name, '.')) === $zone_owner) )
            {
                $keys[] = $rr;
            }
        }

        $this->m_key_cache[$zone_key] = $keys;

        return $keys;
    }

    /**
     * Fetch and cache the full DNSKEY query response (including RRSIGs) for the
     * given zone.  Used by fetchDNSKEY() and by the ZSK path in validateChain().
     *
     * @throws \NetDNS2\Exception
     */
    private function fetchDNSKEYResponse(string $_zone): \NetDNS2\Packet\Response
    {
        $zone_key = strtolower(rtrim($_zone, '.'));
        $zone_key = ($zone_key === '') ? '.' : $zone_key;

        if (isset($this->m_dnskey_response_cache[$zone_key]) == true)
        {
            return $this->m_dnskey_response_cache[$zone_key];
        }

        //
        // a lookup that failed once in this validate() call is not repeated
        //
        if (isset($this->m_lookup_failures[$zone_key]) == true)
        {
            throw $this->m_lookup_failures[$zone_key];
        }

        $this->spendQuery();

        $prev_dnssec              = $this->m_resolver->dnssec;
        $this->m_resolver->dnssec = true;

        try
        {
            $response = $this->m_resolver->query($zone_key, 'DNSKEY');

        } catch (\NetDNS2\Exception $e)
        {
            $this->m_resolver->dnssec          = $prev_dnssec;
            $this->m_lookup_failures[$zone_key] = $e;
            throw $e;
        }

        $this->m_resolver->dnssec = $prev_dnssec;

        //
        // a DNSKEY answer without an RRSIG over the zone's DNSKEY RRset can't authenticate anything (it is what a
        // resolver or cache returns for a query without DO); don't keep it, so it can't stand in for the signed answer
        //
        $zone_owner = ($zone_key === '.') ? '' : $zone_key;
        $signed     = false;

        foreach ($response->answer as $rr)
        {
            if ( ($rr instanceof \NetDNS2\RR\RRSIG) && ($rr->typecovered == 'DNSKEY') &&
                (strtolower(rtrim((string)$rr->name, '.')) === $zone_owner) )
            {
                $signed = true;
                break;
            }
        }

        if ($signed == false)
        {
            $e = new \NetDNS2\Exception(sprintf('the DNSKEY answer for zone %s carries no RRSIG.', $zone_key), \NetDNS2\ENUM\Error::INT_DNSSEC_CHAIN);

            $this->m_lookup_failures[$zone_key] = $e;
            throw $e;
        }

        $this->m_dnskey_response_cache[$zone_key] = $response;

        return $response;
    }

    /**
     * Compute the RFC 4034 Appendix B key tag for a DNSKEY RR.
     */
    public function keyTag(\NetDNS2\RR\DNSKEY $_key): int
    {
        //
        // reconstruct the flags value from the boolean fields
        //
        $flags  = 0;
        $flags |= ($_key->zone == true)   ? 0x0100 : 0;
        $flags |= ($_key->sep == true)    ? 0x0001 : 0;
        $flags |= ($_key->revoke == true) ? 0x0080 : 0;

        $wire = pack('nCC', $flags, $_key->protocol, $_key->algorithm->value);

        $decode = base64_decode($_key->key);
        if ($decode !== false)
        {
            $wire .= $decode;
        }

        //
        // key tag algorithm: RFC 4034 Appendix B
        //
        $ac = 0;
        for ($i = 0; $i < strlen($wire); $i++)
        {
            $ac += (($i & 1) == 0) ? (ord($wire[$i]) << 8) : ord($wire[$i]);
        }

        $ac += ($ac >> 16) & 0xffff;

        return $ac & 0xffff;
    }

    /**
     * Compute the DS digest for a DNSKEY; returns a lowercase hex string.
     *
     * Input = owner_wire || flags (2 octets) || protocol (1 octet) || algorithm (1 octet) || public_key
     *
     * @throws \NetDNS2\Exception
     */
    public function dsDigest(\NetDNS2\RR\DNSKEY $_key, string $_owner_wire, \NetDNS2\ENUM\DNSSEC\Digest $_type): string
    {
        $flags  = 0;
        $flags |= ($_key->zone == true)   ? 0x0100 : 0;
        $flags |= ($_key->sep == true)    ? 0x0001 : 0;
        $flags |= ($_key->revoke == true) ? 0x0080 : 0;

        $input = $_owner_wire . pack('nCC', $flags, $_key->protocol, $_key->algorithm->value);

        $decode = base64_decode($_key->key);
        if ($decode !== false)
        {
            $input .= $decode;
        }

        return match($_type)
        {
            \NetDNS2\ENUM\DNSSEC\Digest::SHA1   => sha1($input),
            \NetDNS2\ENUM\DNSSEC\Digest::SHA256 => hash('sha256', $input),
            \NetDNS2\ENUM\DNSSEC\Digest::SHA384 => hash('sha384', $input),
            default => throw new \NetDNS2\Exception(
                sprintf('unsupported DS digest type: %s', $_type->label()),
                \NetDNS2\ENUM\Error::INT_FAILED_OPENSSL
            )
        };
    }

    /**
     * Reject an RRSIG that is used outside its validity period (RFC 4035 section 5.3.1).
     *
     * @throws \NetDNS2\Exception
     */
    private function checkValidityPeriod(\NetDNS2\RR\RRSIG $_rrsig): void
    {
        if ( (preg_match('/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})$/', $_rrsig->sigexp, $e) !== 1) ||
             (preg_match('/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})$/', $_rrsig->sigincep, $i) !== 1) )
        {
            throw new \NetDNS2\Exception('invalid RRSIG validity period format.', \NetDNS2\ENUM\Error::INT_DNSSEC_TIME);
        }

        $exp   = (int)gmmktime(intval($e[4]), intval($e[5]), intval($e[6]), intval($e[2]), intval($e[3]), intval($e[1]));
        $incep = (int)gmmktime(intval($i[4]), intval($i[5]), intval($i[6]), intval($i[2]), intval($i[3]), intval($i[1]));
        $now   = time();

        if ( ($now < $incep) || ($now > $exp) )
        {
            throw new \NetDNS2\Exception(
                sprintf('RRSIG time window violation: now=%d incep=%d exp=%d', $now, $incep, $exp),
                \NetDNS2\ENUM\Error::INT_DNSSEC_TIME
            );
        }
    }

    /**
     * Verify an RRSIG signature against a DNSKEY; returns true if valid.
     *
     * @throws \NetDNS2\Exception
     */
    private function verifySignature(\NetDNS2\RR\RRSIG $_rrsig, \NetDNS2\RR\DNSKEY $_dnskey, string $_data): bool
    {
        $sig_raw = base64_decode($_rrsig->signature);
        if ($sig_raw === false)
        {
            throw new \NetDNS2\Exception(
                'failed to base64_decode RRSIG signature.',
                \NetDNS2\ENUM\Error::INT_DNSSEC_BOGUS
            );
        }

        $key_raw = base64_decode($_dnskey->key);
        if ($key_raw === false)
        {
            throw new \NetDNS2\Exception(
                'failed to base64_decode DNSKEY key.',
                \NetDNS2\ENUM\Error::INT_DNSSEC_BOGUS
            );
        }

        //
        // any engine error that is not a library exception (\SodiumException, \ValueError, ...) is
        // an ordinary verification failure, so the caller can try the next covering RRSIG
        //
        try
        {
            return $this->verifyAlgorithm($_rrsig, $sig_raw, $key_raw, $_data);

        } catch (\NetDNS2\Exception $e)
        {
            throw $e;

        } catch (\Throwable $e)
        {
            throw new \NetDNS2\Exception(
                sprintf('signature verification failed: %s', $e->getMessage()),
                \NetDNS2\ENUM\Error::INT_DNSSEC_BOGUS
            );
        }
    }

    /**
     * Dispatch a signature check to the implementation for the RRSIG algorithm.
     *
     * @throws \NetDNS2\Exception
     */
    private function verifyAlgorithm(\NetDNS2\RR\RRSIG $_rrsig, string $_sig_raw, string $_key_raw, string $_data): bool
    {
        switch ($_rrsig->algorithm)
        {
            case \NetDNS2\ENUM\DNSSEC\Algorithm::RSAMD5:
            {
                //
                // RFC 8624 section 3.1 designates RSAMD5 as MUST NOT for validation; MD5 is
                // broken, so we refuse it rather than treating such a signature as valid.
                //
                throw new \NetDNS2\Exception(
                    'RSAMD5 (algorithm 1) is insecure and MUST NOT be used for validation (RFC 8624).',
                    \NetDNS2\ENUM\Error::INT_INVALID_ALGORITHM
                );
            }
            case \NetDNS2\ENUM\DNSSEC\Algorithm::RSASHA1:
            case \NetDNS2\ENUM\DNSSEC\Algorithm::RSASHA1NSEC3SHA1:
            {
                $key = $this->buildRSAKey($_key_raw);
                return openssl_verify($_data, $_sig_raw, $key, OPENSSL_ALGO_SHA1) === 1;
            }
            case \NetDNS2\ENUM\DNSSEC\Algorithm::RSASHA256:
            {
                $key = $this->buildRSAKey($_key_raw);
                return openssl_verify($_data, $_sig_raw, $key, OPENSSL_ALGO_SHA256) === 1;
            }
            case \NetDNS2\ENUM\DNSSEC\Algorithm::RSASHA512:
            {
                $key = $this->buildRSAKey($_key_raw);
                return openssl_verify($_data, $_sig_raw, $key, OPENSSL_ALGO_SHA512) === 1;
            }
            case \NetDNS2\ENUM\DNSSEC\Algorithm::ECDSAP256SHA256:
            {
                $key = $this->buildECKey($_key_raw, 256);
                $sig = $this->rawToDerSignature($_sig_raw, 32);
                return openssl_verify($_data, $sig, $key, OPENSSL_ALGO_SHA256) === 1;
            }
            case \NetDNS2\ENUM\DNSSEC\Algorithm::ECDSAP384SHA384:
            {
                $key = $this->buildECKey($_key_raw, 384);
                $sig = $this->rawToDerSignature($_sig_raw, 48);
                return openssl_verify($_data, $sig, $key, OPENSSL_ALGO_SHA384) === 1;
            }
            case \NetDNS2\ENUM\DNSSEC\Algorithm::ED25519:
            {
                return $this->verifyED25519($_sig_raw, $_data, $_key_raw);
            }
            case \NetDNS2\ENUM\DNSSEC\Algorithm::MLDSA44:
            {
                return $this->verifyMLDSA44($_sig_raw, $_data, $_key_raw);
            }
            case \NetDNS2\ENUM\DNSSEC\Algorithm::ED448:
            {
                throw new \NetDNS2\Exception(
                    'ED448 (algorithm 16) is not supported in Phase 1.',
                    \NetDNS2\ENUM\Error::INT_INVALID_ALGORITHM
                );
            }
            default:
            {
                throw new \NetDNS2\Exception(
                    sprintf('unsupported DNSSEC algorithm: %s', $_rrsig->algorithm->label()),
                    \NetDNS2\ENUM\Error::INT_INVALID_ALGORITHM
                );
            }
        }
    }

    /**
     * Verify an ED25519 signature using ext-sodium (preferred) or OpenSSL (fallback).
     *
     * @throws \NetDNS2\Exception
     */
    private function verifyED25519(string $_sig, string $_data, string $_key): bool
    {
        if (extension_loaded('sodium') == true)
        {
            //
            // sodium throws \SodiumException for a signature or key of any other length; a value of
            // the wrong size can never verify, so it is an ordinary verification failure
            //
            if ( (strlen($_sig) != SODIUM_CRYPTO_SIGN_BYTES) || (strlen($_key) != SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) )
            {
                return false;
            }

            return \sodium_crypto_sign_verify_detached($_sig, $_data, $_key);
        }

        //
        // fallback: build a SubjectPublicKeyInfo DER for ED25519 and use openssl_verify
        // OID 1.3.101.112 for id-EdDSA / Ed25519: 06 03 2B 65 70
        //
        $oid_ed25519    = "\x06\x03\x2b\x65\x70";
        $alg_seq        = "\x30" . chr(strlen($oid_ed25519)) . $oid_ed25519;
        $bit_string_val = "\x00" . $_key;
        $bit_string     = "\x03" . chr(strlen($bit_string_val) & 0xff) . $bit_string_val;
        $spki_inner     = $alg_seq . $bit_string;
        $spki           = "\x30" . $this->derLength(strlen($spki_inner)) . $spki_inner;

        $pem = "-----BEGIN PUBLIC KEY-----\n"
             . chunk_split(base64_encode($spki), 64, "\n")
             . "-----END PUBLIC KEY-----\n";

        $key = openssl_pkey_get_public($pem);
        if ($key === false)
        {
            throw new \NetDNS2\Exception(
                'failed to import ED25519 public key via OpenSSL.',
                \NetDNS2\ENUM\Error::INT_FAILED_OPENSSL
            );
        }

        if (defined('OPENSSL_ALGO_ED25519') == false)
        {
            throw new \NetDNS2\Exception(
                'OPENSSL_ALGO_ED25519 is not defined; OpenSSL 1.1.1+ is required for ED25519.',
                \NetDNS2\ENUM\Error::INT_INVALID_ALGORITHM
            );
        }

        return openssl_verify($_data, $_sig, $key, OPENSSL_ALGO_ED25519) === 1;
    }

    /**
     * Returns true for a DNSSEC algorithm this library can verify; RSAMD5 is refused for validation (RFC 8624) and counts
     * as unsupported, and MLDSA44 needs an OpenSSL with ML-DSA.
     *
     */
    private function algorithmSupported(\NetDNS2\ENUM\DNSSEC\Algorithm $_algorithm): bool
    {
        switch ($_algorithm)
        {
            case \NetDNS2\ENUM\DNSSEC\Algorithm::RSASHA1:
            case \NetDNS2\ENUM\DNSSEC\Algorithm::RSASHA1NSEC3SHA1:
            case \NetDNS2\ENUM\DNSSEC\Algorithm::RSASHA256:
            case \NetDNS2\ENUM\DNSSEC\Algorithm::RSASHA512:
            case \NetDNS2\ENUM\DNSSEC\Algorithm::ECDSAP256SHA256:
            case \NetDNS2\ENUM\DNSSEC\Algorithm::ECDSAP384SHA384:
            case \NetDNS2\ENUM\DNSSEC\Algorithm::ED25519:
            {
                return true;
            }
            case \NetDNS2\ENUM\DNSSEC\Algorithm::MLDSA44:
            {
                //
                // any 1312 octet value is a well-formed ML-DSA-44 public key, so importing one shows whether this
                // OpenSSL has ML-DSA
                //
                if (is_null(self::$m_mldsa_supported) == true)
                {
                    self::$m_mldsa_supported = (@openssl_pkey_get_public("-----BEGIN PUBLIC KEY-----\n" .
                        chunk_split(base64_encode("\x30\x82\x05\x32\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11\x03\x82\x05\x21\x00" . str_repeat("\x00", 1312)), 64, "\n") .
                        "-----END PUBLIC KEY-----\n") !== false);
                }

                return self::$m_mldsa_supported;
            }
            default:
            {
                return false;
            }
        }
    }

    /**
     * Returns true for a DS digest type dsDigest() can compute.
     *
     */
    private function digestSupported(\NetDNS2\ENUM\DNSSEC\Digest $_digest): bool
    {
        return in_array($_digest, [ \NetDNS2\ENUM\DNSSEC\Digest::SHA1, \NetDNS2\ENUM\DNSSEC\Digest::SHA256, \NetDNS2\ENUM\DNSSEC\Digest::SHA384 ], true);
    }

    /**
     * Verify an ML-DSA-44 signature (draft-westerbaan-dnssec-mldsa): pure ML-DSA with an empty context, a 1312 octet
     * public key and a 2420 octet signature. Needs an OpenSSL with ML-DSA (3.5 or later); without it the algorithm is
     * unsupported.
     *
     * @throws \NetDNS2\Exception
     */
    private function verifyMLDSA44(string $_sig, string $_data, string $_key): bool
    {
        //
        // a value of the wrong size can never verify
        //
        if ( (strlen($_sig) != 2420) || (strlen($_key) != 1312) )
        {
            return false;
        }

        //
        // SubjectPublicKeyInfo for id-ml-dsa-44 (OID 2.16.840.1.101.3.4.3.17); the header is fixed for a 1312 octet key
        //
        $spki = "\x30\x82\x05\x32\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11\x03\x82\x05\x21\x00" . $_key;

        $pem = "-----BEGIN PUBLIC KEY-----\n"
             . chunk_split(base64_encode($spki), 64, "\n")
             . "-----END PUBLIC KEY-----\n";

        $key = @openssl_pkey_get_public($pem);
        if ($key === false)
        {
            throw new \NetDNS2\Exception(
                'MLDSA44 (algorithm 18) is not supported by this OpenSSL build.',
                \NetDNS2\ENUM\Error::INT_INVALID_ALGORITHM
            );
        }

        //
        // ML-DSA signs the message itself, so no digest is named
        //
        $result = @openssl_verify($_data, $_sig, $key, 0);
        if ( ($result === -1) || ($result === false) )
        {
            throw new \NetDNS2\Exception(
                'MLDSA44 (algorithm 18) is not supported by this OpenSSL build.',
                \NetDNS2\ENUM\Error::INT_INVALID_ALGORITHM
            );
        }

        return $result === 1;
    }

    /**
     * Build an OpenSSL RSA public key from raw RFC 3110 bytes (DNSKEY wire format).
     *
     * Format: [exp_len_byte | 0x00 exp_len_word] exponent_bytes modulus_bytes
     *
     * @throws \NetDNS2\Exception
     */
    private function buildRSAKey(string $_raw): \OpenSSLAsymmetricKey
    {
        if (strlen($_raw) < 3)
        {
            throw new \NetDNS2\Exception('RSA key material too short.', \NetDNS2\ENUM\Error::INT_FAILED_OPENSSL);
        }

        //
        // parse RFC 3110 exponent length: byte[0] == 0 means 2-byte length follows
        //
        $exp_len = ord($_raw[0]);
        if ($exp_len == 0)
        {
            $exp_len  = (ord($_raw[1]) << 8) | ord($_raw[2]);
            $exponent = substr($_raw, 3, $exp_len);
            $modulus  = substr($_raw, 3 + $exp_len);
        } else
        {
            $exponent = substr($_raw, 1, $exp_len);
            $modulus  = substr($_raw, 1 + $exp_len);
        }

        //
        // ASN.1 INTEGER values must be positive; prepend 0x00 if the high bit is set
        //
        if ( (strlen($modulus) > 0) && (ord($modulus[0]) >= 0x80) )
        {
            $modulus = "\x00" . $modulus;
        }
        if ( (strlen($exponent) > 0) && (ord($exponent[0]) >= 0x80) )
        {
            $exponent = "\x00" . $exponent;
        }

        //
        // DER RSAPublicKey: SEQUENCE { INTEGER modulus, INTEGER publicExponent }
        //
        $mod_int       = "\x02" . $this->derLength(strlen($modulus)) . $modulus;
        $exp_int       = "\x02" . $this->derLength(strlen($exponent)) . $exponent;
        $rsa_seq_inner = $mod_int . $exp_int;
        $rsa_pub       = "\x30" . $this->derLength(strlen($rsa_seq_inner)) . $rsa_seq_inner;

        //
        // SubjectPublicKeyInfo: SEQUENCE { SEQUENCE { OID rsaEncryption, NULL }, BIT STRING RSAPublicKey }
        // OID 1.2.840.113549.1.1.1
        //
        $oid_rsa          = "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01";
        $null             = "\x05\x00";
        $alg_seq          = "\x30" . $this->derLength(strlen($oid_rsa . $null)) . $oid_rsa . $null;
        $bit_string_inner = "\x00" . $rsa_pub;
        $bit_string       = "\x03" . $this->derLength(strlen($bit_string_inner)) . $bit_string_inner;
        $spki_inner       = $alg_seq . $bit_string;
        $spki             = "\x30" . $this->derLength(strlen($spki_inner)) . $spki_inner;

        $pem = "-----BEGIN PUBLIC KEY-----\n"
             . chunk_split(base64_encode($spki), 64, "\n")
             . "-----END PUBLIC KEY-----\n";

        $key = openssl_pkey_get_public($pem);
        if ($key === false)
        {
            throw new \NetDNS2\Exception(
                'failed to import RSA public key via OpenSSL.',
                \NetDNS2\ENUM\Error::INT_FAILED_OPENSSL
            );
        }

        return $key;
    }

    /**
     * Build an OpenSSL ECDSA public key from raw (X || Y) key bytes (DNSKEY wire format).
     *
     * @throws \NetDNS2\Exception
     */
    private function buildECKey(string $_raw, int $_curve_bits): \OpenSSLAsymmetricKey
    {
        //
        // EC point in uncompressed form: 0x04 || X || Y
        //
        $ec_point = "\x04" . $_raw;

        //
        // OID 1.2.840.10045.2.1 (id-ecPublicKey)
        //
        $oid_ec_public_key = "\x06\x07\x2a\x86\x48\xce\x3d\x02\x01";

        if ($_curve_bits == 256)
        {
            //
            // OID 1.2.840.10045.3.1.7 (P-256)
            //
            $oid_curve = "\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07";

        } elseif ($_curve_bits == 384)
        {
            //
            // OID 1.3.132.0.34 (P-384)
            //
            $oid_curve = "\x06\x05\x2b\x81\x04\x00\x22";

        } else
        {
            throw new \NetDNS2\Exception(
                sprintf('unsupported EC curve bit length: %d', $_curve_bits),
                \NetDNS2\ENUM\Error::INT_FAILED_OPENSSL
            );
        }

        $alg_seq          = "\x30" . $this->derLength(strlen($oid_ec_public_key . $oid_curve)) . $oid_ec_public_key . $oid_curve;
        $bit_string_inner = "\x00" . $ec_point;
        $bit_string       = "\x03" . $this->derLength(strlen($bit_string_inner)) . $bit_string_inner;
        $spki_inner       = $alg_seq . $bit_string;
        $spki             = "\x30" . $this->derLength(strlen($spki_inner)) . $spki_inner;

        $pem = "-----BEGIN PUBLIC KEY-----\n"
             . chunk_split(base64_encode($spki), 64, "\n")
             . "-----END PUBLIC KEY-----\n";

        $key = openssl_pkey_get_public($pem);
        if ($key === false)
        {
            throw new \NetDNS2\Exception(
                'failed to import EC public key via OpenSSL.',
                \NetDNS2\ENUM\Error::INT_FAILED_OPENSSL
            );
        }

        return $key;
    }

    /**
     * Convert a raw r||s ECDSA signature to DER SEQUENCE { INTEGER r, INTEGER s }.
     */
    private function rawToDerSignature(string $_raw, int $_part_len): string
    {
        $r = substr($_raw, 0, $_part_len);
        $s = substr($_raw, $_part_len, $_part_len);

        //
        // a DER INTEGER is minimal: drop the leading zero octets of the fixed-width value (keeping at least one octet),
        // then prepend 0x00 if the high bit is set, so the integer stays positive
        //
        $r = ltrim($r, "\x00");
        $s = ltrim($s, "\x00");

        if ( (strlen($r) == 0) || (ord($r[0]) >= 0x80) )
        {
            $r = "\x00" . $r;
        }
        if ( (strlen($s) == 0) || (ord($s[0]) >= 0x80) )
        {
            $s = "\x00" . $s;
        }

        $r_int   = "\x02" . $this->derLength(strlen($r)) . $r;
        $s_int   = "\x02" . $this->derLength(strlen($s)) . $s;
        $seq_val = $r_int . $s_int;

        return "\x30" . $this->derLength(strlen($seq_val)) . $seq_val;
    }

    /**
     * Encode an ASN.1 DER variable-length field.
     */
    private function derLength(int $_len): string
    {
        if ($_len < 0x80)
        {
            return chr($_len & 0xff);
        } elseif ($_len <= 0xff)
        {
            return "\x81" . chr($_len & 0xff);
        } else
        {
            return "\x82" . chr(($_len >> 8) & 0xff) . chr($_len & 0xff);
        }
    }

    /**
     * Authenticate a negative / empty response (NXDOMAIN or NODATA) using the NSEC or NSEC3
     * records in the authority section. Each NSEC/NSEC3 RRset is itself RRSIG-validated up to
     * the trust anchor before its denial is trusted. Throws if no valid proof is found
     * (fail-closed - an unproven negative answer is never reported as secure). $_qname is the
     * name to prove (the end of a CNAME chain); it defaults to the question name.
     *
     * @throws \NetDNS2\Exception
     */
    private function proveNegative(\NetDNS2\Packet\Response $_response, ?string $_qname = null): void
    {
        if (count($_response->question) == 0)
        {
            throw new \NetDNS2\Exception('cannot authenticate a response with no question section.',
                \NetDNS2\ENUM\Error::INT_DNSSEC_UNSIGNED);
        }

        $qname = $_qname ?? strtolower(rtrim((string)$_response->question[0]->qname, '.'));
        $qtype = $_response->question[0]->typeLabel();

        list($nsec, $nsec3) = $this->validatedDenialRecords($_response, $qname);

        //
        // one NSEC3 proof per zone and parameter set
        //
        foreach ($nsec3 as $set)
        {
            if ($this->proveNsec3($qname, $qtype, $set) == true)
            {
                return;
            }
        }

        if ( (count($nsec) > 0) && ($this->proveNsec($qname, $qtype, $nsec) == true) )
        {
            return;
        }

        $this->m_unsigned_names = [ $qname ];

        throw new \NetDNS2\Exception(
            sprintf('unable to authenticate the negative response for %s %s (no valid NSEC/NSEC3 proof).', $qname, $qtype),
            \NetDNS2\ENUM\Error::INT_DNSSEC_UNSIGNED
        );
    }

    /**
     * Returns true only when $_name lies at or below a provably insecure delegation: walking down
     * from the deepest trust anchor that encloses it, every delegation above it has a DS RRset that
     * validates, until one is reached for which the zone holding the cut proves, with validated
     * NSEC/NSEC3 records, that no DS exists (RFC 4035 section 5.2). Everything else, including a
     * failed lookup or a name no trust anchor encloses, returns false.
     *
     */
    private function provenInsecure(string $_name): bool
    {
        $name_lower = strtolower(rtrim($_name, '.'));

        //
        // the walk starts at the deepest configured trust anchor that encloses the name; that zone
        // is known to be signed
        //
        $zone = null;

        foreach ($this->m_trust_anchors as $anchor)
        {
            $owner = strtolower(rtrim((string)$anchor->name, '.'));

            if ( ($this->inZone($name_lower, $owner) == true) && ( (is_null($zone) == true) || ($this->labelCount($owner) > $this->labelCount($zone)) ) )
            {
                $zone = $owner;
            }
        }

        if (is_null($zone) == true)
        {
            return false;
        }

        $name   = $zone;
        $labels = array_slice($this->canonicalLabels($name_lower), $this->labelCount($zone));

        $prev_dnssec              = $this->m_resolver->dnssec;
        $this->m_resolver->dnssec = true;

        try
        {
            foreach ($labels as $label)
            {
                $name     = ($name === '') ? $label : $label . '.' . $name;
                $response = $this->m_resolver->query($name, 'DS');
                $ds_found = false;

                $ds_supported = false;

                foreach ($response->answer as $rr)
                {
                    //
                    // a DS with an algorithm or digest type number this library has no case for is kept as an unknown
                    // record; it is still part of the DS RRset, but can never be a supported one
                    //
                    if ( ($rr instanceof \NetDNS2\RR\DS) || ($rr->typeValue() == \NetDNS2\ENUM\RR\Type::DS->value) )
                    {
                        if (strtolower(rtrim((string)$rr->name, '.')) !== $name)
                        {
                            return false;
                        }

                        $ds_found = true;

                        if ( ($rr instanceof \NetDNS2\RR\DS) && ($this->algorithmSupported($rr->algorithm) == true) && ($this->digestSupported($rr->digesttype) == true) )
                        {
                            $ds_supported = true;
                        }
                    }
                }

                //
                // a DS RRset has to validate; the walk then continues inside the child zone. this calls
                // validate(), never state(), so it cannot recurse into itself. a validated DS RRset that lists no
                // algorithm and digest type this library supports leaves no authentication path to the child, which
                // RFC 4035 section 5.2 treats as a delegation proven to have no DS: everything below it is insecure.
                //
                if ($ds_found == true)
                {
                    $this->validate($response);

                    if ($ds_supported == false)
                    {
                        return true;
                    }

                    $zone = $name;
                    continue;
                }

                switch ($this->delegationStatus($response, $name, $zone))
                {
                    case self::CUT_INSECURE:
                    {
                        return true;
                    }
                    case self::CUT_NONE:
                    {
                        //
                        // not a zone cut: keep walking
                        //
                    }
                    break;
                    default:
                    {
                        return false;
                    }
                }
            }

        } catch (\NetDNS2\Exception $e)
        {
            return false;

        } finally
        {
            $this->m_resolver->dnssec = $prev_dnssec;
        }

        return false;
    }

    /**
     * Classify $_name from the validated NSEC/NSEC3 records of a DS response that holds no DS:
     * an insecure delegation, not a zone cut at all, or unproven. Only records of $_zone, the
     * signed zone that encloses the name, are used.
     *
     */
    private function delegationStatus(\NetDNS2\Packet\Response $_response, string $_name, string $_zone): int
    {
        list($nsec, $nsec3) = $this->validatedDenialRecords($_response, $_name, $_zone);

        //
        // NSEC: the record owned by the name decides; without one, a covering record of the
        // enclosing zone shows that the name does not exist (so it is not a zone cut)
        //
        foreach ($nsec as $rr)
        {
            if (strtolower(rtrim((string)$rr->name, '.')) === $_name)
            {
                return $this->cutBitmap($rr->type_bit_maps);
            }
        }

        foreach ($nsec as $rr)
        {
            if ($this->nsecCovers($rr, $_name) == true)
            {
                return self::CUT_NONE;
            }
        }

        //
        // NSEC3: validatedDenialRecords() groups the records by zone and parameter set; only one
        // set of the enclosing zone may take part
        //
        if (count($nsec3) != 1)
        {
            return self::CUT_UNPROVEN;
        }

        $set = reset($nsec3);

        if ( ($set[0]->algorithm != 1) || ($set[0]->iterations > 150) )
        {
            return self::CUT_UNPROVEN;
        }

        $iter = $set[0]->iterations;
        $salt = ($set[0]->salt_length == 0) ? '' : $set[0]->salt;
        $hash = $this->nsec3Hash($_name, $iter, $salt);

        foreach ($set as $rr)
        {
            if ($this->nsec3OwnerHash($rr) === $hash)
            {
                return $this->cutBitmap($rr->type_bit_maps);
            }
        }

        //
        // no NSEC3 for the name: find its closest encloser inside the zone. if the next closer
        // name is covered by an opt-out span, an unsigned delegation may exist there (RFC 5155
        // section 6); covered without opt-out, the name does not exist.
        //
        $parts = preg_split('/(?<!\\\)\./', $_name);
        if ($parts === false)
        {
            return self::CUT_UNPROVEN;
        }

        for ($i = 1; $i <= count($parts); $i++)
        {
            $encloser = implode('.', array_slice($parts, $i));

            if ($this->inZone($encloser, $_zone) == false)
            {
                break;
            }

            $encloser_hash = $this->nsec3Hash($encloser, $iter, $salt);

            foreach ($set as $rr)
            {
                if ($this->nsec3OwnerHash($rr) !== $encloser_hash)
                {
                    continue;
                }

                //
                // a delegation (NS without SOA) or DNAME owner has no names below it in this zone
                //
                if ($this->speaksForDescendants($rr->type_bit_maps) == false)
                {
                    return self::CUT_UNPROVEN;
                }

                $next_hash = $this->nsec3Hash(implode('.', array_slice($parts, $i - 1)), $iter, $salt);

                foreach ($set as $cover)
                {
                    if ($this->nsec3Covers($cover, $next_hash) == true)
                    {
                        return (($cover->flags & 0x01) == 0x01) ? self::CUT_INSECURE : self::CUT_NONE;
                    }
                }

                return self::CUT_UNPROVEN;
            }
        }

        return self::CUT_UNPROVEN;
    }

    /**
     * What a validated NSEC/NSEC3 type bitmap owned by a name says about a zone cut there: NS
     * without DS and without SOA is an insecure delegation; no NS and no DS is an ordinary name
     * of the zone; anything else (a DS that should have been returned, or the child's own apex
     * record) proves nothing.
     *
     * @param array<int,string> $_bitmap
     */
    private function cutBitmap(array $_bitmap): int
    {
        if (in_array('DS', $_bitmap, true) == true)
        {
            return self::CUT_UNPROVEN;
        }

        if (in_array('NS', $_bitmap, true) == false)
        {
            return self::CUT_NONE;
        }

        return (in_array('SOA', $_bitmap, true) == false) ? self::CUT_INSECURE : self::CUT_UNPROVEN;
    }

    /**
     * Collect and cryptographically validate the NSEC and NSEC3 RRsets from the authority
     * section. Only records whose RRSIG validates to the trust anchor, and whose signer zone
     * contains $_name (or, when $_zone is given, is exactly $_zone), are returned. NSEC3
     * records are grouped by signer zone and parameter set (algorithm, iterations, salt).
     *
     * @return array{0:list<\NetDNS2\RR\NSEC>,1:array<string,list<\NetDNS2\RR\NSEC3>>}
     */
    private function validatedDenialRecords(\NetDNS2\Packet\Response $_response, string $_name, ?string $_zone = null): array
    {
        /** @var array<string,list<\NetDNS2\RR>> $rrsets */
        $rrsets = [];

        /** @var list<\NetDNS2\RR\RRSIG> $rrsigs */
        $rrsigs = [];

        foreach ($_response->authority as $rr)
        {
            if ($rr instanceof \NetDNS2\RR\RRSIG)
            {
                $rrsigs[] = $rr;

            } elseif ( ($rr instanceof \NetDNS2\RR\NSEC) || ($rr instanceof \NetDNS2\RR\NSEC3) )
            {
                $rrsets[strtolower((string)$rr->name) . '|' . $rr->typeValue()][] = $rr;
            }
        }

        /** @var list<\NetDNS2\RR\NSEC> $nsec */
        $nsec = [];

        /** @var array<string,list<\NetDNS2\RR\NSEC3>> $nsec3 */
        $nsec3 = [];

        foreach ($rrsets as $rrset)
        {
            $sample = reset($rrset);
            if ($sample === false)
            {
                continue;
            }

            $owner  = strtolower((string)$sample->name);
            $tlabel = $sample->typeLabel();

            $validated = false;
            $signer    = '';
            $tried     = 0;

            foreach ($rrsigs as $sig)
            {
                if ( (strtolower((string)$sig->name) == $owner) && ($sig->typecovered == $tlabel) )
                {
                    if (++$tried > self::MAX_RRSIG_CANDIDATES)
                    {
                        break;
                    }

                    //
                    // a denial record is only usable under its literal owner name: the RRSIG labels field
                    // must equal the owner's label count (not counting a leading "*" label). a smaller value
                    // means the record was wildcard-expanded, so the presented owner is not what was signed.
                    //
                    $expected = $this->labelCount($owner) - (($this->isWildcardOwner($owner) == true) ? 1 : 0);

                    if ($sig->labels != $expected)
                    {
                        continue;
                    }

                    $signer = strtolower(rtrim((string)$sig->signname, '.'));

                    //
                    // the records must come from a zone that contains the name being proven (for a
                    // wildcard no-closer-match proof: from the zone that signed the answer)
                    //
                    if ( ($this->inZone($_name, $signer) == false) || ((is_null($_zone) == false) && ($signer !== $_zone)) )
                    {
                        continue;
                    }

                    try
                    {
                        $this->verifyRRSIG($sig, $rrset);
                        $this->clampTtl($sig, $rrset);
                        $validated = true;
                        break;

                    } catch (\NetDNS2\Exception $e)
                    {
                        // try the next covering RRSIG
                    }
                }
            }

            if ($validated == false)
            {
                continue;
            }

            foreach ($rrset as $rr)
            {
                if ($rr instanceof \NetDNS2\RR\NSEC3)
                {
                    //
                    // an NSEC3 owner is one hash label directly below its zone; records of different
                    // zones or parameter sets never take part in the same proof
                    //
                    if (implode('.', array_slice(explode('.', rtrim($owner, '.')), 1)) === $signer)
                    {
                        $nsec3[$signer . '|' . $rr->algorithm . '|' . $rr->iterations . '|' . (($rr->salt_length == 0) ? '' : strtolower($rr->salt))][] = $rr;
                    }

                } elseif ($rr instanceof \NetDNS2\RR\NSEC)
                {
                    if ($this->inZone(strtolower(rtrim((string)$rr->next_domain_name, '.')), $signer) == true)
                    {
                        $nsec[] = $rr;
                    }
                }
            }
        }

        return [$nsec, $nsec3];
    }

    /**
     * Returns true if the (validated) NSEC records prove non-existence of $_qname / $_qtype.
     * Handles NODATA (matching NSEC, type absent) and NXDOMAIN (name covered + the relevant
     * wildcard covered). Fail-closed: returns false when no complete proof is present.
     *
     * @param list<\NetDNS2\RR\NSEC> $_nsec
     */
    private function proveNsec(string $_qname, string $_qtype, array $_nsec): bool
    {
        //
        // NODATA: an NSEC whose owner == qname, and whose type bitmap does not list the
        // queried type (nor CNAME, which would have caused a redirect)
        //
        foreach ($_nsec as $rr)
        {
            if ($this->canonicalNameCompare(strtolower(rtrim((string)$rr->name, '.')), $_qname) === 0)
            {
                return $this->nodataBitmapOk($_qtype, $rr->type_bit_maps);
            }
        }

        //
        // NXDOMAIN: an NSEC must cover the queried name, AND an NSEC must cover the wildcard
        // at the closest encloser (proving no wildcard synthesised an answer either)
        //
        $coverer = null;

        foreach ($_nsec as $rr)
        {
            if ($this->nsecCovers($rr, $_qname) == true)
            {
                $coverer = $rr;
                break;
            }
        }

        if (is_null($coverer) == true)
        {
            return false;
        }

        //
        // the closest encloser is the longest ancestor the queried name shares with the owner or the next
        // name of the NSEC that covers it; only the wildcard directly below it could have matched
        //
        $ce = $this->commonAncestor($_qname, (string)$coverer->name);
        $nx = $this->commonAncestor($_qname, (string)$coverer->next_domain_name);

        if ($this->labelCount($nx) > $this->labelCount($ce))
        {
            $ce = $nx;
        }

        $wildcard = ($ce === '') ? '*' : '*.' . $ce;

        foreach ($_nsec as $rr)
        {
            if ($this->nsecCovers($rr, $wildcard) == true)
            {
                return true;
            }
        }

        return false;
    }

    /**
     * The longest common ancestor of two names (whole labels, compared from the top-level label down),
     * lower-cased and without a trailing dot; '' for the root.
     *
     */
    private function commonAncestor(string $_a, string $_b): string
    {
        $la = $this->canonicalLabels($_a);
        $lb = $this->canonicalLabels($_b);

        $common = [];

        for ($i = 0; $i < min(count($la), count($lb)); $i++)
        {
            if ($la[$i] !== $lb[$i])
            {
                break;
            }

            $common[] = $la[$i];
        }

        return implode('.', array_reverse($common));
    }

    /**
     * RFC 4034 §6.1 "covers" test for an NSEC RR: owner < name < next_domain_name, accounting
     * for the wraparound at the zone apex (where next_domain_name <= owner).
     *
     */
    private function nsecCovers(\NetDNS2\RR\NSEC $_rr, string $_name): bool
    {
        $owner = strtolower(rtrim((string)$_rr->name, '.'));
        $next  = strtolower(rtrim((string)$_rr->next_domain_name, '.'));

        //
        // a delegation (NS without SOA) or DNAME owner says nothing about the names below it
        //
        if ( ($this->inZone($_name, $owner) == true) && ($_name !== $owner) && ($this->speaksForDescendants($_rr->type_bit_maps) == false) )
        {
            return false;
        }

        if ($this->canonicalNameCompare($owner, $next) < 0)
        {
            return ($this->canonicalNameCompare($owner, $_name) < 0)
                && ($this->canonicalNameCompare($_name, $next) < 0);
        }

        //
        // wraparound: the owner is the last name in canonical order, so it covers everything
        // sorting after it as well as everything before the (smaller) next name
        //
        return ($this->canonicalNameCompare($_name, $owner) > 0)
            || ($this->canonicalNameCompare($_name, $next) < 0);
    }

    /**
     * Returns true if the (validated) NSEC3 records prove non-existence of $_qname / $_qtype.
     * Handles NODATA (matching NSEC3, type absent), NXDOMAIN (closest-encloser proof: closest
     * encloser matched, next closer covered, wildcard covered), and wildcard-NODATA. A next closer
     * name covered by an opt-out span throws INT_DNSSEC_UNSIGNED (the name may be an unsigned
     * delegation). Fail-closed: returns false when no complete proof is present.
     *
     * @throws \NetDNS2\Exception
     * @param list<\NetDNS2\RR\NSEC3> $_nsec3
     */
    private function proveNsec3(string $_qname, string $_qtype, array $_nsec3): bool
    {
        $sample = reset($_nsec3);
        if ($sample === false)
        {
            return false;
        }

        //
        // only SHA-1 (algorithm 1) is defined; reject excessive iteration counts (RFC 9276)
        //
        if ($sample->algorithm != 1)
        {
            return false;
        }
        if ($sample->iterations > 150)
        {
            return false;
        }

        $iter = $sample->iterations;
        $salt = ($sample->salt_length == 0) ? '' : $sample->salt;

        //
        // NODATA: an NSEC3 whose owner hash matches H(qname), with the type absent from its
        // bitmap (and no CNAME)
        //
        $qhash = $this->nsec3Hash($_qname, $iter, $salt);

        foreach ($_nsec3 as $rr)
        {
            if ($this->nsec3OwnerHash($rr) === $qhash)
            {
                return $this->nodataBitmapOk($_qtype, $rr->type_bit_maps);
            }
        }

        //
        // closest-encloser proof: the closest existing ancestor (closest encloser) must match
        // an NSEC3, and the "next closer" name (one label longer, toward qname) must be covered
        //
        $parts = preg_split('/(?<!\\\)\./', $_qname);
        if ($parts === false)
        {
            return false;
        }

        $ce = null;
        $nc = null;

        for ($i = 1; $i <= count($parts); $i++)
        {
            $ancestor = implode('.', array_slice($parts, $i));
            $ahash    = $this->nsec3Hash($ancestor, $iter, $salt);

            foreach ($_nsec3 as $rr)
            {
                if ($this->nsec3OwnerHash($rr) === $ahash)
                {
                    //
                    // the closest encloser must not be a delegation or a DNAME owner
                    //
                    if ($this->speaksForDescendants($rr->type_bit_maps) == false)
                    {
                        return false;
                    }

                    $ce = $ancestor;
                    $nc = implode('.', array_slice($parts, $i - 1));
                    break 2;
                }
            }
        }

        if ( (is_null($ce) == true) || (is_null($nc) == true) )
        {
            return false;
        }

        $nc_hash    = $this->nsec3Hash($nc, $iter, $salt);
        $nc_coverer = null;

        foreach ($_nsec3 as $rr)
        {
            if ($this->nsec3Covers($rr, $nc_hash) == true)
            {
                $nc_coverer = $rr;
                break;
            }
        }

        if (is_null($nc_coverer) == true)
        {
            return false;
        }

        //
        // opt-out (RFC 5155 §6): if the NSEC3 covering the next closer name has the opt-out
        // flag set, the name's non-existence is proven without a wildcard check (it may be an
        // unsigned/insecure delegation in the gap)
        //
        if (($nc_coverer->flags & 0x01) == 0x01)
        {
            //
            // the span may hold unsigned delegations, so this proves the name is in an insecure part of the
            // zone, not that it doesn't exist; state() then looks for the insecure delegation
            //
            $this->m_unsigned_names = [ $_qname ];

            throw new \NetDNS2\Exception(
                sprintf('%s is covered by an NSEC3 opt-out span; the response is insecure.', $_qname),
                \NetDNS2\ENUM\Error::INT_DNSSEC_UNSIGNED
            );
        }

        //
        // wildcard: either *.<closest encloser> is covered (NXDOMAIN), or it matches an NSEC3
        // whose bitmap lacks the type (wildcard NODATA)
        //
        $wildcard = ($ce === '') ? '*' : '*.' . $ce;
        $wc_hash  = $this->nsec3Hash($wildcard, $iter, $salt);

        foreach ($_nsec3 as $rr)
        {
            if ($this->nsec3OwnerHash($rr) === $wc_hash)
            {
                return $this->nodataBitmapOk($_qtype, $rr->type_bit_maps);
            }
        }

        foreach ($_nsec3 as $rr)
        {
            if ($this->nsec3Covers($rr, $wc_hash) == true)
            {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether a matching NSEC/NSEC3 type bitmap proves NODATA for the queried type: the type
     * (and CNAME) must be absent, and - per RFC 6840 §4.3 - a parent-side delegation record
     * (NS bit set, SOA bit clear) must not be used to prove NODATA for any type other than DS,
     * since such a name's other types are served by the (separate) child zone.
     *
     * @param array<int,string> $_bitmap
     */
    private function nodataBitmapOk(string $_qtype, array $_bitmap): bool
    {
        //
        // RFC 9824 (Compact Denial of Existence): an NSEC/NSEC3 whose type bitmap contains the
        // NXNAME pseudo-type is a synthesised record proving the name does not exist at all, so
        // a query for any type at that name is securely denied
        //
        if (in_array('NXNAME', $_bitmap, true) == true)
        {
            return true;
        }

        if ( (in_array($_qtype, $_bitmap, true) == true) || (in_array('CNAME', $_bitmap, true) == true) )
        {
            return false;
        }

        if ( ($_qtype !== 'DS') && (in_array('NS', $_bitmap, true) == true) && (in_array('SOA', $_bitmap, true) == false) )
        {
            return false;
        }

        //
        // a DS denial must come from the parent side of the zone cut; the child apex (SOA set) cannot give it
        //
        if ( ($_qtype === 'DS') && (in_array('SOA', $_bitmap, true) == true) )
        {
            return false;
        }

        return true;
    }

    /**
     * Whether a validated NSEC/NSEC3 record may speak for names below its owner: an ancestor
     * delegation (NS set, SOA clear) or a DNAME owner says nothing about the names below it.
     *
     * @param array<int,string> $_bitmap
     */
    private function speaksForDescendants(array $_bitmap): bool
    {
        if (in_array('DNAME', $_bitmap, true) == true)
        {
            return false;
        }

        return ( (in_array('NS', $_bitmap, true) == false) || (in_array('SOA', $_bitmap, true) == true) );
    }

    /**
     * True if $_name is $_zone itself or a name below it (both lower-case, no trailing dot). The names are compared label
     * by label, so an escaped period inside a label ("a\.example.com") is never taken as a label boundary.
     *
     */
    private function inZone(string $_name, string $_zone): bool
    {
        if ( ($_zone === '') || ($_name === $_zone) )
        {
            return true;
        }

        $zone_labels = $this->canonicalLabels($_zone);

        return (array_slice($this->canonicalLabels($_name), 0, count($zone_labels)) === $zone_labels);
    }

    /**
     * The owner hash of an NSEC3 RR: the first label of its owner name, upper-cased base32hex.
     *
     */
    private function nsec3OwnerHash(\NetDNS2\RR\NSEC3 $_rr): string
    {
        $labels = explode('.', (string)$_rr->name);

        return strtoupper($labels[0]);
    }

    /**
     * The "next hashed owner" field of an NSEC3 RR, as upper-case base32hex (it is stored
     * base64-encoded on the RR object).
     *
     */
    private function nsec3NextHash(\NetDNS2\RR\NSEC3 $_rr): string
    {
        $raw = base64_decode($_rr->hashed_owner_name);
        if ($raw === false)
        {
            return '';
        }

        return $this->base32hexEncode($raw);
    }

    /**
     * RFC 5155 §6.1 "covers" test for an NSEC3 RR: owner_hash < target < next_hash, with the
     * wraparound at the apex (where next_hash <= owner_hash). $_target is upper-case base32hex.
     *
     */
    private function nsec3Covers(\NetDNS2\RR\NSEC3 $_rr, string $_target): bool
    {
        $owner = $this->nsec3OwnerHash($_rr);
        $next  = $this->nsec3NextHash($_rr);

        if (strcmp($owner, $next) < 0)
        {
            return (strcmp($owner, $_target) < 0) && (strcmp($_target, $next) < 0);
        }

        return (strcmp($_target, $owner) > 0) || (strcmp($_target, $next) < 0);
    }

    /**
     * Compute the RFC 5155 NSEC3 hash of a name and return it as an upper-case base32hex
     * string (the form used in NSEC3 owner names). Only hash algorithm 1 (SHA-1) is defined.
     *
     * @param string $_name      the domain name to hash
     * @param int    $_iterations the additional iteration count
     * @param string $_salt_hex   the salt as a hex string ('' or '-' for an empty salt)
     *
     */
    public function nsec3Hash(string $_name, int $_iterations, string $_salt_hex): string
    {
        $dummy = 0;
        $wire  = (new \NetDNS2\Data\Domain(\NetDNS2\Data::DATA_TYPE_CANON, $_name))->encode($dummy);

        $salt = ( ($_salt_hex === '') || ($_salt_hex === '-') ) ? '' : (string)pack('H*', $_salt_hex);

        //
        // IH(0) = H(name || salt); IH(k) = H(IH(k-1) || salt)  (RFC 5155 §5)
        //
        $hash = sha1($wire . $salt, true);

        for ($i = 0; $i < $_iterations; $i++)
        {
            $hash = sha1($hash . $salt, true);
        }

        return $this->base32hexEncode($hash);
    }

    /**
     * RFC 4648 base32hex ("extended hex") encoding, upper-case, no padding. base32hex is
     * order-preserving, so encoded NSEC3 hashes can be compared with strcmp().
     *
     */
    private function base32hexEncode(string $_raw): string
    {
        $alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUV';

        $out  = '';
        $bits = 0;
        $val  = 0;

        for ($i = 0; $i < strlen($_raw); $i++)
        {
            $val   = ($val << 8) | ord($_raw[$i]);
            $bits += 8;

            while ($bits >= 5)
            {
                $bits -= 5;
                $out  .= $alphabet[($val >> $bits) & 0x1f];
            }
        }

        if ($bits > 0)
        {
            $out .= $alphabet[($val << (5 - $bits)) & 0x1f];
        }

        return $out;
    }

    /**
     * Split a name into its labels in RFC 4034 §6.1 canonical order (lower-cased, trailing
     * dot removed, and reversed so the top-level label is first for comparison).
     *
     * @return list<string>
     */
    private function canonicalLabels(string $_name): array
    {
        //
        // order on the lower-cased wire labels (RFC 4034 section 6.1), not on the presentation string, which is
        // IDN-decoded when ext-intl is loaded
        //
        $wire   = (new \NetDNS2\Data\Domain(\NetDNS2\Data::DATA_TYPE_CANON, $_name))->encode();
        $labels = [];
        $pos    = 0;

        while ( ($pos < strlen($wire)) && (ord($wire[$pos]) > 0) )
        {
            $labels[] = substr($wire, $pos + 1, ord($wire[$pos]));
            $pos     += ord($wire[$pos]) + 1;
        }

        return array_reverse($labels);
    }

    /**
     * Compare two domain names in RFC 4034 §6.1 canonical order: label by label from the
     * top-level label down, each label as a case-insensitive octet string, shorter name
     * (fewer labels) sorting first. Returns -1, 0, or 1.
     *
     */
    private function canonicalNameCompare(string $_a, string $_b): int
    {
        $la = $this->canonicalLabels($_a);
        $lb = $this->canonicalLabels($_b);

        $n = min(count($la), count($lb));

        for ($i = 0; $i < $n; $i++)
        {
            $c = strcmp($la[$i], $lb[$i]);
            if ($c !== 0)
            {
                return ($c < 0) ? -1 : 1;
            }
        }

        return count($la) <=> count($lb);
    }

    /**
     * Count the labels in a name (root / empty = 0), used for RFC 4035 §5.3 wildcard checks.
     *
     */
    private function labelCount(string $_name): int
    {
        return count($this->canonicalLabels($_name));
    }

    /**
     * whether a name's first label is the "*" of a wildcard ("*.example" or the root wildcard "*"); RFC 4034 section
     * 3.1.3 leaves that label out of the RRSIG labels count
     *
     */
    private function isWildcardOwner(string $_name): bool
    {
        $labels = $this->canonicalLabels($_name);

        return ( (count($labels) > 0) && ($labels[0] === '*') );
    }

    /**
     * For a wildcard-expanded answer, prove (via the authority NSEC/NSEC3 records) that the
     * "next closer" name - the name one label longer than the wildcard's closest encloser -
     * does not exist, so the wildcard legitimately applied. Only denial records signed by
     * $_zone (the signer of the validated answer) are used. Fail-closed.
     *
     */
    private function proveWildcardExpansion(\NetDNS2\Packet\Response $_response, string $_owner, int $_labels, string $_zone): bool
    {
        $parts = preg_split('/(?<!\\\)\./', rtrim($_owner, '.'));
        if ($parts === false)
        {
            return false;
        }

        $owner_labels = count($parts);
        if ($_labels >= $owner_labels)
        {
            return true;
        }

        //
        // next closer name = the last ($_labels + 1) labels of the owner
        //
        $nc = implode('.', array_slice($parts, $owner_labels - ($_labels + 1)));

        list($nsec, $nsec3) = $this->validatedDenialRecords($_response, strtolower($nc), $_zone);

        foreach ($nsec3 as $set)
        {
            $sample = reset($set);
            if ( ($sample !== false) && ($sample->algorithm == 1) && ($sample->iterations <= 150) )
            {
                $salt    = ($sample->salt_length == 0) ? '' : $sample->salt;
                $nc_hash = $this->nsec3Hash($nc, $sample->iterations, $salt);

                foreach ($set as $rr)
                {
                    if ($this->nsec3Covers($rr, $nc_hash) == true)
                    {
                        return true;
                    }
                }
            }
        }

        foreach ($nsec as $rr)
        {
            if ($this->nsecCovers($rr, $nc) == true)
            {
                return true;
            }
        }

        return false;
    }
}
