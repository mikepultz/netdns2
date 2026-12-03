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

namespace NetDNS2;

/**
 * register the auto-load function
 *
 */
spl_autoload_register(function(string $_class): void
{
    if (strncmp($_class, 'NetDNS2\\', 8) != 0)
    {
        return;
    }

    //
    // only ever load from the library's own directory, and treat a missing file as "not ours"
    //
    $file = __DIR__ . DIRECTORY_SEPARATOR . \str_replace('\\', DIRECTORY_SEPARATOR, substr($_class, 8)) . '.php';

    if (is_file($file) == true)
    {
        require_once $file;
    }
});

/**
 * This is the main resolver class, providing DNS query functions.
 *
 * Not final, so it can be subclassed - e.g. to override the protected sendPacket() seam with
 * canned responses for testing/mocking (see issue #166), or to customize query behaviour.
 *
 */
class Resolver extends Client
{
    /**
     * recursion guard for CNAME chasing (chaseCNAME)
     */
    private int $m_cname_depth = 0;

    /**
     * Constructor - creates a new \NetDNS2\Resolver object
     *
     * @param array<string,mixed> $_options either an array with options or null
     *
     */
    public function __construct(?array $_options = null)
    {
        parent::__construct($_options);
    }

    /**
     * does a basic DNS lookup query
     *
     * @param string $_name  the DNS name to loookup
     * @param string $_type  the name of the RR type to lookup
     * @param string $_class the name of the RR class to lookup
     *
     * @throws \NetDNS2\Exception
     *
     */
    public function query(string $_name, string $_type = 'A', string $_class = 'IN'): \NetDNS2\Packet\Response
    {
        //
        // init some network settings
        //
        $this->initNetwork();

        //
        // make sure we have some name servers set
        //
        $this->checkServers(\NetDNS2\Client::RESOLV_CONF);

        //
        // we dont' support incremental zone tranfers; so if it's requested, a full zone transfer can be returned
        //
        if ($_type == 'IXFR')
        {
            $_type = 'AXFR';
        }

        //
        // if the name *looks* too short, then append the domain from the config
        //
        if ( (strpos($_name, '.') === false) && (strlen($this->domain) > 0) && ($_type != 'PTR') )
        {
            $_name .= '.' . strtolower($this->domain);
        }

        //
        // clear the name compression cache
        //
        \NetDNS2\Data::$compressed = [];

        //
        // create a new packet based on the input
        //
        $packet = new \NetDNS2\Packet\Request($_name, $_type, $_class);

        //
        // check for the DNSSEC flag, and if it's true, then add an OPT RR to the additional section, and set the DO flag to 1.
        //
        if ($this->dnssec == true)
        {
            $this->edns->dnssec(true);
        }

        //
        // look for additional EDNS request objects; merge all options into a single OPT record
        // per RFC 6891 §6.1.1 ("at most one OPT RR in the additional data section")
        //
        $merged_opt = $this->edns->build($this->dnssec_payload_size);
        if ($merged_opt !== null)
        {
            $packet->additional[]    = $merged_opt;
            $packet->header->arcount = count($packet->additional);
        }

        //
        // check for an authentication method; either TSIG or SIG. it goes after the OPT record: a TSIG (RFC 8945 section
        // 5.1) and a SIG(0) (RFC 2931 section 3.1) must be the last record in the additional section
        //
        if ( (is_null($this->auth_signature) == false) && (($this->auth_signature instanceof \NetDNS2\RR\TSIG) || ($this->auth_signature instanceof \NetDNS2\RR\SIG)) )
        {
            $packet->additional[]    = clone $this->auth_signature;
            $packet->header->arcount = count($packet->additional);
        }

        //
        // set the DNSSEC AD or CD bits
        //
        if ($this->dnssec_ad_flag == true)
        {
            $packet->header->ad = 1;
        }
        if ($this->dnssec_cd_flag == true)
        {
            $packet->header->cd = 1;
        }

        //
        // if caching is turned on, then hash the question and do a cache lookup.
        //
        // don't use the cache for zone transfers
        //
        $packet_hash = '';

        if ( ($this->use_cache == true) && ($this->cacheable($_type) == true) )
        {
            //
            // build the key and check for it in the cache. the key binds the entry to the client context (name servers, port, transport, flags and the auth signature
            // identity), so an answer cached by a plain client is never served to a TSIG, SIG(0) or DoT client. cname_chase and strict_query_mode change the
            // response before it is cached, so they are part of the context as well.
            //
            $context = implode(',', $this->nameservers) . '|' . $this->dns_port . '|' . intval($this->use_tls) . '|' . intval($this->recurse) . '|' . intval($this->dnssec) . '|' . intval($this->dnssec_cd_flag) . '|' . intval($this->cname_chase) . '|' . intval($this->strict_query_mode);

            if ($this->auth_signature instanceof \NetDNS2\RR\TSIG)
            {
                $context .= '|tsig:' . $this->auth_signature->name . ':' . $this->auth_signature->algorithm . ':' . hash('sha256', $this->auth_signature->key);

            } elseif ($this->auth_signature instanceof \NetDNS2\RR\SIG)
            {
                $context .= '|sig0:' . $this->auth_signature->signname . ':' . $this->auth_signature->keytag;
            }

            $packet_hash = hash('xxh128', $context . '|' . $packet->question[0]->qname . '|' . $packet->question[0]->typeLabel() . '|' . $packet->question[0]->qclass->label());

            $response = $this->cache->get($packet_hash);

            //
            // a key match is not proof of a question match: only accept the cached response when it answers this question;
            // otherwise fall through to a live lookup, which overwrites the entry
            //
            if ( ($response !== false) && (count($response->question) > 0) &&
                (strcasecmp(rtrim((string)$response->question[0]->qname, '.'), rtrim((string)$packet->question[0]->qname, '.')) == 0) &&
                ($response->question[0]->typeValue() == $packet->question[0]->typeValue()) && ($response->question[0]->qclass == $packet->question[0]->qclass) )
            {
                return $response;
            }
        }

        //
        // set the RD (recursion desired) bit to 1 / 0 depending on the config setting.
        //
        if ($this->recurse == false)
        {
            $packet->header->rd = 0;
        } else
        {
            $packet->header->rd = 1;
        }

        //
        // RFC 8467 - pad the query to a 128-octet boundary when sending over an encrypted
        // transport (DoT or DoH), where padding meaningfully improves privacy
        //
        if ($this->auto_padding == true)
        {
            $encrypted = $this->use_tls;

            foreach($this->nameservers as $ns)
            {
                if (strncasecmp($ns, 'https://', 8) == 0)
                {
                    $encrypted = true;
                    break;
                }
            }

            if ($encrypted == true)
            {
                $this->applyEdnsPadding($packet);
            }
        }

        //
        // send the packet and get back the response
        //
        // *always* use TCP for zone transfers
        //
        $response = $this->sendPacket($packet, ($_type == 'AXFR') ? true : $this->use_tcp);

        //
        // if strict mode is enabled, then make sure that the name that was looked up is *actually* in the response object.
        //
        // only do this is strict_query_mode is turned on, AND we've received some answers; no point doing any else if there were no answers.
        //
        if ( ($this->strict_query_mode == true) && ($response->header->ancount > 0) )
        {
            $found = false;

            //
            // look for the requested name/type/class
            //
            foreach($response->answer as $index => $object)
            {
                if ( (strcasecmp(trim($object->name->value(), '.'), trim($packet->question[0]->qname->value(), '.')) == 0) &&
                    ($object->typeValue() == $packet->question[0]->typeValue()) && ($object->class == $packet->question[0]->qclass) )
                {
                    $found = true;
                    break;
                }
            }

            //
            // if it's not found, then unset the answer section; it's not correct to throw an exception here; if the hostname didn't exist, then
            // sendPacket() would have already thrown an NXDOMAIN error- so the host *exists*, but just not the request type/class.
            //
            // the correct response in this case, is an empty answer section; the authority section may still have usual information, like a SOA record.
            //
            if ($found == false)
            {
                $response->answer = [];
                $response->header->ancount = 0;
            }
        }

        //
        // follow CNAME chains if requested and the requested type isn't already present
        //
        if ( ($this->cname_chase == true) && ($_type != 'AXFR')
            && ($packet->question[0]->qtype != \NetDNS2\ENUM\RR\Type::CNAME)
            && ($packet->question[0]->qtype != \NetDNS2\ENUM\RR\Type::ANY) )
        {
            $this->chaseCNAME($response, $packet->question[0]->typeValue(), $_class);
        }

        //
        // cache the response object
        //
        if ( ($this->use_cache == true) && ($this->cacheable($_type) == true) )
        {
            $this->cache->put($packet_hash, $response);
        }

        return $response;
    }

    /**
     * follows a CNAME chain: if the response contains a CNAME (or chain) for the queried name
     * but not the requested type, find the canonical name at the end of the chain, re-query it
     * for the requested type, and merge the answers into $_response. Bounded against loops.
     *
     * @throws \NetDNS2\Exception
     *
     */
    private function chaseCNAME(\NetDNS2\Packet\Response $_response, int $_qtype, string $_class): void
    {
        //
        // if the requested type is already in the answer, there is nothing to chase
        //
        foreach($_response->answer as $rr)
        {
            if ($rr->typeValue() == $_qtype)
            {
                return;
            }
        }

        //
        // build a map of CNAME owner -> target from the answer section
        //
        $targets = [];

        foreach($_response->answer as $rr)
        {
            if ($rr instanceof \NetDNS2\RR\CNAME)
            {
                $targets[strtolower(rtrim((string)$rr->name, '.'))] = strtolower(rtrim((string)$rr->cname, '.'));
            }
        }

        if (count($targets) == 0)
        {
            return;
        }

        //
        // walk the chain from the queried name to the canonical name at its end
        //
        $qname = strtolower(rtrim((string)$_response->question[0]->qname, '.'));
        $name  = $qname;
        $seen  = [];

        while(isset($targets[$name]) == true)
        {
            $next = $targets[$name];

            //
            // a loop within the returned chain
            //
            if (isset($seen[$next]) == true)
            {
                return;
            }

            $seen[$next] = true;
            $name        = $next;
        }

        //
        // no CNAME in the answer starts at the queried name, so there is no chain to follow; asking again would only
        // repeat the same query
        //
        if ($name === $qname)
        {
            return;
        }

        //
        // bound recursion across the follow-up queries
        //
        if ($this->m_cname_depth >= 16)
        {
            return;
        }

        $this->m_cname_depth++;

        //
        // the follow-up query records its own failures in last_exception; keep the outer query's, since a failed
        // follow-up leaves the outer response as it was
        //
        $last_exception      = $this->last_exception;
        $last_exception_list = $this->last_exception_list;

        try
        {
            $sub = $this->query($name, \NetDNS2\ENUM\RR\Type::labelOf($_qtype), $_class);

            foreach($sub->answer as $rr)
            {
                $_response->answer[] = clone $rr;
            }

            $_response->header->ancount = count($_response->answer);

        } catch(\NetDNS2\Exception $e)
        {
            //
            // leave the partial (CNAME-only) response as-is if the follow-up fails
            //
            $this->last_exception      = $last_exception;
            $this->last_exception_list = $last_exception_list;

        } finally
        {
            $this->m_cname_depth--;
        }
    }

    /**
     * does an inverse query for the given RR; most DNS servers do not implement inverse queries, but they should be able to return "not implemented"
     *
     * @param \NetDNS2\RR $_rr the RR object to lookup
     *
     * @throws \NetDNS2\Exception
     *
     */
    public function iquery(\NetDNS2\RR $_rr): \NetDNS2\Packet\Response
    {
        //
        // init some network settings
        //
        $this->initNetwork();

        //
        // make sure we have some name servers set
        //
        $this->checkServers(\NetDNS2\Client::RESOLV_CONF);

        //
        // create an empty packet
        //
        $packet = new \NetDNS2\Packet\Request(strval($_rr->name), 'A', 'IN');

        //
        // unset the question
        //
        $packet->question = [];
        $packet->header->qdcount = 0;

        //
        // set the opcode to IQUERY
        //
        $packet->header->opcode = \NetDNS2\ENUM\OpCode::IQUERY;

        //
        // add the given RR as the answer
        //
        $packet->answer[] = clone $_rr;
        $packet->header->ancount = 1;

        //
        // check for an authentication method; either TSIG or SIG
        //
        if ( (($this->auth_signature instanceof \NetDNS2\RR\TSIG) == true) || (($this->auth_signature instanceof \NetDNS2\RR\SIG) == true) )
        {
            $packet->additional[] = clone $this->auth_signature;
            $packet->header->arcount = count($packet->additional);
        }

        //
        // send the packet and get back the response
        //
        return $this->sendPacket($packet, $this->use_tcp);
    }
}
