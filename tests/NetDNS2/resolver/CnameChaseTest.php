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
 * A Resolver subclass that serves canned responses instead of using the network, keyed by
 * "qname|qtype". This exercises the resolver's CNAME-chasing logic end-to-end without sockets.
 *
 */
class MockChaseResolver extends \NetDNS2\Resolver
{
    /** @var array<string,\NetDNS2\Packet\Response> */
    public array $responses = [];

    /** @var array<int,string> the questions that were asked, in order */
    public array $asked = [];

    /** @var array<int,\NetDNS2\Packet\Request> the requests that were answered, in order */
    public array $requests = [];

    protected function sendPacket(\NetDNS2\Packet\Request $_request, bool $_use_tcp = false): \NetDNS2\Packet\Response
    {
        $key = strtolower(rtrim((string)$_request->question[0]->qname, '.')) . '|' . $_request->question[0]->typeLabel();

        $this->asked[] = $key;

        if (isset($this->responses[$key]) == false)
        {
            //
            // record the failure the way Client::sendPacket() does
            //
            $this->last_exception = new \NetDNS2\Exception(sprintf('no canned response for %s', $key), \NetDNS2\ENUM\Error::INT_FAILED_NAMESERVER);

            throw $this->last_exception;
        }

        $this->requests[] = $_request;

        return $this->responses[$key];
    }
}

/**
 * End-to-end tests of the Resolver CNAME-chasing behaviour using a mock transport.
 *
 */
class CnameChaseTest extends \PHPUnit\Framework\TestCase
{
    /**
     * @param array<int,string> $_answers
     */
    private function response(string $_qname, string $_qtype, array $_answers): \NetDNS2\Packet\Response
    {
        $req = new \NetDNS2\Packet\Request($_qname, $_qtype, 'IN');

        foreach($_answers as $line)
        {
            $req->answer[] = \NetDNS2\RR::fromString($line);
        }

        $req->header->qr      = 1;
        $req->header->ancount = count($req->answer);

        $data = $req->get();

        return new \NetDNS2\Packet\Response($data, strlen($data));
    }

    /**
     * with cname_chase enabled, a CNAME-only answer is followed and the final A record is
     * merged into the response.
     *
     */
    public function testChaseFollowsCnameToFinalAnswer(): void
    {
        $r = new MockChaseResolver([ 'nameservers' => [ '127.0.0.1' ] ]);
        $r->cname_chase = true;

        $r->responses = [
            'www.example.com|A' => $this->response('www.example.com', 'A', [ 'www.example.com. 300 IN CNAME web.example.com.' ]),
            'web.example.com|A' => $this->response('web.example.com', 'A', [ 'web.example.com. 300 IN A 192.0.2.7' ]),
        ];

        $res = $r->query('www.example.com', 'A');

        $types = [];
        foreach($res->answer as $rr)
        {
            $types[] = $rr->type->label();
        }

        $this->assertContains('CNAME', $types);
        $this->assertContains('A', $types, 'the chased A record must be merged into the answer');
    }

    /**
     * with cname_chase disabled (default), the CNAME-only answer is returned untouched.
     *
     */
    public function testNoChaseWhenDisabled(): void
    {
        $r = new MockChaseResolver([ 'nameservers' => [ '127.0.0.1' ] ]);

        $r->responses = [
            'www.example.com|A' => $this->response('www.example.com', 'A', [ 'www.example.com. 300 IN CNAME web.example.com.' ]),
        ];

        $res = $r->query('www.example.com', 'A');

        $this->assertCount(1, $res->answer);
        $this->assertSame('CNAME', $res->answer[0]->type->label());
        $this->assertSame([ 'www.example.com|A' ], $r->asked, 'no follow-up query should be made');
    }

    /**
     * a CNAME loop must terminate (bounded recursion) rather than hang.
     *
     */
    public function testCnameLoopTerminates(): void
    {
        $r = new MockChaseResolver([ 'nameservers' => [ '127.0.0.1' ] ]);
        $r->cname_chase = true;

        $r->responses = [
            'a.example.com|A' => $this->response('a.example.com', 'A', [ 'a.example.com. 300 IN CNAME b.example.com.' ]),
            'b.example.com|A' => $this->response('b.example.com', 'A', [ 'b.example.com. 300 IN CNAME a.example.com.' ]),
        ];

        $res = $r->query('a.example.com', 'A');

        //
        // it must return (not hang); no A is ever found, so the loop bound stops the chase
        //
        $this->assertInstanceOf(\NetDNS2\Packet\Response::class, $res);
        $this->assertLessThan(40, count($r->asked), 'the chase must be bounded, not unbounded');
    }

    /**
     * strict query mode keeps only records of the asked type number, and a query for a type with no case, by its
     * TYPEnnn name, is chased through a CNAME
     *
     */
    public function testChaseForUnknownType(): void
    {
        $r = new MockChaseResolver([ 'nameservers' => [ '127.0.0.1' ] ]);
        $r->cname_chase       = true;
        $r->strict_query_mode = true;

        $r->responses = [
            'www.example.com|TYPE61440' => $this->response('www.example.com', 'TYPE61440', [ 'www.example.com. 300 IN CNAME web.example.com.' ]),
            'web.example.com|TYPE61440' => $this->response('web.example.com', 'TYPE61440', [ 'web.example.com. 300 IN TYPE61440 \# 1 2A' ]),
        ];

        $res = $r->query('web.example.com', 'TYPE61440');

        $this->assertCount(1, $res->answer);

        $r->responses['web.example.com|TYPE61441'] = $this->response('web.example.com', 'TYPE61441', [ 'web.example.com. 300 IN TYPE61440 \# 1 2A' ]);

        $this->assertCount(0, $r->query('web.example.com', 'TYPE61441')->answer, 'strict mode must drop a record of another unknown type');

        $r->strict_query_mode = false;
        $r->asked             = [];

        $res = $r->query('www.example.com', 'TYPE61440');

        $this->assertSame([ 'www.example.com|TYPE61440', 'web.example.com|TYPE61440' ], $r->asked);
        $this->assertSame('TYPE61440', $res->answer[1]->typeLabel());
    }

    /**
     * a CNAME in the answer that doesn't start at the query name is no chain to follow: no second query is made
     *
     */
    public function testNoChaseWithoutChainFromQueryName(): void
    {
        $r = new MockChaseResolver([ 'nameservers' => [ '127.0.0.1' ] ]);
        $r->cname_chase = true;

        $r->responses = [
            'www.example.com|A' => $this->response('www.example.com', 'A', [ 'other.example.com. 300 IN CNAME web.example.com.' ]),
        ];

        $r->query('www.example.com', 'A');

        $this->assertSame([ 'www.example.com|A' ], $r->asked);
    }

    /**
     * a failed follow-up query leaves the CNAME-only response, and doesn't report its failure as the outer query's
     *
     */
    public function testFailedChaseKeepsLastException(): void
    {
        $r = new MockChaseResolver([ 'nameservers' => [ '127.0.0.1' ] ]);
        $r->cname_chase = true;

        $r->responses = [
            'www.example.com|A' => $this->response('www.example.com', 'A', [ 'www.example.com. 300 IN CNAME web.example.com.' ]),
        ];

        $res = $r->query('www.example.com', 'A');

        $this->assertSame([ 'www.example.com|A', 'web.example.com|A' ], $r->asked);
        $this->assertCount(1, $res->answer);
        $this->assertNull($r->last_exception);
        $this->assertSame([], $r->last_exception_list);
    }

    /**
     * a TSIG has to be the last record in the additional section (RFC 8945 section 5.1), after the OPT that DNSSEC
     * adds
     *
     */
    public function testTsigFollowsOpt(): void
    {
        $r = new MockChaseResolver([ 'nameservers' => [ '127.0.0.1' ] ]);
        $r->dnssec = true;
        $r->signTSIG('test-key', base64_encode('test-secret'), \NetDNS2\RR\TSIG::HMAC_SHA256);

        $r->responses = [
            'www.example.com|A' => $this->response('www.example.com', 'A', [ 'www.example.com. 300 IN A 192.0.2.1' ]),
        ];

        $r->query('www.example.com', 'A');

        $additional = $r->requests[0]->additional;

        $this->assertCount(2, $additional);
        $this->assertInstanceOf(\NetDNS2\RR\OPT::class, $additional[0]);
        $this->assertInstanceOf(\NetDNS2\RR\TSIG::class, $additional[1]);
    }
}
