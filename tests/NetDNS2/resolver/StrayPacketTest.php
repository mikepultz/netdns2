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
 * Regression tests for issue #189: a stray UDP datagram - a duplicate, or a late answer to a
 * query that already timed out - sits at the head of the cached socket's receive queue. If it
 * is accepted as the answer to the next query, every following query reads the previous
 * query's answer and the resolver never recovers.
 *
 * sendUDPRequest() must discard datagrams whose header id doesn't match the request it just
 * sent, and keep reading until one does (or the timeout budget is spent).
 *
 * These tests drive a real loopback socket, but stay in one process: the client socket is
 * bound to a known port and injected into the resolver, so the answers can be queued up
 * before the read happens.
 *
 */
class StrayPacketTest extends \PHPUnit\Framework\TestCase
{
    /**
     * bind a UDP socket to an ephemeral loopback port and return it with the port chosen.
     *
     * @return array{0:resource,1:int}
     */
    private function bindLoopback(): array
    {
        $errno  = 0;
        $errstr = '';

        $sock = stream_socket_server('udp://127.0.0.1:0', $errno, $errstr, STREAM_SERVER_BIND);
        if ($sock === false)
        {
            $this->markTestSkipped('unable to bind a loopback UDP socket: ' . $errstr);
        }

        $name = stream_socket_get_name($sock, false);
        if ($name === false)
        {
            $this->markTestSkipped('unable to read the bound socket name.');
        }

        $pos = strrpos($name, ':');
        if ($pos === false)
        {
            $this->markTestSkipped('unexpected bound socket name: ' . $name);
        }

        return [ $sock, intval(substr($name, $pos + 1)) ];
    }

    /**
     * turn a request's wire data into a NOERROR response, optionally overriding the header id
     * so it looks like the answer to some other query.
     *
     */
    private function makeResponse(string $_request, ?int $_id = null): string
    {
        $id = (is_null($_id) == true) ? substr($_request, 0, 2) : pack('n', $_id & 0xffff);

        return $id . pack('n', 0x8180) . substr($_request, 4);
    }

    /**
     * build a resolver whose cached UDP socket is a real loopback socket bound to a known
     * port, so datagrams can be queued on it before the read.
     *
     * @return array{0:\NetDNS2\Resolver,1:resource,2:int}
     */
    private function primedResolver(float $_timeout): array
    {
        //
        // the fake name server, and a second throwaway bind used only to pick a free port for
        // the client side (the client socket must be on a known port so we can send to it)
        //
        list($server, $server_port) = $this->bindLoopback();
        list($probe, $client_port)  = $this->bindLoopback();

        fclose($probe);

        $resolver = new \NetDNS2\Resolver([

            'nameservers' => [ '127.0.0.1' ],
            'dns_port'    => $server_port,
            'timeout'     => $_timeout,
            'cache_type'  => \NetDNS2\Cache::CACHE_TYPE_NONE
        ]);

        //
        // open the client socket ourselves so we control its source port, then hand it to the
        // resolver the same way a previous query would have left it cached
        //
        $socket = new \NetDNS2\Socket(\NetDNS2\Socket::SOCK_DGRAM, '127.0.0.1', $server_port, $_timeout);
        $socket->bindAddress('127.0.0.1', $client_port);

        if ($socket->open() === false)
        {
            fclose($server);
            $this->markTestSkipped('unable to open the client socket: ' . $socket->last_error);
        }

        $ref  = new \ReflectionProperty(\NetDNS2\Client::class, 'sock');

        /** @var array<int,array<string,\NetDNS2\Socket>> $sock */
        $sock = $ref->getValue($resolver);

        $sock[\NetDNS2\Socket::SOCK_DGRAM]['127.0.0.1'] = $socket;

        $ref->setValue($resolver, $sock);

        return [ $resolver, $server, $client_port ];
    }

    /**
     * build a resolver whose cached TCP socket is a real, connected loopback socket, and hand
     * back the server side of that connection so messages can be queued on it.
     *
     * @return array{0:\NetDNS2\Resolver,1:resource,2:resource}
     */
    private function primedTcpResolver(float $_timeout): array
    {
        $errno  = 0;
        $errstr = '';

        $listener = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        if ($listener === false)
        {
            $this->markTestSkipped('unable to bind a loopback TCP socket: ' . $errstr);
        }

        $name = stream_socket_get_name($listener, false);
        if ($name === false)
        {
            $this->markTestSkipped('unable to read the bound socket name.');
        }

        $pos  = strrpos($name, ':');
        $port = ($pos === false) ? 0 : intval(substr($name, $pos + 1));

        $resolver = new \NetDNS2\Resolver([

            'nameservers' => [ '127.0.0.1' ],
            'dns_port'    => $port,
            'timeout'     => $_timeout,
            'cache_type'  => \NetDNS2\Cache::CACHE_TYPE_NONE
        ]);

        //
        // connecting completes the handshake against the listener's backlog, so the server end
        // can be accepted without anything else running concurrently
        //
        $socket = new \NetDNS2\Socket(\NetDNS2\Socket::SOCK_STREAM, '127.0.0.1', $port, $_timeout);

        if ($socket->open() === false)
        {
            fclose($listener);
            $this->markTestSkipped('unable to open the client socket: ' . $socket->last_error);
        }

        $peer = stream_socket_accept($listener, 2);
        if ($peer === false)
        {
            fclose($listener);
            $this->markTestSkipped('unable to accept the loopback connection.');
        }

        $ref  = new \ReflectionProperty(\NetDNS2\Client::class, 'sock');

        /** @var array<int,array<string,\NetDNS2\Socket>> $sock */
        $sock = $ref->getValue($resolver);

        $sock[\NetDNS2\Socket::SOCK_STREAM]['127.0.0.1'] = $socket;

        $ref->setValue($resolver, $sock);

        return [ $resolver, $listener, $peer ];
    }

    /**
     * frame a DNS message the way TCP transport requires (RFC 1035 §4.2.2): a two-octet
     * length field followed by the message.
     *
     */
    private function frame(string $_message): string
    {
        return pack('n', strlen($_message)) . $_message;
    }

    /**
     * a stray datagram queued ahead of the real answer must be discarded, not returned as the
     * answer to this query.
     *
     */
    public function testStrayDatagramIsDiscarded(): void
    {
        list($resolver, $server, $client_port) = $this->primedResolver(2.0);

        $request = new \NetDNS2\Packet\Request('example.com', 'A', 'IN');
        $data    = $request->get();

        //
        // queue a stray answer to some other query, then the real one. both are delivered
        // from the name server's address, so the connected client socket accepts them.
        //
        $stray = $this->makeResponse($data, ($request->header->id + 1) & 0xffff);
        $real  = $this->makeResponse($data);

        stream_socket_sendto($server, $stray, 0, '127.0.0.1:' . $client_port);
        stream_socket_sendto($server, $real, 0, '127.0.0.1:' . $client_port);

        $method = new \ReflectionMethod(\NetDNS2\Client::class, 'sendUDPRequest');

        /** @var \NetDNS2\Packet\Response $response */
        $response = $method->invoke($resolver, '127.0.0.1', $data);

        fclose($server);

        $this->assertSame($request->header->id, $response->header->id, 'the stray datagram should have been skipped');
        $this->assertSame('example.com', (string)$response->question[0]->qname);
    }

    /**
     * several strays in a row must all be skipped, not just the first.
     *
     */
    public function testMultipleStrayDatagramsAreDiscarded(): void
    {
        list($resolver, $server, $client_port) = $this->primedResolver(2.0);

        $request = new \NetDNS2\Packet\Request('example.com', 'A', 'IN');
        $data    = $request->get();

        for ($i = 1; $i <= 4; $i++)
        {
            $stray = $this->makeResponse($data, ($request->header->id + $i) & 0xffff);

            stream_socket_sendto($server, $stray, 0, '127.0.0.1:' . $client_port);
        }

        stream_socket_sendto($server, $this->makeResponse($data), 0, '127.0.0.1:' . $client_port);

        $method = new \ReflectionMethod(\NetDNS2\Client::class, 'sendUDPRequest');

        /** @var \NetDNS2\Packet\Response $response */
        $response = $method->invoke($resolver, '127.0.0.1', $data);

        fclose($server);

        $this->assertSame($request->header->id, $response->header->id);
    }

    /**
     * if nothing but strays ever arrive, the query must fail rather than return one of them;
     * discarding must not turn into an unbounded wait either.
     *
     */
    public function testOnlyStrayDatagramsFailsWithinTheTimeout(): void
    {
        list($resolver, $server, $client_port) = $this->primedResolver(0.5);

        $request = new \NetDNS2\Packet\Request('example.com', 'A', 'IN');
        $data    = $request->get();

        for ($i = 1; $i <= 3; $i++)
        {
            $stray = $this->makeResponse($data, ($request->header->id + $i) & 0xffff);

            stream_socket_sendto($server, $stray, 0, '127.0.0.1:' . $client_port);
        }

        $method = new \ReflectionMethod(\NetDNS2\Client::class, 'sendUDPRequest');

        $start  = microtime(true);
        $thrown = null;

        try
        {
            $method->invoke($resolver, '127.0.0.1', $data);

        } catch (\NetDNS2\Exception $e)
        {
            $thrown = $e;
        }

        $elapsed = microtime(true) - $start;

        fclose($server);

        $this->assertNotNull($thrown, 'a query answered only by strays must throw');
        $this->assertSame(\NetDNS2\ENUM\Error::INT_FAILED_SOCKET->value, $thrown->getCode(), 'a timeout is a socket failure');

        //
        // one deadline for the whole exchange: allow half a timeout of slack, which a second full wait would exceed
        //
        $this->assertLessThan(0.75, $elapsed, 'the discard loop must stay bounded by the timeout');
    }

    /**
     * the same desync exists over TCP: cached connections are reused, so a stale message left
     * on the stream would be read as the answer to the next request.
     *
     */
    public function testTcpStaleMessageIsDiscarded(): void
    {
        list($resolver, $listener, $peer) = $this->primedTcpResolver(2.0);

        $request = new \NetDNS2\Packet\Request('example.com', 'A', 'IN');
        $data    = $request->get();

        //
        // a leftover answer to some earlier request, then the real one
        //
        fwrite($peer, $this->frame($this->makeResponse($data, ($request->header->id + 1) & 0xffff)));
        fwrite($peer, $this->frame($this->makeResponse($data)));

        $method = new \ReflectionMethod(\NetDNS2\Client::class, 'sendTCPRequest');

        /** @var \NetDNS2\Packet\Response $response */
        $response = $method->invoke($resolver, '127.0.0.1', $data, false);

        fclose($peer);
        fclose($listener);

        $this->assertSame($request->header->id, $response->header->id, 'the stale message should have been skipped');
        $this->assertSame('example.com', (string)$response->question[0]->qname);
        $this->assertSame(\NetDNS2\Socket::SOCK_STREAM, $response->answer_socket_type);
    }

    /**
     * an AXFR is read as a series of messages; a stale message ahead of the transfer must be
     * skipped, and the continuation messages that follow still assembled into one response.
     *
     */
    public function testTcpAxfrSkipsStaleMessageBeforeTheTransfer(): void
    {
        list($resolver, $listener, $peer) = $this->primedTcpResolver(2.0);

        $request = new \NetDNS2\Packet\Request('example.com', 'AXFR', 'IN');
        $data    = $request->get();

        //
        // build the two halves of a transfer: each is a response carrying one SOA, so the
        // second SOA is what ends the transfer
        //
        $first  = new \NetDNS2\Packet\Request('example.com', 'AXFR', 'IN');
        $second = new \NetDNS2\Packet\Request('example.com', 'AXFR', 'IN');

        foreach([ $first, $second ] as $packet)
        {
            $packet->header->id      = $request->header->id;
            $packet->header->qr      = \NetDNS2\Header::QR_RESPONSE;
            $packet->answer          = [ \NetDNS2\RR::fromString('example.com. 300 IN SOA ns.example.com. admin.example.com. 1 2 3 4 5') ];
            $packet->header->ancount = 1;
        }

        //
        // a leftover answer to an earlier request, then the transfer itself
        //
        fwrite($peer, $this->frame($this->makeResponse($data, ($request->header->id + 1) & 0xffff)));
        fwrite($peer, $this->frame($first->get()));
        fwrite($peer, $this->frame($second->get()));

        $method = new \ReflectionMethod(\NetDNS2\Client::class, 'sendTCPRequest');

        /** @var \NetDNS2\Packet\Response $response */
        $response = $method->invoke($resolver, '127.0.0.1', $data, true);

        fclose($peer);
        fclose($listener);

        $this->assertSame($request->header->id, $response->header->id, 'the stale message should have been skipped');
        $this->assertCount(2, $response->answer, 'both transfer messages should have been assembled');
    }
}
