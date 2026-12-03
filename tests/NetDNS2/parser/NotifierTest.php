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
 * Offline tests for \NetDNS2\Notifier packet construction (RFC 1996 DNS NOTIFY).
 *
 * These verify the NOTIFY packet is built correctly (opcode, zone/question section, and the
 * notify "answer" section) without sending any network traffic.
 *
 */
class NotifierTest extends \PHPUnit\Framework\TestCase
{
    private function getPacket(\NetDNS2\Notifier $_notifier): \NetDNS2\Packet\Request
    {
        $ref = new \ReflectionProperty(\NetDNS2\Notifier::class, 'm_packet');

        /** @var \NetDNS2\Packet\Request $packet */
        $packet = $ref->getValue($_notifier);

        return $packet;
    }

    /**
     * The Notifier packet carries opcode=NOTIFY and the zone in the question section.
     *
     */
    public function testOpcodeAndZone(): void
    {
        $n = new \NetDNS2\Notifier('example.com', [ 'nameservers' => [ '127.0.0.1' ] ]);

        $packet = $this->getPacket($n);

        $this->assertSame(\NetDNS2\ENUM\OpCode::NOTIFY, $packet->header->opcode);
        $this->assertCount(1, $packet->question);
        $this->assertSame('example.com', (string)$packet->question[0]->qname);
        $this->assertSame('SOA', $packet->question[0]->qtype->label());
    }

    /**
     * add() places an in-zone RR in the notify (answer) section.
     *
     */
    public function testAddPutsRRInAnswer(): void
    {
        $n = new \NetDNS2\Notifier('example.com', [ 'nameservers' => [ '127.0.0.1' ] ]);

        /** @var \NetDNS2\RR\SOA $rr */
        $rr = \NetDNS2\RR::fromString('example.com. 300 IN SOA ns.example.com. admin.example.com. 1 2 3 4 5');

        $n->add($rr);

        $packet = $this->getPacket($n);

        $this->assertCount(1, $packet->answer);
        $this->assertSame('SOA', $packet->answer[0]->type->label());
    }

    /**
     * add() with a name that does not belong to the zone throws \NetDNS2\Exception.
     *
     */
    public function testAddRejectsNameOutsideZone(): void
    {
        $this->expectException(\NetDNS2\Exception::class);

        $n = new \NetDNS2\Notifier('example.com', [ 'nameservers' => [ '127.0.0.1' ] ]);

        /** @var \NetDNS2\RR\A $rr */
        $rr = \NetDNS2\RR::fromString('host.other.org. 300 IN A 192.0.2.1');

        $n->add($rr);
    }

    /**
     * add() must reject a suffix-confusion name (e.g. "notexample.com" for zone
     * "example.com") that merely ends with the zone string but is not within it.
     *
     */
    public function testAddRejectsSuffixConfusionName(): void
    {
        $this->expectException(\NetDNS2\Exception::class);

        $n = new \NetDNS2\Notifier('example.com', [ 'nameservers' => [ '127.0.0.1' ] ]);

        /** @var \NetDNS2\RR\A $rr */
        $rr = \NetDNS2\RR::fromString('notexample.com. 300 IN A 192.0.2.1');

        $n->add($rr);
    }

    /**
     * add() deduplicates identical RRs in the notify section.
     *
     */
    public function testAddDeduplicates(): void
    {
        $n = new \NetDNS2\Notifier('example.com', [ 'nameservers' => [ '127.0.0.1' ] ]);

        /** @var \NetDNS2\RR\A $rr */
        $rr = \NetDNS2\RR::fromString('host.example.com. 300 IN A 192.0.2.1');

        $n->add($rr);
        $n->add($rr);

        $packet = $this->getPacket($n);

        $this->assertCount(1, $packet->answer);
    }

    /**
     * packet() returns the internal request object.
     *
     */
    public function testPacketAccessor(): void
    {
        $n = new \NetDNS2\Notifier('example.com', [ 'nameservers' => [ '127.0.0.1' ] ]);

        $this->assertInstanceOf(\NetDNS2\Packet\Request::class, $n->packet());
    }
}
