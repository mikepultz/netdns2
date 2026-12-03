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
 * The main dynamic DNS notifier class.
 *
 * This class provides functions to handle DNS notify requests as defined by RFC 1996.
 *
 * This is separate from the \NetDNS2\Resolver class, as while the underlying protocol is the same, the functionality is
 * completely different. Generally, query (recursive) lookups are done against caching server, while notify requests are
 * done against authoratative servers.
 *
 */
final class Notifier extends \NetDNS2\Client
{
    /**
     * a \NetDNS2\Packet\Request object used for the notify request
     */
    private \NetDNS2\Packet\Request $m_packet;

    /**
     * Constructor - builds a new \NetDNS2\Notifier objected used for doing DNS notification for a changed zone
     *
     * @param string              $_zone    the domain name to use for DNS updates
     * @param array<string,mixed> $_options an array of config options or null
     *
     * @throws \NetDNS2\Exception
     *
     */
    public function __construct(string $_zone, ?array $_options = null)
    {
        parent::__construct($_options);

        //
        // create the packet
        //
        $this->m_packet = new \NetDNS2\Packet\Request($_zone, 'SOA', 'IN');

        //
        // make sure the opcode on the packet is set to NOTIFY
        //
        $this->m_packet->header->opcode = \NetDNS2\ENUM\OpCode::NOTIFY;
    }

    /**
     * checks that the given name matches the name for the zone we're notifying
     *
     * @param string $_name The name to be checked.
     *
     * @throws \NetDNS2\Exception
     *
     */
    private function checkName(string $_name): void
    {
        $zone = strval($this->m_packet->question[0]->qname);

        //
        // compare the labels the encoder will emit (it splits on unescaped periods), not the raw string: a name with an
        // empty label or an escaped period can end with the zone string and still be a different name on the wire. the
        // name must be the zone itself or a subdomain of it, on label boundaries. names are case-insensitive, and a
        // trailing (unescaped) period only marks a fully qualified name.
        //
        $name_labels = preg_split('/(?<!\\\\)\./', strtolower(strval(preg_replace('/(?<!\\\\)\.$/', '', $_name))));
        $zone_labels = preg_split('/(?<!\\\\)\./', strtolower(strval(preg_replace('/(?<!\\\\)\.$/', '', $zone))));

        if ( ($name_labels === false) || ($zone_labels === false) || (in_array('', $name_labels, true) == true) ||
            (count($name_labels) < count($zone_labels)) || (array_slice($name_labels, -count($zone_labels)) !== $zone_labels) )
        {
            throw new \NetDNS2\Exception(sprintf('name %s does not match zone name %s.', $_name, $zone), \NetDNS2\ENUM\Error::INT_INVALID_PACKET);
        }
    }

    /**
     * 3.7 - Add RR to notify
     *
     * @param \NetDNS2\RR $_rr the \NetDNS2\RR object to be sent in the notify message
     *
     * @throws \NetDNS2\Exception
     *
     */
    public function add(\NetDNS2\RR $_rr): void
    {
        $this->checkName(strval($_rr->name));

        //
        // add the RR to the "notify" section
        //
        if (in_array($_rr, $this->m_packet->answer) == false)
        {
            $this->m_packet->answer[] = clone $_rr;
        }

        return;
    }

    /**
     * returns the current internal packet object.
     *
     */
    public function packet(): \NetDNS2\Packet\Request
    {
        //
        // take a copy
        //
        $p = clone $this->m_packet;

        //
        // the header is an object, so give the copy its own; otherwise the counts set below would change the long-lived packet
        //
        $p->header = clone $this->m_packet->header;

        //
        // check for an authentication method; either TSIG or SIG
        //
        if ( (($this->auth_signature instanceof \NetDNS2\RR\TSIG) == true) || (($this->auth_signature instanceof \NetDNS2\RR\SIG) == true) )
        {
            $p->additional[] = clone $this->auth_signature;
        }

        //
        // update the counts
        //
        $p->header->qdcount = count($p->question);
        $p->header->ancount = count($p->answer);
        $p->header->nscount = count($p->authority);
        $p->header->arcount = count($p->additional);

        return $p;
    }

    /**
     * executes the notify request
     *
     * @param \NetDNS2\Packet\Response &$_response ref to the response object
     * @param-out \NetDNS2\Packet\Response $_response
     *
     * @throws \NetDNS2\Exception
     *
     */
    public function notify(?\NetDNS2\Packet\Response &$_response = null): void
    {
        //
        // init some network settings
        //
        $this->initNetwork();

        //
        // build the message from a copy; packet() adds the signature to the copy and updates the counts
        //
        $p = $this->packet();

        //
        // make sure we have some data to send
        //
        if ($p->header->qdcount == 0)
        {
            throw new \NetDNS2\Exception('invalid or empty header data provided.', \NetDNS2\ENUM\Error::INT_INVALID_PACKET);
        }

        try
        {
            //
            // send the packet and get back the response
            //
            $_response = $this->sendPacket($p, $this->use_tcp);

        } finally
        {
            //
            // clear the name compression cache
            //
            \NetDNS2\Data::$compressed = [];
        }

        //
        // the request worked: clear the internal packet so the next request starts empty. after a failure the queued
        // records are kept, so the same request can be sent again; the signature only ever goes on the copy.
        //
        $this->m_packet->reset();
    }
}
