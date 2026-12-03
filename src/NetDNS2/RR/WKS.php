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

namespace NetDNS2\RR;

/**
 * WKS Resource Record - RFC1035 section 3.4.2
 *
 *   +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 *   |                    ADDRESS                    |
 *   +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 *   |       PROTOCOL        |                       |
 *   +--+--+--+--+--+--+--+--+                       |
 *   |                                               |
 *   /                   <BIT MAP>                   /
 *   /                                               /
 *   +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 *
 * @property \NetDNS2\Data\IPv4 $address
 * @property int $protocol
 * @property array<int,int> $bitmap
 */
final class WKS extends \NetDNS2\RR
{
    /**
     * The IP address of the service
     */
    protected \NetDNS2\Data\IPv4 $address;

    /**
     * The protocol of the service
     */
    protected int $protocol;

    /**
     * bitmap
     *
     * @var array<int,int>
     */
    protected array $bitmap = [];

    /**
     * @see \NetDNS2\RR::rrToString()
     */
    protected function rrToString(): string
    {
        return $this->address . ' ' . $this->protocol . ' ' . implode(' ', $this->bitmap);
    }

    /**
     * @see \NetDNS2\RR::rrFromString()
     */
    protected function rrFromString(array $_rdata): bool
    {
        $this->address  = new \NetDNS2\Data\IPv4(array_shift($_rdata) ?? '');
        $protocol = $this->sanitize(array_shift($_rdata));

        //
        // the protocol is one octet (an IP protocol number)
        //
        if ( (ctype_digit($protocol) == false) || (intval($protocol) > 255) )
        {
            return false;
        }

        $this->protocol = intval($protocol);

        foreach($_rdata as $value)
        {
            //
            // a trailing space on the line leaves an empty token; it is not a port
            //
            if (strlen($value) == 0)
            {
                continue;
            }

            if ( (ctype_digit($value) == false) || (intval($value) > 65535) )
            {
                throw new \NetDNS2\Exception(sprintf('invalid WKS port value provided: %s', $value), \NetDNS2\ENUM\Error::INT_PARSE_ERROR);
            }

            $this->bitmap[] = intval($value);
        }

        return true;
    }

    /**
     * @see \NetDNS2\RR::rrSet()
     */
    protected function rrSet(\NetDNS2\Packet &$_packet): bool
    {
        //
        // the record has to hold at least a 4 octet address and a 1 octet protocol
        //
        if ($this->rdlength < 5)
        {
            return false;
        }

        //
        // 4 octets of address, 1 of protocol and at most 8192 octets of bitmap (ports 0-65535)
        //
        if ($this->rdlength > 8197)
        {
            return false;
        }

        $offset = 0;
        $this->address = new \NetDNS2\Data\IPv4($this->rdata, $offset);

        //
        // get the address and protocol value
        //
        $val = unpack('Cx', $this->rdata, $offset);
        if ($val === false)
        {
            return false;
        }

        list('x' => $this->protocol) = (array)$val;
        $offset++;

        //
        // unpack the port list bitmap
        //
        $port = 0;

        $val = unpack('C*', $this->rdata, $offset);
        if ($val === false)
        {
            return false;
        }

        foreach((array)$val as $set)
        {
            $s = sprintf('%08b', $set);

            for($i=0; $i<8; $i++, $port++)
            {
                if ($s[$i] == '1')
                {
                    $this->bitmap[] = $port;
                }
            }
        }

        return true;
    }

    /**
     * @see \NetDNS2\RR::rrGet()
     */
    protected function rrGet(\NetDNS2\Packet &$_packet): string
    {
        if ($this->address->length() == 0)
        {
            return '';
        }

        $data = $this->address->encode();
        $data .= pack('C', $this->protocol);

        //
        // build the port bitmap as octets; a port outside 0-65535 can't be represented
        //
        $bits = '';

        foreach($this->bitmap as $port)
        {
            if ( ($port < 0) || ($port > 65535) )
            {
                throw new \NetDNS2\Exception(sprintf('invalid WKS port value provided: %d', $port), \NetDNS2\ENUM\Error::INT_PARSE_ERROR);
            }

            $byte = intdiv($port, 8);
            $bits = str_pad($bits, $byte + 1, "\x00");

            $bits[$byte] = chr((ord($bits[$byte]) | (0x80 >> ($port % 8))) & 0xff);
        }

        $data .= $bits;

        $_packet->offset += strlen($data);

        return $data;
    }
}
