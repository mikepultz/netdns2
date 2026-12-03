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
 * Unknown resource record - RFC 3597
 *
 * A record of a type this library has no class for, or one whose RDATA holds a value (an algorithm, a digest type)
 * the library does not know. The RDATA is kept exactly as received, so the record still parses, re-encodes to the same
 * octets and can be cached. The text form is the RFC 3597 section 5 generic form:
 *
 *    TYPE61440 \# 4 0A000001
 *
 * @property int $type_value
 */
final class UNKNOWN extends \NetDNS2\RR
{
    /**
     * The RR type number as it appears on the wire
     */
    protected int $type_value = 65535;

    /**
     * builds an unknown record from a packet, or an empty one of the given type number
     *
     * @throws \NetDNS2\Exception
     */
    public function __construct(?\NetDNS2\Packet $_packet = null, int $_type = 65535)
    {
        if (is_null($_packet) == false)
        {
            parent::__construct($_packet);

        } else
        {
            $this->type_value = $_type;
            $this->type       = \NetDNS2\ENUM\RR\Type::tryFrom($_type) ?? \NetDNS2\ENUM\RR\Type::UNKNOWN;
            $this->class      = \NetDNS2\ENUM\RR\Classes::set('IN');
            $this->ttl        = 86400;
        }
    }

    /**
     * @see \NetDNS2\RR::typeValue()
     */
    public function typeValue(): int
    {
        return $this->type_value;
    }

    /**
     * @see \NetDNS2\RR::typeLabel()
     */
    public function typeLabel(): string
    {
        return \NetDNS2\ENUM\RR\Type::labelOf($this->type_value);
    }

    /**
     * @see \NetDNS2\RR::rrToString()
     */
    protected function rrToString(): string
    {
        if (strlen($this->rdata) == 0)
        {
            return '\# 0';
        }

        return '\# ' . strlen($this->rdata) . ' ' . strtoupper(bin2hex($this->rdata));
    }

    /**
     * @see \NetDNS2\RR::rrFromString()
     */
    protected function rrFromString(array $_rdata): bool
    {
        //
        // the generic form is "\#", the RDATA length, then the RDATA in hex, which may be split into several words
        //
        if (array_shift($_rdata) !== '\#')
        {
            return false;
        }

        $length = array_shift($_rdata);
        if ( (is_null($length) == true) || (ctype_digit($length) == false) )
        {
            return false;
        }

        $hex = implode('', $_rdata);
        if ( ((strlen($hex) % 2) != 0) || ((strlen($hex) > 0) && (ctype_xdigit($hex) == false)) )
        {
            return false;
        }

        $data = (string)hex2bin($hex);
        if ( (strlen($data) != intval($length)) || (strlen($data) > 65535) )
        {
            return false;
        }

        $this->rdata    = $data;
        $this->rdlength = strlen($data);

        return true;
    }

    /**
     * @see \NetDNS2\RR::rrSet()
     */
    protected function rrSet(\NetDNS2\Packet &$_packet): bool
    {
        //
        // RR::set() has already copied the RDATA and left the offset at its start; the type number is the first of the
        // 10 fixed octets before it, and is kept as received, since RR::set() maps a number with no case to UNKNOWN
        //
        $val = unpack('n', $_packet->rdata, $_packet->offset - 10);
        if ($val === false)
        {
            return false;
        }

        $this->type_value = intval($val[1]);

        return true;
    }

    /**
     * @see \NetDNS2\RR::rrGet()
     */
    protected function rrGet(\NetDNS2\Packet &$_packet): string
    {
        $_packet->offset += strlen($this->rdata);

        return $this->rdata;
    }
}
