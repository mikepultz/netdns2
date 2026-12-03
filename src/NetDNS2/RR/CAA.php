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
 * CAA Resource Record - RFC6844
 *
 *    +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 *    |          FLAGS        |      TAG LENGTH       |
 *    +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 *    /                      TAG                      /
 *    +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 *    /                      DATA                     /
 *    +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 *
 * @property int $flags
 * @property int $tag_length
 * @property \NetDNS2\Data\Text $tag
 * @property \NetDNS2\Data\Text $value
 */
final class CAA extends \NetDNS2\RR
{
    /**
     * The critcal flag
     */
    protected int $flags;

    /**
     * The tag length value
     */
    protected int $tag_length;

    /**
     * The property identifier
     */
    protected \NetDNS2\Data\Text $tag;

    /**
     * The property value
     */
    protected \NetDNS2\Data\Text $value;

    /**
     * @see \NetDNS2\RR::rrToString()
     */
    protected function rrToString(): string
    {
        //
        // a tag is letters and digits (RFC 8659 section 4.1) and is written as it is; anything else from the network is
        // quoted and escaped, so it can't change the text form
        //
        $tag = (ctype_alnum($this->tag->value()) == true) ? $this->tag->value() : \NetDNS2\RR::formatString($this->tag->value());

        return $this->flags . ' ' . $tag . ' ' . \NetDNS2\RR::formatString($this->value->value());
    }

    /**
     * @see \NetDNS2\RR::rrFromString()
     */
    protected function rrFromString(array $_rdata): bool
    {
        $this->flags = intval($this->sanitize(array_shift($_rdata)));
        $tag         = array_shift($_rdata) ?? '';

        //
        // a quoted tag is one written by rrToString() for a tag that is not letters and digits
        //
        $this->tag   = new \NetDNS2\Data\Text((substr($tag, 0, 1) == '"') ? ($this->buildString([ $tag ])[0] ?? '') : $this->sanitize($tag));
        $this->value = new \NetDNS2\Data\Text(implode(' ', $this->buildString($_rdata)));

        return true;
    }

    /**
     * @see \NetDNS2\RR::rrSet()
     */
    protected function rrSet(\NetDNS2\Packet &$_packet): bool
    {
        //
        // the record has to hold at least 2 octets of flags and tag length
        //
        if ($this->rdlength < 2)
        {
            return false;
        }

        //
        // unpack the flags and tag length
        //
        $val = unpack('Cx/Cy', $this->rdata);
        if ($val === false)
        {
            return false;
        }

        list('x' => $this->flags, 'y' => $this->tag_length) = (array)$val;

        //
        // extract the tag value
        //
        $this->tag = new \NetDNS2\Data\Text(substr($this->rdata, 2, $this->tag_length));

        //
        // the tag has to fit in the record
        //
        if ((2 + $this->tag_length) > $this->rdlength)
        {
            return false;
        }

        //
        // extract the value;
        //
        $this->value = new \NetDNS2\Data\Text(substr($this->rdata, 2 + $this->tag_length));

        return true;
    }

    /**
     * @see \NetDNS2\RR::rrGet()
     */
    protected function rrGet(\NetDNS2\Packet &$_packet): string
    {
        if ($this->value->length() == 0)
        {
            return '';
        }

        $_packet->offset += 2 + $this->tag->length() + $this->value->length();

        return pack('CC', $this->flags, $this->tag->length()) . $this->tag . $this->value;
    }
}
