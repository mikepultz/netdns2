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

namespace NetDNS2\RR\OPT;

/**
 * base for the EDNS options whose data is one UTF-8 string with no length prefix (draft-muks-dns-filtering-05)
 *
 *   0                       8                      16
 *   +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 *   |                  OPTION-CODE                  |
 *   +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 *   |                 OPTION-LENGTH                 |
 *   +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 *   /                     TEXT                      /
 *   +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 *
 * @property string $text
 */
abstract class TextOption extends \NetDNS2\RR\OPT
{
    /**
     * the option text
     */
    protected string $text = '';

    /**
     * @see \NetDNS2\RR::rrToString()
     */
    protected function rrToString(): string
    {
        //
        // the text comes from the network; it is quoted and escaped so it can't change the text form
        //
        return $this->option_code->label() . ' ' . $this->option_length . ' ' . \NetDNS2\RR::formatString($this->text);
    }

    /**
     * @see \NetDNS2\RR::rrFromString()
     */
    protected function rrFromString(array $_rdata): bool
    {
        return true;
    }

    /**
     * @see \NetDNS2\RR::rrSet()
     */
    protected function rrSet(\NetDNS2\Packet &$_packet): bool
    {
        $this->text = $this->option_data;

        return true;
    }

    /**
     * @see \NetDNS2\RR::rrGet()
     */
    protected function rrGet(\NetDNS2\Packet &$_packet): string
    {
        $this->option_data   = $this->text;
        $this->option_length = strlen($this->text);

        //
        // build the parent OPT data
        //
        return parent::rrGet($_packet);
    }
}
