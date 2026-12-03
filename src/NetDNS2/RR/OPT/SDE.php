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
 * draft-ietf-dnsop-structured-dns-error-27 - Structured DNS Error (SDE); sent in a query to say the client can read
 * I-JSON in the EXTRA-TEXT of an EDE option. The option has no data; data received with it is ignored, as the draft
 * requires.
 *
 *   0                       8                      16
 *   +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 *   |                  OPTION-CODE                  |
 *   +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 *   |               OPTION-LENGTH (0)               |
 *   +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 */
final class SDE extends \NetDNS2\RR\OPT
{
    /**
     * @see \NetDNS2\RR::rrToString()
     */
    protected function rrToString(): string
    {
        return $this->option_code->label() . ' 0';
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
        return true;
    }

    /**
     * @see \NetDNS2\RR::rrGet()
     */
    protected function rrGet(\NetDNS2\Packet &$_packet): string
    {
        $this->option_data   = '';
        $this->option_length = 0;

        //
        // build the parent OPT data
        //
        return parent::rrGet($_packet);
    }
}
