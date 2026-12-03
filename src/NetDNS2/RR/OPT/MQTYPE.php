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
 * RFC 10029 - DNS Multiple QTYPEs; the same format serves MQTYPE-Query (20) in queries and MQTYPE-Response (21) in
 * responses
 *
 *   0                       8                      16
 *   +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 *   |                  OPTION-CODE                  |
 *   +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 *   |                 OPTION-LENGTH                 |
 *   +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 *   |                      QT1                      |
 *   +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 *   |                      ...                      /
 *   +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
 *
 * @property array<int,int> $qtypes
 */
final class MQTYPE extends \NetDNS2\RR\OPT
{
    /**
     * the additional RR type numbers
     *
     * @var array<int,int>
     */
    protected array $qtypes = [];

    /**
     * @see \NetDNS2\RR::rrToString()
     */
    protected function rrToString(): string
    {
        return $this->option_code->label() . ' ' . $this->option_length . ' ' .
            implode(' ', array_map([ \NetDNS2\ENUM\RR\Type::class, 'labelOf' ], $this->qtypes));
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
        $this->qtypes = [];

        if ($this->option_length == 0)
        {
            return true;
        }

        //
        // the data is a list of 2 octet RR type numbers
        //
        if ((strlen($this->option_data) % 2) != 0)
        {
            return false;
        }

        $val = unpack('n*', $this->option_data);
        if ($val === false)
        {
            return false;
        }

        foreach($val as $qtype)
        {
            $this->qtypes[] = intval($qtype);
        }

        return true;
    }

    /**
     * @see \NetDNS2\RR::rrGet()
     */
    protected function rrGet(\NetDNS2\Packet &$_packet): string
    {
        $this->option_data   = (count($this->qtypes) > 0) ? pack('n*', ...$this->qtypes) : '';
        $this->option_length = strlen($this->option_data);

        //
        // build the parent OPT data
        //
        return parent::rrGet($_packet);
    }
}
