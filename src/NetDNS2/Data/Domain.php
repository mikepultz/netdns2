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

namespace NetDNS2\Data;

/**
 * container to store domain names, encoded in different formats for wire/presentation
 */
final class Domain extends \NetDNS2\Data
{
    /**
     * the labels exactly as received, kept only when splitting the stored value would not give them back
     * (a copy whose stored value was IDNA-decoded); null otherwise, so names that encode the same still
     * compare equal
     *
     * @var list<string>|null
     */
    protected ?array $m_labels = null;

    /**
      * encode the stored value and return it
      *
      * @throws \NetDNS2\Exception
      */
    public function encode(int &$_offset = -1): string
    {
        switch($this->m_type)
        {
            case self::DATA_TYPE_CANON:
            {
                return $this->encode_canonical($this->m_value);
            }
            case self::DATA_TYPE_RFC1035:
            {
                return $this->encode_rfc1035($this->m_value, $_offset);
            }
            case self::DATA_TYPE_RFC2535:
            {
                return $this->encode_rfc2535($this->m_value, $_offset);
            }
        }

        throw new \NetDNS2\Exception('invalid domain encoding type.', \NetDNS2\ENUM\Error::INT_PARSE_ERROR);
    }

    /**
      * decode the value provided and store it locally
      *
      */
    protected function decode(string $_rdata, int &$_offset): void
    {
        //
        // the text form escapes each label (RFC 1035 section 5.1), so a label holding a period or a backslash splits back
        // into the same wire labels when it is encoded again
        //
        $this->m_value = implode('.', array_map([ self::class, 'escapeLabel' ], $this->_decode($_rdata, $_offset)));
    }

    /**
     * the labels of the name, ASCII lower-cased (RFC 4034 section 6.2): the wire labels when the name was
     * decoded from a packet, otherwise the stored text (IDNA-converted once at construction) split on '.'
     *
     * @return list<string>
     */
    public function wireLabels(): array
    {
        if (is_null($this->m_labels) == false)
        {
            $labels = $this->m_labels;

        } elseif ($this->m_value === '')
        {
            return [];

        } else
        {
            $labels = self::splitName($this->m_value);
        }

        return array_map(function(string $_label): string
        {
            return strtr($_label, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz');
        }, $labels);
    }
}
