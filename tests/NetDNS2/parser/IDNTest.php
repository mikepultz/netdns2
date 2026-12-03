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
 * Internationalized Domain Name (IDNA/Punycode) conformance tests using known vectors. The
 * library uses UTS-46 non-transitional processing (IDNA_NONTRANSITIONAL_TO_ASCII), so e.g.
 * "faß" maps to "xn--fa-hia" (not the transitional "fass").
 *
 */
class IDNTest extends \PHPUnit\Framework\TestCase
{
    public function setUp(): void
    {
        if (extension_loaded('intl') == false)
        {
            $this->markTestSkipped('the intl extension is required for IDN tests.');
        }
    }

    /**
     * unicode name => the expected ACE (punycode) label that must appear in the wire form.
     *
     * @return array<string,array{0:string,1:string}>
     */
    public static function idnProvider(): array
    {
        return [
            'bücher'  => [ 'bücher.de',        'xn--bcher-kva' ],
            'münchen' => [ 'münchen.example',  'xn--mnchen-3ya' ],
            // UTS-46 non-transitional: "faß" -> "xn--fa-hia" (NOT the transitional "fass")
            'faß'     => [ 'faß.de',           'xn--fa-hia' ],
        ];
    }

    /**
     * a Unicode name must encode to its ACE/punycode form on the wire, and decode back to the
     * original Unicode via value().
     *
     * @dataProvider idnProvider
     */
    public function testIdnEncodeDecode(string $_unicode, string $_punycode): void
    {
        \NetDNS2\Data::$compressed = [];

        $domain = new \NetDNS2\Data\Domain(\NetDNS2\Data::DATA_TYPE_RFC1035, $_unicode);

        $offset = 0;
        $wire   = $domain->encode($offset);

        $this->assertStringContainsString($_punycode, $wire,
            sprintf('the wire form of "%s" must contain the punycode label "%s"', $_unicode, $_punycode));

        $this->assertSame($_unicode, $domain->value(),
            sprintf('value() must decode "%s" back to the original Unicode', $_unicode));
    }
}
