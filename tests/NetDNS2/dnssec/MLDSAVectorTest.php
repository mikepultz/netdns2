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
 * Known-answer test for ML-DSA-44 (algorithm 18) using the worked example in draft-westerbaan-dnssec-mldsa-03
 * section 6: the key tag, the DS digest, and the signature over the MX RRset. The signature test is skipped when this
 * OpenSSL has no ML-DSA.
 *
 */
class MLDSAVectorTest extends \PHPUnit\Framework\TestCase
{
    private \NetDNS2\DNSSEC\Validator $validator;

    private const DNSKEY = 'example.com. 3600 IN DNSKEY 257 3 18 '
        . '17K0clSq4NtF55MNSpjSyX2PE5fReJ2voXAksxbpvslPyZRtQvGbeadBO7qjPnFJy0LtURVpOsBB'
        . '+suYit61/g4dhjEYSZW1ksOX0ilOLhT5CqQUujgmiZrEP0zMrLwm6agyuVEY1ctDPL75ZgsAE44I'
        . 'F/YediyidMNq1VTrIqrBFi5KsBrLoeOMTv2PgLZbMz0PcuVd/nHOnB67mInnxWEGwP1zgDoq7P6v'
        . '3teqPLLO2lTRK9jNNqeM+XWUO0er0l6ICsRS5XQu0ejRqCr6huWQx1jBWuTShA2SvKGlCQ9ASWWX'
        . '/KfYuVE/GhvabpUKqpjeRnUH1KT1pPBZkhZYLDVy9i7aiQWrNYFnDEoCd3oz4Mpylf2PT/bRoKOn'
        . 'aD1l9fX3/GDaAj6CbF+SFEwC99G6EHWYdVPqk2f8122ZC3+pnNRa/biDbUPkWfUYffBYR5cJoB6m'
        . 'g1k1+nBGCZDNPcG6QBupS6sd3kGsZ6szGdysoGBI1MTu8n7hOpwX0FOPQw8tZC3CQVZg3niHfY2K'
        . 'vHJSOXjAQuQoX0MZhGxEEmJCl2hEwQ5Va6IVtacZ5Z0MayqW05hZBx/cws3nUkp77a5U6FsxjoVO'
        . 'j+Ky8+36yXGRKCcKr9HlBEw6T9r9n/MfkHhLjo5FlhRKDa9YZRHT2ZYrnqla8Ze05fxg8rHtFd46'
        . 'W+9fib3HnZEFHZsoFudPpUUx79wcvnTUSIV/R2vNWPIcC2U7O3ak4HamVZowJxhVXMY/dIWaq6uS'
        . 'XwI4YcqM0Pe62yhx9n1VMm10URNa1F9KG6aRGPuyyKMO7JOS7z+XcGbJrdXHEMxkexUU0hfZWMcB'
        . 'fD6Q/SDATmdLkEhuk3CjGgAdMvRzl55JBnSefkd/oLdFCPil8jeDErg8Jb04jKCw//dHi69CtxZn'
        . '7arJfEaxKWQ+WG5bBVoMIRlG1PNuZ1vtWGD6BCoxXZgmFk1qkjfDWl+/SVSQpb1N8ki5XEqud4S2'
        . 'BWcxZqxCRbW0sIKgnpMj5i8geMW3Z4NEbe/XNq06NwLUmwiYRJAKYYMzl7xEGbMNepegs4fBkRR0'
        . 'xNQbU+Mql3rLbw6nXbZbs55Z5wHnaVfe9vLURVnDGncSK1IE47XCGfFoixTtC8C4AbPm6C3NQ+nA'
        . '6fQXRM2YFb0byIINi7Ej8E+s0bG2hd1aKxuNu/PtkzZw8JWhgLTxktCLELj6u9/MKyRRjjLuoKXg'
        . 'yQTKhEeACD87DNLQuLavZ7w1W5SUAl3HsKePqA46Lb/rUTKIUdYHgZjpSTZRrnh+wCUfkiujDp9R'
        . '32Km1yeEzz3SBTkxdt+jJKUSvZSXCjbdNKUUqGeR8Os28BRbCatkZRtKAxOymWEaKhxIiRYnWYdo'
        . 'oxFAYLpEQ0ht9RUioc6IswmFwhb45u0XjdVnswSg1Mr7qIKig0LxepqiauWNtjAIPSw1j99WbD9d'
        . 'YqQoVnvJ6ozpXKoPNUdLC/qPM5olCrTfzyCDvo7vvBBV4Y/hU3DuyyYFZtg/8GshGq7EPKKbVMzQ'
        . 'D4gVokZe8LRlFcx+QfMSTwnv/3OTCatYspoUWaALzlA46TjJZ49y6w5O5f2q5m2fhXP8l/xCtJWf'
        . 'S/i2HXhDPoawM11ukZHE2L9IezkFwQjP1qwksM633LfPUfhNDtaHuV6uscUzwG8NlwI9kqcIJYN7'
        . 'Wbpst9TlawqHwgOGKujzFbpZJejt76Z5NpoiAnZhUfFqll+fgeznbMBwtVhp5NuXhM8FyDCzJCyD'
        . 'Eg==';

    private const MX = 'example.com. 3600 IN MX 10 mail.example.com.';

    private const RRSIG = 'example.com. 3600 IN RRSIG MX 18 2 3600 20150819220000 20150729220000 59829 example.com. '
        . 'kdySHzwB7NftjQSAF7snCeKau3NoqpLNg16h/eHZV8L3Zpi30lkRyiS4FLMMZqTjzbf1A/bShg4q'
        . 'ZpYlnfqXN8uqFWF9GEEJOgte1CFdF4GC05gEBU88KryfnGAcpXKafw9htDxZrqmqVSWN+1guW7Hy'
        . 'UUFo1IuWTnZKuhZptDJkq+Ml+5ZHy4p+2Tdwk8MH7tJlTYk/UVaM1wIXPB2YgJ++kD0zhys5c38r'
        . 'ztcaOmMXt6ejyAEY37Dc1Z/KsrRQZWv+XZ/CTliuh+dGJHoGuTm5KwS0us884ukWNC/wIU/SdlGo'
        . 'BDVXsT163Tr6lTf8pJ4xixcKIN8nsKSFxP9j+AbaN5SofIAvp4LGIFLgMKsRV/cqeYo8PegVD2Eh'
        . 'AQ2/HVTO3uO8vlqLK7nWVVK2+2aYKIL2EqzjhRYKU5DhMwS9ZgbG0niszGXpvZcNcOyABXysdVua'
        . 'DjnUuamYVACOUrV786LNmt8IWDnXWoPPMErPk5vNyHq6+ZHg79UeZpSzx0Ae/1aIfi2WEta9Or5s'
        . 'GItBn6vFWi9kJRuhuoMIXf9CLBV/LHL/PIenBxXSnr2Owg54AuSN2tmk2lDy8BfKzzvxTOoKXx4e'
        . 'do96Xv6QWASAxO9JmyEvhnF3SBI6HG3fn2+k8rgJLIHpsr4pZhMh4/SQWaojxt51nEIFi1bl7P6s'
        . 'AmCdMP81LSNx05hIkKcPeO33hA2VSDO7GzOEsnBOzbhUX9gbFr3aNV/Wrbs/cZMAL1I0IKG20jkm'
        . 'EfZ9PeKN0hXCxHJo4hPFL2mm9ciGpuXS7oN8f7YublNTwRY8b4plScVICpyBT5UDOgezR9/+Dnkl'
        . 'L0fzIORMTRnpD1hq4BqZMgNMwvczFg3DrSLQP/cBiKLn3toJrkSuU9aXodEqW3lhRdMvDUqTtHgM'
        . 'Kas5velmabpENAbixiB8n5zoENnMLV6w/13a+yOTT2WUvESgHqF92FfQMdQl36noyewmjUFZopir'
        . 'CGV6AkebdVsTY27DtYkGWamLXcm3w2d6AYV/LssvyK/Jlnw/E7YRJWkO+8PvHA2tvfQSr8fNC4ll'
        . '/KHdwr8d0Q8spPcOHMMui20XDYeprPmp64hSt4IBuiQusdm3SQsWjQvaUsg8sykZd24S/wNQiGsw'
        . 'XaoG6oWYYCZupfvGc0sgb+9qxZU5fSAYKwx5LjYajruvQ5flebAtrUdLuPbGMb2I7Z8c4IvDmbA6'
        . 'ljqMK60w1XI+wU7jSWzoEaiIeAUR1aT925KFMEhmFG3kTr5ZPI57wM7pEI9jBME80lu7D3f4z++i'
        . 'cSHSJ5YNa/+kp7eSIT94m4Tj7nelmN0WnKFgzGZKnuiDGJew5FFnfB0qfvqUNUPt1rVaIr7rzBBL'
        . '4j8WQHqOo17A+0pnIqKTe1Z8MxFnPwP1eWHa3T/7JeEPSD5JFOpEWxs12twxTC42BrTCckSmrfmk'
        . 'sfxmJa0mfflaOPHkjahTprrItJzG1efHYCu5nP5rsclZF0hDOR1OZrgK2IhnG1VotIPB4+/+70+u'
        . 'D0qcqY3L2yonxFlQS8sEmMcXi9xQTxdFG4NOk/TQG50Oly1tRp9UoLjwTDtlIjh71Lz9lajbAabV'
        . '4WtIvd7cwaREO0kFAtzIgfJRVMasWvUo6e93qQBThzvkCNs8ngsa0jXJL1HrERP+qkiULCDMr19F'
        . 'VimWmIzLCkR9pg9WWjruY5krgdVbINUqjsyyGriPEhy2JneNWdOdFoAwkWtGbIpQhHs2bLHpG9xP'
        . 'PF+ElqLmjNa76BhXv4caurHYn7K0m4NMVgDywGXoh0OGe/PoXQ4gHt7EbHgbCQO9V8+/1+MWw9Zr'
        . 'U6btOGJ2JVXeyRXYyJarn+cnPL1nWOlq7bMD3mazOTNZPc5UENSvDL51hmd3WD71i2u9btqIzjnm'
        . 'SxggPHRsVcOaGXHM3aUJnrDtwi1EY7THlJatS+ItjWQMCDh8g/4LF9S2UWGFc21MimswWvgh1jB/'
        . '4hYI9C8PSCpAeV26dXoANntR/lLms42488dVJ1wyNGjaNNX1itiqFYsNUn3LyT3TdVUgBwkfzO1I'
        . '4UnhDIbsHJWbs7Dl/52Ei4MbpPJXnL1gMNc6SD1EkT1CeY9fesHF20wr8tb7V+qPO2TCE26syB9l'
        . 'Z41OSOYgqPYK/OHyoLedQmTOFls0QMj2F0bks3pJm/TDDMEuUdhulPatnZBNIXexqNImQUFyipcJ'
        . '9W5KnD6Wr5+jyULyVBQRpWPzipfPFACb5d5lWPtrvh4kurYt3sSdUy+WJKuYb1roxXTZJqP0QDgn'
        . 'VEYL5nJnxqSRD9fx7HMRHXODkVioBFmSUgwP5XBljn/YpIgG8Ix42hyKMCtiyv1gIY3/m8cfHyj5'
        . 'I6xcDHUTZHyM9+KSZeipf6wUnngoZuYzP9N3Nozo8LI+w3Mo6s/VjhmsALOYcus720s0MQY5prhk'
        . 'cZYUvgv9YL9R+1Fm7Kxy3cjpnGqyWwxN6YmNw/f6C+21Dlex7+09o2ygi0M1NEZZ0FhdaBmxVxtS'
        . 'jbBm3uKu9taW0zO534HXlifFkxf6GhboxbGdm1yekVIjDLnC+iodQyLwIi0vvc435Xk4GRBs8D5P'
        . 'xf3vT3tgPy5sDXbJ3lT58MekKdT/HobugDOdu0ltGenFjnKFhdJudvQ/FFjqJk1HYnjxxdP3QYKl'
        . 'SHOv2ADtRqgI0VHLJmECOifYr90uWml1uzaUzK0XTulm8fn6lfpF3EWJYSsq1iXQWuiRw9u6dxiS'
        . '02+c4Z8Nzumoh48W+z0GFy+qClyhqdedA6k3WZIJi919e5b24mj5rqzcgrA6KMqnTJDKh2cuoKC1'
        . 'fI88w774co0XPDyg+v/RD2ET1fquDGHjeVyVBsknNZQ5lwvLeAy/uH+Ql5qECQ9WCIJPydZZhB90'
        . '6hkHZ+vch1fG+vhgMtoXhtZ4UXzQwbJBL/4wxtOau3IgWGkJEImJPK3KE+7phfn5YmGSjVCp8o1t'
        . '2QxpwJ1ZPBuTrUWy15gruIP8e415f0UPUZjFG+p6JqsUzaBzgZvAg9nY/vHEC0sXuC7lnqmDxr8L'
        . 'U9JMD77XrBccXMP199d/10bJW8TH+yzqE4syjdUPEalQnwP/fh9us92eSdv50vr0/KPhzfWzcRwW'
        . 'FxofS15zlJe3xNj+BAURHCApKjBkh5emuLy+w9zn6vn6/QsbXWp6hZWcoLO6ytLf6/H+DhguNzs/'
        . 'VFVbg5SXo62wztPoAAAAAAAAAAAAAA0jNEY=';

    private const DS_DIGEST = '812cb1a22af04380e2f72d91c06c14eb1a918cf30037a8a9c67497e9264b4bfa';
    private const KEY_TAG   = 59829;

    public function setUp(): void
    {
        if (extension_loaded('openssl') == false)
        {
            $this->markTestSkipped('the openssl extension is required for DNSSEC vector tests.');
        }

        $this->validator = new \NetDNS2\DNSSEC\Validator(
            new \NetDNS2\Resolver([ 'nameservers' => [ '127.0.0.1' ] ])
        );
    }

    private function call(string $_method, mixed ...$_args): mixed
    {
        $m = new \ReflectionMethod($this->validator, $_method);

        return $m->invoke($this->validator, ...$_args);
    }

    /**
     * verifies the example signature over the given MX record, skipping the test when this OpenSSL has no ML-DSA
     *
     */
    private function verify(string $_mx): bool
    {
        /** @var \NetDNS2\RR\DNSKEY $dnskey */
        $dnskey = \NetDNS2\RR::fromString(self::DNSKEY);

        /** @var \NetDNS2\RR\RRSIG $rrsig */
        $rrsig = \NetDNS2\RR::fromString(self::RRSIG);

        $signed_data = $this->call('signedData', $rrsig, [ \NetDNS2\RR::fromString($_mx) ]);

        try
        {
            return (bool)$this->call('verifySignature', $rrsig, $dnskey, $signed_data);

        } catch (\NetDNS2\Exception $e)
        {
            if ($e->getCode() == \NetDNS2\ENUM\Error::INT_INVALID_ALGORITHM->value)
            {
                $this->markTestSkipped($e->getMessage());
            }

            throw $e;
        }
    }

    /**
     * keyTag() must produce the published key tag
     *
     */
    public function testKeyTag(): void
    {
        /** @var \NetDNS2\RR\DNSKEY $dnskey */
        $dnskey = \NetDNS2\RR::fromString(self::DNSKEY);

        $this->assertSame(\NetDNS2\ENUM\DNSSEC\Algorithm::MLDSA44, $dnskey->algorithm);
        $this->assertSame(self::KEY_TAG, $this->validator->keyTag($dnskey));
    }

    /**
     * dsDigest() must produce the published SHA-256 DS digest
     *
     */
    public function testDsDigest(): void
    {
        /** @var \NetDNS2\RR\DNSKEY $dnskey */
        $dnskey = \NetDNS2\RR::fromString(self::DNSKEY);

        $dummy      = 0;
        $owner_wire = (new \NetDNS2\Data\Domain(\NetDNS2\Data::DATA_TYPE_CANON, 'example.com'))->encode($dummy);

        $this->assertSame(self::DS_DIGEST, strtolower($this->validator->dsDigest($dnskey, $owner_wire, \NetDNS2\ENUM\DNSSEC\Digest::SHA256)));
    }

    /**
     * the published signature must verify, and must not verify once the RRset is changed
     *
     */
    public function testSignature(): void
    {
        $this->assertTrue($this->verify(self::MX), 'the ML-DSA-44 example signature must verify');
        $this->assertFalse($this->verify('example.com. 3600 IN MX 20 mail.example.com.'));
    }

    /**
     * a key or signature of the wrong size is a failed verification, not an error, and needs no OpenSSL support
     *
     */
    public function testWrongSizesFail(): void
    {
        $this->assertFalse($this->call('verifyMLDSA44', str_repeat("\x00", 2420), 'data', str_repeat("\x00", 1311)));
        $this->assertFalse($this->call('verifyMLDSA44', str_repeat("\x00", 2419), 'data', str_repeat("\x00", 1312)));
        $this->assertFalse($this->call('verifyMLDSA44', '', 'data', ''));
    }
}
