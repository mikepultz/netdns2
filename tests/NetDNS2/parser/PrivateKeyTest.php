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
 * Tests for \NetDNS2\PrivateKey, which parses the BIND dnssec-keygen ".private" key file
 * format used for SIG(0) signing. A real RSA key is generated and written in that format,
 * then parsed back.
 *
 */
class PrivateKeyTest extends \PHPUnit\Framework\TestCase
{
    private string $key_file = '';

    public function setUp(): void
    {
        if (extension_loaded('openssl') == false)
        {
            $this->markTestSkipped('the openssl extension is required for PrivateKeyTest.');
        }
    }

    public function tearDown(): void
    {
        if ( ($this->key_file !== '') && (file_exists($this->key_file) == true) )
        {
            unlink($this->key_file);
        }
    }

    /**
     * generate an RSA key and write it in the BIND ".private" file format, returning the path.
     *
     */
    private function writeRsaKey(string $_name, int $_alg, int $_keytag): string
    {
        $res = openssl_pkey_new([ 'private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048 ]);
        $this->assertNotFalse($res, 'failed to generate an RSA key for the test');

        $details = openssl_pkey_get_details($res);
        $this->assertNotFalse($details);

        $rsa = $details['rsa'];

        $lines = [
            'Private-key-format: v1.3',
            sprintf('Algorithm: %d (RSASHA256)', $_alg),
            'Modulus: '         . base64_encode($rsa['n']),
            'PublicExponent: '  . base64_encode($rsa['e']),
            'PrivateExponent: ' . base64_encode($rsa['d']),
            'Prime1: '          . base64_encode($rsa['p']),
            'Prime2: '          . base64_encode($rsa['q']),
            'Exponent1: '       . base64_encode($rsa['dmp1']),
            'Exponent2: '       . base64_encode($rsa['dmq1']),
            'Coefficient: '     . base64_encode($rsa['iqmp']),
        ];

        $file = sys_get_temp_dir() . '/' . sprintf('K%s.+%03d+%05d.private', $_name, $_alg, $_keytag);

        file_put_contents($file, implode("\n", $lines) . "\n");

        $this->key_file = $file;

        return $file;
    }

    /**
     * a well-formed RSA private key file parses, populating the metadata from the filename
     * and producing a usable OpenSSL key instance.
     *
     */
    public function testParseRsaPrivateKey(): void
    {
        $file = $this->writeRsaKey('example.com', 8, 12345);

        $pk = new \NetDNS2\PrivateKey($file);

        $this->assertSame(\NetDNS2\ENUM\DNSSEC\Algorithm::RSASHA256, $pk->algorithm);
        $this->assertSame(12345, $pk->keytag);
        $this->assertSame('example.com', (string)$pk->signname);
        $this->assertInstanceOf(\OpenSSLAsymmetricKey::class, $pk->instance);
    }

    /**
     * a file whose name does not match the dnssec-keygen pattern is rejected.
     *
     */
    public function testInvalidFilenameThrows(): void
    {
        $file = sys_get_temp_dir() . '/not-a-key-file.txt';
        file_put_contents($file, "junk\n");
        $this->key_file = $file;

        $this->expectException(\NetDNS2\Exception::class);
        $this->expectExceptionCode(\NetDNS2\ENUM\Error::INT_INVALID_PRIVATE_KEY->value);

        new \NetDNS2\PrivateKey($file);
    }

    /**
     * a non-existent file is rejected.
     *
     */
    public function testMissingFileThrows(): void
    {
        $this->expectException(\NetDNS2\Exception::class);
        $this->expectExceptionCode(\NetDNS2\ENUM\Error::INT_INVALID_PRIVATE_KEY->value);

        new \NetDNS2\PrivateKey('/nonexistent/Kexample.com.+008+00001.private');
    }
}
