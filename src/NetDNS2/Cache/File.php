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

namespace NetDNS2\Cache;

/**
 * File-based caching for the NetDNS2\Cache class
 *
 */
final class File extends \NetDNS2\Cache
{
    use \NetDNS2\Cache\Model\Data;

    /**
     * @see \NetDNS2\Cache::__construct()
     */
    public function __construct(array $_options = [])
    {
        //
        // copy over the options
        //
        $this->m_options = $_options;

        //
        // make sure we have a file location
        //
        if (isset($this->m_options['file']) === false)
        {
            throw new \NetDNS2\Exception('you must provide a file to cache dns results to.', \NetDNS2\ENUM\Error::INT_PARSE_ERROR);
        }

        //
        // check for a default max cache size
        //
        if (isset($this->m_options['size']) === false)
        {
            $this->m_options['size'] = \NetDNS2\Cache::CACHE_DEFAULT_MAX_SIZE;
        }

        //
        // check that the file exists first
        //
        if ( ($this->cache_opened == false) && (file_exists($this->m_options['file']) == true) )
        {
            //
            // refuse to read through a symlink: in a shared, predictable location (the
            // default is /tmp) a local attacker could point the cache file at another file.
            //
            if (is_link($this->m_options['file']) == true)
            {
                return;
            }

            //
            // open the file for reading
            //
            $fp = @fopen($this->m_options['file'], 'r');
            if ($fp !== false)
            {
                //
                // only read a file that this user owns and that nobody else can write to; the size is taken from the same descriptor
                // with fstat(), not filesize(): filesize() can answer from PHP's stat cache, which still holds the size from before
                // this process last wrote the file, so a cache reopened in the same process would read as empty
                //
                $file_size = $this->trustedSize($fp);
                if ($file_size <= 0)
                {
                    fclose($fp);
                    return;
                }

                //
                // lock the file just in case
                //
                flock($fp, LOCK_EX);

                //
                // read the file contents
                //
                $data = fread($fp, $file_size);
                if ($data !== false)
                {
                    $decoded = @unserialize(strval($data), ['allowed_classes' => false]);

                    if (is_array($decoded) == true)
                    {
                        $this->cache_data = $decoded;
                    } else
                    {
                        $this->cache_data = [];
                    }
                }

                //
                // unlock
                //
                flock($fp, LOCK_UN);

                //
                // close the file
                //
                fclose($fp);

                //
                // clean up the data
                //
                $this->clean();

                //
                // mark this so we don't read this contents more than once per instance.
                //
                $this->cache_opened = true;
            }
        }
    }

    /**
     * checks that the opened cache file is safe to use: a regular, single-link file that this user owns and that no other user can
     * write to. the check is made on the opened descriptor, so it describes the file that is actually read or written.
     *
     * @param resource $_fp the opened cache file
     *
     * @return int the size of the file in bytes, or -1 if the file must not be used
     *
     */
    private function trustedSize($_fp): int
    {
        $st = fstat($_fp);
        if ($st === false)
        {
            return -1;
        }

        //
        // owner and permission bits carry no meaning on Windows
        //
        if (PHP_OS_FAMILY != 'Windows')
        {
            if ( (($st['mode'] & 0170000) != 0100000) || ($st['nlink'] != 1) || (($st['mode'] & 0022) != 0) )
            {
                return -1;
            }

            if ( (function_exists('posix_geteuid') == true) && ($st['uid'] != posix_geteuid()) )
            {
                return -1;
            }
        }

        return $st['size'];
    }

    /**
     * destructor
     */
    public function __destruct()
    {
        //
        // if there's no cache file set, then there's nothing to do
        //
        if (strlen($this->m_options['file'] ?? '') == 0)
        {
            return;
        }

        //
        // refuse to write through a symlink (symlink attack in a shared /tmp location)
        //
        if (is_link($this->m_options['file']) == true)
        {
            return;
        }

        //
        // open the file for reading/writing
        //
        $mask = umask(0077);
        $fp   = @fopen($this->m_options['file'], 'a+');
        umask($mask);

        if ($fp !== false)
        {
            //
            // never merge from, or write into, a file that this user does not own or that others can write to
            //
            if ($this->trustedSize($fp) < 0)
            {
                fclose($fp);
                return;
            }

            //
            // restrict the cache file to the owner so other local users can't recover the
            // DNS query history from it
            //
            @chmod($this->m_options['file'], 0600);

            //
            // lock the file just in case
            //
            flock($fp, LOCK_EX);

            //
            // seek to the start of the file to read
            //
            fseek($fp, 0, SEEK_SET);

            //
            // get the file size first; in PHP 8.0 fread() was changed to throw an exception if you try and read 0 bytes from a file.
            //
            $file_size = $this->trustedSize($fp);

            if ($file_size > 0)
            {
                //
                // read the file contents
                //
                $data = @fread($fp, $file_size);

                if ( ($data !== false) && (strlen($data) > 0) )
                {
                    //
                    // unserialize and store the data
                    //
                    $c = $this->cache_data;

                    $decoded = @unserialize(strval($data), ['allowed_classes' => false]);

                    if (is_array($decoded) == true)
                    {
                        $this->cache_data = array_merge($c, $decoded);
                    }
                }
            }

            //
            // build the new content before touching the file, so a failure here leaves the old content in place
            //
            $this->clean();

            $data = $this->resize();

            //
            // truncate the file
            //
            rewind($fp);
            ftruncate($fp, 0);

            if (is_null($data) == false)
            {
                //
                // write the file contents
                //
                fwrite($fp, $data);
            }

            //
            // unlock
            //
            flock($fp, LOCK_UN);

            //
            // close the file
            //
            fclose($fp);
        }
    }
}
