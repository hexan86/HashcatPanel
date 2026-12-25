<?php
declare(strict_types=1);

/**
 * At-rest encryption for sensitive job artifacts (cracked passwords, potfiles).
 *
 * The panel's own database never stores a hash value or a cracked password —
 * only filenames and job metadata — so this file is specifically about the
 * files hashcat itself produces (data/jobs/<id>/cracked.txt and hashcat.potfile).
 * Once a job finishes, those files are encrypted in place with libsodium's
 * secretbox (XSalsa20-Poly1305) and the plaintext copy is deleted. While a job
 * is still running, hashcat needs to append to the plaintext file directly, so
 * encryption happens at job-finish time, not continuously — see the README.
 */

function panel_encryption_key(): string {
    static $key = null;
    if ($key !== null) return $key;

    $b64 = getenv('HASHCAT_PANEL_KEY');
    if ($b64 === false || $b64 === '') {
        throw new RuntimeException(
            "HASHCAT_PANEL_KEY environment variable is not set.\n" .
            "Generate one with: php -r \"echo base64_encode(sodium_crypto_secretbox_keygen()), PHP_EOL;\"\n" .
            "then set it for your web server process (see README.md)."
        );
    }
    $raw = base64_decode($b64, true);
    if ($raw === false || strlen($raw) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
        throw new RuntimeException('HASHCAT_PANEL_KEY is not a valid base64-encoded 32-byte key.');
    }
    $key = $raw;
    return $key;
}

function encrypt_string(string $plaintext): string {
    $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    $cipher = sodium_crypto_secretbox($plaintext, $nonce, panel_encryption_key());
    return base64_encode($nonce . $cipher);
}

function decrypt_string(string $encoded): string {
    $raw = base64_decode($encoded, true);
    if ($raw === false || strlen($raw) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) {
        throw new RuntimeException('Corrupt encrypted data.');
    }
    $nonce  = substr($raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    $cipher = substr($raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    $plain = sodium_crypto_secretbox_open($cipher, $nonce, panel_encryption_key());
    if ($plain === false) {
        throw new RuntimeException('Decryption failed (wrong key, or the file was corrupted/tampered with).');
    }
    return $plain;
}

/** Encrypt a plaintext file to "<path>.enc" and delete the plaintext original. */
function encrypt_file_in_place(string $path): string {
    $data = file_get_contents($path);
    if ($data === false) throw new RuntimeException("Could not read $path to encrypt it.");
    $encPath = $path . '.enc';
    if (file_put_contents($encPath, encrypt_string($data)) === false) {
        throw new RuntimeException("Could not write $encPath.");
    }
    chmod($encPath, 0640);
    @unlink($path);
    return $encPath;
}

/**
 * Read a file that may exist either as "<path>.enc" (encrypted, job already
 * finished) or as plain "<path>" (job still running, or encryption disabled
 * because HASHCAT_PANEL_KEY isn't set). Returns '' if neither exists.
 */
function read_maybe_encrypted(string $path): string {
    if (is_file($path . '.enc')) {
        return decrypt_string((string)file_get_contents($path . '.enc'));
    }
    if (is_file($path)) {
        return (string)file_get_contents($path);
    }
    return '';
}

function maybe_encrypted_exists(string $path): bool {
    return is_file($path . '.enc') || is_file($path);
}
