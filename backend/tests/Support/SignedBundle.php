<?php

declare(strict_types=1);

namespace Tests\Support;

/** Bundle SYNTHETIC signé par une clé de test créée à la volée. Chaque test n'altère qu'un aspect. */
final class SignedBundle
{
    public string $secret;

    public string $public;

    /** @var array<string, mixed> */
    public array $manifest;

    /** @var array<string, string> */
    public array $files;

    /** @param list<array<string, mixed>>|null $products */
    public function __construct(int $sequence = 1, ?array $products = null, ?string $pair = null)
    {
        $pair ??= sodium_crypto_sign_keypair();
        $this->secret = sodium_crypto_sign_secretkey($pair);
        $this->public = sodium_crypto_sign_publickey($pair);
        $this->files = ['payload/catalog/eol.json' => json_encode(['schema_version' => 1, 'source' => 'https://endoflife.date', 'updated_at' => gmdate('Y-m-d\TH:i:s\Z', time() - 86400), 'products' => $products ?? [self::product('nodejs', 'Node.js', ['20' => '2026-04-30'])]])];
        $this->manifest = [
            'schema_version' => 1, 'bundle_id' => "synthetic-{$sequence}", 'sequence' => $sequence, 'issued_at' => gmdate('Y-m-d\TH:i:s\Z', time() - 3600), 'expires_at' => gmdate('Y-m-d\TH:i:s\Z', time() + 30 * 86400),
            'signing_key_id' => 'synthetic-key', 'compatibility' => ['agent_protocol' => [1], 'scanner_versions' => ['trivy' => ['0.77.0']]],
        ];
    }

    /**
     * @param  array<string, ?string>  $cycles
     * @return array<string, mixed>
     */
    public static function product(string $id, string $label, array $cycles, bool $estimated = false): array
    {
        return ['product' => $id, 'label' => $label, 'cycles' => array_map(fn (int|string $c) => ['cycle' => (string) $c, 'eol_at' => $cycles[$c], 'estimated' => $estimated], array_keys($cycles))];
    }

    /** @param array<string, string> $extra entrées ajoutées hors manifeste */
    public function archive(array $extra = [], ?string $signature = null, ?\Closure $tamper = null): string
    {
        $files = array_map(fn (string $p) => ['path' => $p, 'sha256' => hash('sha256', $this->files[$p]), 'size_bytes' => strlen($this->files[$p])], array_keys($this->files));
        $raw = json_encode($this->manifest + ['files' => $files], JSON_UNESCAPED_SLASHES);
        $signature ??= sodium_crypto_sign_detached($raw, $this->secret);
        $out = self::entry('manifest.json', $tamper === null ? $raw : $tamper($raw)).self::entry('manifest.sig', $signature);
        foreach ($this->files + $extra as $name => $content) {
            $out .= self::entry($name, $content);
        }

        return $out.str_repeat("\0", 1024);
    }

    public static function entry(string $name, string $content, string $type = '0'): string
    {
        $header = str_pad($name, 100, "\0").sprintf("%07o\0%07o\0%07o\0%011o\0%011o\0", 0644, 0, 0, strlen($content), 0).'        '.$type.str_repeat("\0", 100)."ustar\x0000".str_repeat("\0", 247);
        $header = substr_replace($header, sprintf("%06o\0 ", array_sum(array_map(ord(...), str_split($header)))), 148, 8);

        return $header.$content.str_repeat("\0", (512 - strlen($content) % 512) % 512);
    }
}
