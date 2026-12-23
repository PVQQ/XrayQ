<?php
declare(strict_types=1);

namespace Plugin\RealityPilot;

use App\Utils\Helper;
use InvalidArgumentException;
use JsonException;
use stdClass;

/** Pure, request-local policy. Only consumes Xboard's already authorized servers. */
final class Subscription
{
    private const TAG = 'xrayq-pilot';
    private const FIXED_FP = ['chrome', 'firefox', 'safari', 'ios', 'edge'];

    private static function ids(mixed $raw): array
    {
        if (!is_string($raw) && !is_int($raw)) {
            return [];
        }
        $ids = [];
        foreach (explode(',', (string)$raw) as $piece) {
            $id = trim($piece);
            if (!preg_match('/^[1-9][0-9]{0,17}$/D', $id)) {
                return []; // A malformed list must never broaden access.
            }
            $ids[$id] = true;
        }
        return $ids;
    }

    /** Split by a reserved tag before Xboard adds display-only rows. */
    public static function plan(array $servers, string $uid, array $settings,
        string $client, bool $preview, bool $filtered): array
    {
        $legacy = $candidates = [];
        $ids = self::ids($settings['node_ids'] ?? '');
        foreach ($servers as $row) {
            if (!in_array(self::TAG, (array)($row['tags'] ?? []), true)) {
                $legacy[] = $row;
                continue;
            }
            $id = $row['id'] ?? 0;
            if (isset($ids[$id])) {
                $candidates[$id] = $row;
            }
        }

        $canPreview = isset(self::ids($settings['preview_user_ids'] ?? '')[$uid]);
        $canAppend = isset(self::ids($settings['append_user_ids'] ?? '')[$uid]);
        $rocket = (bool)preg_match('~^shadowrocket(?:[/\s]|$)~i', trim($client));
        $allow = !$filtered && $rocket && ($preview ? $canPreview : $canAppend);
        return [$legacy, $allow ? array_values($candidates) : []];
    }

    private static function require(bool $ok): void
    {
        if (!$ok) {
            // Never insert credentials or the supplied node data into an error.
            throw new InvalidArgumentException('Invalid trial settings');
        }
    }

    private static function host(mixed $value, bool $ip = true): string
    {
        self::require(is_string($value) && $value !== '');
        if ($ip && filter_var(trim($value, '[]'), FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            return '[' . trim($value, '[]') . ']';
        }
        self::require((bool)filter_var($value, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME));
        self::require($ip || !filter_var($value, FILTER_VALIDATE_IP));
        return $value;
    }

    private static function safeObject(mixed $value): void
    {
        if (is_object($value) || is_array($value)) {
            foreach ($value as $key => $child) {
                $name = strtolower(preg_replace('/[^a-zA-Z0-9]/', '', (string)$key));
                self::require(!preg_match('/privatekey|decryption|password|authorization|cookie|token|secret|apikey|allowinsecure|insecureskipverify|keyfile|mldsa65seed/', $name));
                self::safeObject($child);
            }
        }
    }

    private static function extra(mixed $raw): ?string
    {
        if ($raw === null || $raw === '' || $raw === []) {
            return null;
        }
        if (is_string($raw)) {
            self::require(strlen($raw) <= 32768);
            $raw = json_decode($raw, false, 20, JSON_THROW_ON_ERROR);
        }
        if (is_array($raw) && !array_is_list($raw)) {
            $raw = (object)$raw;
        }
        self::require($raw instanceof stdClass);
        if (!(array)$raw) {
            return null;
        }
        // Only client-facing XHTTP fields, never copy protocol_settings wholesale.
        $allowed = explode(' ', 'headers xPaddingBytes xPaddingObfsMode xPaddingKey xPaddingHeader xPaddingPlacement xPaddingMethod uplinkHTTPMethod sessionIDPlacement sessionIDKey sessionIDTable sessionIDLength seqPlacement seqKey uplinkDataPlacement uplinkDataKey uplinkChunkSize noGRPCHeader noSSEHeader scMaxEachPostBytes scMinPostsIntervalMs scMaxBufferedPosts scStreamUpServerSecs serverMaxHeaderBytes xmux downloadSettings h2Params');
        self::require(!array_diff(array_keys((array)$raw), $allowed));
        self::safeObject($raw);
        $value = json_encode($raw, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE, 20);
        self::require(strlen($value) <= 32768);
        return $value;
    }

    public static function uri(array $row, string $fp): string
    {
        $p = $row['protocol_settings'] ?? null;
        self::require(($row['type'] ?? '') === 'vless' && is_array($p) && in_array($p['tls'] ?? null, [2,'2'], true));
        $uuid = $row['password'] ?? '';
        self::require(is_string($uuid) && preg_match('/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/iD', $uuid) === 1);
        $address = self::host($row['host'] ?? null);
        $port = filter_var($row['port'] ?? null, FILTER_VALIDATE_INT, ['options'=>['min_range'=>1,'max_range'=>65535]]);
        self::require($port !== false);
        $reality = $p['reality_settings'] ?? [];
        $sni = self::host($reality['server_name'] ?? null, false);
        $pbk = $reality['public_key'] ?? '';
        $sid = $reality['short_id'] ?? '';
        self::require(is_string($pbk) && preg_match('/^[a-zA-Z0-9_-]{43}$/D', $pbk) === 1);
        self::require(is_string($sid) && preg_match('/^(?:[a-fA-F0-9]{2}){1,8}$/D', $sid) === 1);
        $network = match ($p['network'] ?? '') {
            'tcp','raw','' => 'tcp',
            'xhttp','splithttp' => 'xhttp',
            default => throw new InvalidArgumentException('Unsupported trial transport')
        };
        $q = ['security'=>'reality', 'type'=>$network, 'sni'=>$sni, 'pbk'=>$pbk, 'sid'=>$sid, 'encryption'=>'none'];
        if ($fp === 'panel') {
            // Match Xboard's disabled setting without losing the entire node.
            // An enabled but unsupported choice still fails closed.
            $utls = $p['utls'] ?? [];
            self::require(is_array($utls));
            $enabled = $utls['enabled'] ?? false;
            self::require(is_bool($enabled));
            if (!$enabled) {
                $fp = 'auto';
            } else {
                // Older rows may enable uTLS without specifying a preset.
                // Use Xboard's default only for an absent key. An explicit
                // null, empty string or unknown value is a broken setting.
                $choice = array_key_exists('fingerprint', $utls) ? $utls['fingerprint'] : 'chrome';
                self::require($choice === 'random' || in_array($choice, self::FIXED_FP, true));
                // Xboard picks a concrete fingerprint on export, including QQ.
                $fp = $choice === 'random' ? Helper::getTlsFingerprint($utls) : $choice;
                self::require(in_array($fp, [...self::FIXED_FP, 'qq'], true));
            }
        } else {
            self::require($fp === 'auto' || in_array($fp, self::FIXED_FP, true));
        }
        if ($fp !== 'auto') {
            $q['fp'] = $fp;
        }

        $enc = $p['encryption'] ?? [];
        self::require(is_array($enc));
        $enabled = $enc['enabled'] ?? false;
        self::require(is_bool($enabled));
        if ($enabled) {
            $client = $enc['encryption'] ?? '';
            self::require(is_string($client) && preg_match('/^mlkem768x25519plus\.(native|xorpub|random)\.(0rtt|1rtt)\.[a-zA-Z0-9_.-]+$/D', $client) === 1);
            self::require(!empty($enc['decryption']) && $client !== $enc['decryption']);
            $q['encryption'] = $client;
        }

        $flow = $p['flow'] ?? '';
        $ns = $p['network_settings'] ?? [];
        self::require(is_array($ns));
        if (!in_array($flow, ['', 'none'], true)) {
            self::require($network === 'tcp' && $flow === 'xtls-rprx-vision');
            $q['flow'] = $flow;
        }
        if ($network === 'xhttp') {
            $path = $ns['path'] ?? '/';
            $host = $ns['host'] ?? '';
            if ($host === '') {
                $host = $ns['headers']['Host'] ?? '';
            }
            $mode = $ns['mode'] ?? 'auto';
            self::require(is_string($path) && is_string($host) && !preg_match('/[\x00-\x1f\x7f]/', $path.$host));
            self::require($path === '' || str_starts_with($path, '/'));
            self::require(in_array($mode, ['', 'auto', 'packet-up', 'stream-up', 'stream-one'], true));
            $q['path'] = $path === '' ? '/' : $path;
            $q['mode'] = $mode === '' ? 'auto' : $mode;
            if ($host !== '') {
                $q['host'] = $host;
            }
            if (($extra = self::extra($ns['extra'] ?? null)) !== null) {
                $q['extra'] = $extra;
            }
        } else {
            self::require(($ns['header']['type'] ?? 'none') === 'none');
        }

        $name = $row['name'] ?? '';
        self::require(is_string($name) && trim($name) !== '');
        $uri = "vless://$uuid@$address:$port?" . http_build_query($q, '', '&', PHP_QUERY_RFC3986)
            . '#' . rawurlencode($name . ' · REALITY 试用');
        // Also catch private values accidentally copied into public fields.
        $plain = rawurldecode($uri);
        foreach ([$enc['decryption'] ?? '', $reality['private_key'] ?? ''] as $sensitive) {
            if (is_string($sensitive) && strlen($sensitive) >= 16) {
                self::require(!str_contains($plain, $sensitive));
            }
        }
        return $uri;
    }

    public static function lines(array $rows, string $fp): string
    {
        $lines = '';
        foreach ($rows as $row) {
            try {
                $lines .= self::uri($row, $fp) . "\r\n";
            } catch (InvalidArgumentException|JsonException|\TypeError $e) {
                // Skip broken trial entries. Never silently downgrade their encryption.
            }
        }
        return $lines;
    }
}
