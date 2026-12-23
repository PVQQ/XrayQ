<?php
declare(strict_types=1);

namespace Plugin\RealityPilot;

use App\Http\Controllers\V1\Client\ClientController;
use App\Protocols\Shadowrocket;
use App\Services\Plugin\AbstractPlugin;
use App\Services\Plugin\HookManager;

require_once __DIR__ . '/Subscription.php';

final class Plugin extends AbstractPlugin
{
    public function boot(): void
    {
        // Run after ordinary access filters. Do not fetch nodes or handle tokens here.
        $this->filter('client.subscribe.servers', function (array $servers, $user, $request): array {
            $config = $this->getConfig();
            $client = (string)($request->input('flag') ?? $request->header('User-Agent', ''));
            $preview = $request->input('xr_trial') === '1';
            $standard = in_array($request->input('types'), [null, '', 'all'], true)
                && in_array($request->input('filter'), [null, ''], true);
            [$legacy, $pilot] = Subscription::plan(
                $servers, (string)($user['id'] ?? ''), $config, $client, $preview, !$standard
            );
            if (!$pilot || app('protocols.manager')->matchProtocolClassName(strtolower($client)) !== Shadowrocket::class) {
                if ($preview) {
                    $this->intercept(response('Trial unavailable', 403)->header('Cache-Control', 'private, no-store'));
                }
                return $legacy;
            }

            // Honor protocol filters as well. They cannot grant another server ID.
            $allowed = array_column($pilot, null, 'id');
            $visible = HookManager::filter('protocol.servers.filtered', $pilot);
            $ids = array_column($visible, 'id');
            $rows = array_values(array_intersect_key($allowed, array_flip($ids)));
            $lines = Subscription::lines($rows, (string)($config['fingerprint'] ?? 'chrome'));
            if ($preview) {
                $response = $lines === '' ? response('Invalid trial settings', 422) : response(base64_encode($lines));
                $this->intercept($response->header('Content-Type', 'text/plain')->header('Cache-Control', 'private, no-store'));
            }
            if ($lines === '') {
                return $legacy;
            }

            // Passing a non-null array avoids recursive dispatch. Keep Xboard's original
            // STATUS, legacy URI bytes, ordering, names, flags and response headers.
            $response = app(ClientController::class)->doSubscribe($request, $user, $legacy);
            if ($response->getStatusCode() === 200) {
                $original = base64_decode((string)$response->getContent(), true);
                if ($original !== false && str_starts_with($original, 'STATUS=')) {
                    $response->setContent(base64_encode($original . (str_ends_with($original, "\n") ? '' : "\r\n") . $lines));
                    $response->headers->remove('Content-Length');
                    $response->headers->remove('ETag');
                    $response->header('Cache-Control', 'private, no-store');
                }
            }
            $this->intercept($response);
        }, PHP_INT_MAX);
    }
}
