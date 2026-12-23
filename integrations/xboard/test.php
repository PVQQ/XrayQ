<?php
// Contract test with the pinned upstream dispatcher, hooks, plugin base and real
// Shadowrocket formatter. Replace only framework/DB services with local fixtures.
declare(strict_types=1);
namespace Symfony\Component\HttpFoundation {
    class Response {
        public $headers;
        public function __construct(private string $body, private int $status) { $this->headers = $this; }
        public function remove($name) {}
        public function header($name, $value) { return $this; }
        public function getContent() { return $this->body; }
        public function setContent($data) { $this->body = $data; }
        public function getStatusCode() { return $this->status; }
    }
}
namespace Illuminate\Support\Facades {
    class App {
        static $items = [];
        static function instance($k,$v) { self::$items[$k]=$v; }
        static function has($k) { return isset(self::$items[$k]); }
        static function make($k) { return self::$items[$k]; }
    }
}
namespace Illuminate\Support {
    // Control only Laravel's RNG so that every result of the real Xboard
    // selector is covered, independent of test order or chance.
    class Arr {
        public static string $pick = 'chrome';
        static function random(array $options) {
            if (!in_array(self::$pick, $options, true)) throw new \RuntimeException('Unexpected Xboard choices');
            return self::$pick;
        }
    }
    class Str { static function studly($s) {return 'RealityPilot';} }
}
namespace Illuminate\Http {
    class Request {
        public function __construct(public array $params) {}
        public function input($k) {return $this->params[$k] ?? null;}
        public function header($k,$default='') {return $this->params['ua'] ?? 'Shadowrocket/2.2.92';}
    }
}
namespace Illuminate\Contracts\Container { class Container {} }
namespace App\Http\Controllers { class Controller {} }
namespace App\Models {
    class Server {
        const TYPE_VLESS='vless', TYPE_TROJAN='trojan', TYPE_VMESS='vmess', TYPE_SHADOWSOCKS='shadowsocks',
            TYPE_ANYTLS='anytls', TYPE_HYSTERIA='hysteria', TYPE_TUIC='tuic', TYPE_SOCKS='socks', VALID_TYPES=['vless'];
    }
}
namespace App\Services {
    class ServerService { static function getAvailableServers($u) { return $GLOBALS['authorized']; } }
}
namespace {
    use App\Http\Controllers\V1\Client\ClientController;
    use App\Services\Plugin\InterceptResponseException;
    use App\Services\Plugin\HookManager;
    use Plugin\RealityPilot\Subscription;
    function app_path($p) {return $GLOBALS['upstream'].'/'.$p;}
    function app($key=null) {
        if ($key==='protocols.manager') return new App\Support\ProtocolManager(new Illuminate\Contracts\Container\Container);
        if ($key==='protocols.flags') return ['shadowrocket'];
        if ($key) return new $key();
        return new class {function make($name,$args) {return new $name(...$args);}};
    }
    function admin_setting($k,$v=null) {return $v;}
    function response($s,$code=200) {return new Symfony\Component\HttpFoundation\Response($s,$code);}
    function blank($s) {return $s===null||$s==='';}
    function collect($x) {
        return new class($x) {
            function __construct(private $x){}
            function filter($cb) {return new self(array_filter($this->x,$cb));}
            function values() {return new self(array_values($this->x));}
            function all() {return $this->x;}
            function contains($cb) {return (bool)array_filter($this->x,$cb);}
            function sortByDesc($cb) {return $this;}
        };
    }
    function data_get($v,$key,$default=null) {
        foreach(explode('.',$key) as $k) {if (!isset($v[$k])) return $default; $v=$v[$k];}
        return $v;
    }
    function verify($result, $message) {if (!$result) throw new RuntimeException($message);}
    $upstream=$argv[1].'/app';
    foreach(['Services/Plugin/AbstractPlugin','Services/Plugin/HookManager','Services/Plugin/InterceptResponseException',
        'Utils/Helper','Support/AbstractProtocol','Support/ProtocolManager','Protocols/Shadowrocket',
        'Http/Controllers/V1/Client/ClientController'] as $file) require "$upstream/$file.php";
    require __DIR__.'/RealityPilot/Plugin.php';
    function serve($uid,$params=[]) {
        try {
            return (new ClientController)->doSubscribe(new Illuminate\Http\Request($params),
                ['id'=>$uid,'u'=>0,'d'=>0,'expired_at'=>null,'transfer_enable'=>100]);
        } catch (InterceptResponseException $e) {return $e->getResponse();}
    }
    $secret='only-server-private-test-value';
    $p=['tls'=>2,'network'=>'tcp','flow'=>'xtls-rprx-vision','utls'=>['enabled'=>true,'fingerprint'=>'safari'],
        'reality_settings'=>['public_key'=>str_repeat('a',43),'server_name'=>'node.example.org','short_id'=>'00112233','private_key'=>$secret]];
    $old=['type'=>'vless','id'=>11,'password'=>'00000000-0000-4000-8000-000000000001','name'=>'旧入口','host'=>'old.example.org','port'=>443,'protocol_settings'=>$p];
    $new=array_replace($old,['id'=>22,'tags'=>['xrayq-pilot'],'name'=>'新入口','host'=>'2001:db8::5','port'=>24443]);
    $authorized=[$old];
    // Use the actual Xboard Shadowrocket formatter for the public import fixture.
    $rows = '';
    foreach (['no-fp', 'chrome', 'safari'] as $i => $fp) {
        $sample = $old;
        $sample['host'] = 'vision.example.invalid';
        $sample['protocol_settings']['reality_settings']['public_key'] = str_repeat('a',42).'A';
        $sample['name'] = "Q-0$i-$fp";
        $sample['protocol_settings']['utls'] = ['enabled'=>$i !== 0, 'fingerprint'=>$fp];
        $rows .= App\Protocols\Shadowrocket::buildVless($sample['password'], $sample);
    }
    verify(trim(file_get_contents(__DIR__.'/vision/demo.txt')) === base64_encode($rows), 'Vision import fixture');
    $base=serve(101)->getContent();
    $legacy=base64_decode($base,true);
    verify(str_contains($legacy,'fp=safari') && str_contains($legacy,'vless://'), 'upstream baseline');
    $plugin=new Plugin\RealityPilot\Plugin('reality_pilot');
    $plugin->boot();
    $authorized=[$new,$old];
    verify(serve(101)->getContent()===$base,'empty settings');
    $cfg=['node_ids'=>'22','preview_user_ids'=>'101','append_user_ids'=>'102','fingerprint'=>'chrome'];
    $plugin->setConfig($cfg);
    $preview=['flag'=>'shadowrocket','xr_trial'=>'1'];
    verify(serve(101)->getContent()===$base && serve(1000)->getContent()===$base,'preview and ordinary users unchanged');
    verify(serve(102,$preview)->getStatusCode()===403,'rollout is separate');
    verify(serve(101,$preview+['filter'=>'US'])->getStatusCode()===403,'filtered previews blocked');
    $trial=base64_decode(serve(101,$preview)->getContent(),true);
    verify(str_contains($trial,'@[2001:db8::5]:24443?security=reality') && str_contains($trial,'fp=chrome')
       && str_contains($trial,'flow=xtls-rprx-vision') && !str_contains($trial,'STATUS='),'preview only');
    verify(base64_decode(serve(102)->getContent(),true)===$legacy.$trial,'old bytes preserved, one new line');
    verify(serve(102,['flag'=>'shadowrocket'])->getContent()===base64_encode($legacy.$trial),'explicit flag');
    verify(serve(101)->getContent()===$base,'no cross-account state');
    $authorized=[$old];
    verify(serve(102)->getContent()===$base && serve(101,$preview)->getStatusCode()===403,'no group grant');
    foreach (['clash','sing-box','', 'other-shadowrocket'] as $ua) {
        verify(Subscription::plan([$new,$old],'102',$cfg,$ua,false,false)===[[$old],[]],'other clients');
    }
    verify(Subscription::plan([$new,$old],'102',$cfg,'shadowrocket',false,true)===[[$old],[]],'filtered');
    verify(Subscription::plan([$new,$old],'102',['node_ids'=>'22,bad']+$cfg,'shadowrocket',false,false)===[[$old],[]],'invalid IDs');
    // Exercise the actual Shadowrocket response for both kinds of old link.
    // The plugin may only append a line, never normalize the original one.
    foreach ([false, true] as $legacyUTLS) {
        $original = $old;
        $original['protocol_settings']['utls']['enabled'] = $legacyUTLS;
        $authorized = [$original];
        $before = base64_decode(serve(101)->getContent(), true);
        verify(str_contains($before, 'fp=safari') === $legacyUTLS, 'legacy fp presence');
        foreach ([
            ['auto', true, 'chrome', null],
            ['panel', false, 'safari', null],
            ['panel', null, null, null],
            ['panel', true, 'safari', 'safari'],
            ['panel', true, 'chrome', 'chrome'],
            ['panel', true, 'firefox', 'firefox'],
            ['panel', true, 'ios', 'ios'],
            ['panel', true, 'edge', 'edge'],
            ['panel', false, 'random', null],
            ['firefox', false, null, 'firefox'],
            ['ios', false, null, 'ios'],
            ['edge', false, null, 'edge'],
            ['safari', false, null, 'safari'],
            ['chrome', false, null, 'chrome'],
        ] as [$mode, $enabled, $fingerprint, $want]) {
            $candidate = $new;
            if ($enabled === null) {
                unset($candidate['protocol_settings']['utls']);
            } else {
                $candidate['protocol_settings']['utls'] = ['enabled'=>$enabled, 'fingerprint'=>$fingerprint];
            }
            $authorized = [$candidate, $original];
            $plugin->setConfig(['fingerprint'=>$mode] + $cfg);
            $link = base64_decode(serve(101, $preview)->getContent(), true);
            parse_str(parse_url(trim($link), PHP_URL_QUERY), $fields);
            verify($fields['security'] === 'reality' && $fields['type'] === 'tcp'
                && $fields['flow'] === 'xtls-rprx-vision' && $fields['sid'] === '00112233'
                && $fields['pbk'] === $p['reality_settings']['public_key']
                && $fields['sni'] === 'node.example.org' && !str_contains($link, $secret), 'Vision fields');
            verify($want === null ? !array_key_exists('fp', $fields) : ($fields['fp'] ?? '') === $want, 'pilot fp');
            verify(base64_decode(serve(101)->getContent(), true) === $before, 'ordinary subscription');
            verify(base64_decode(serve(102)->getContent(), true) === $before . $link, 'append only');
        }
    }
    $plugin->setConfig(['fingerprint'=>'panel'] + $cfg);
    // The pinned Xboard helper defaults to Chrome only when enabled and
    // the fingerprint field is absent. Compare a legacy link and a new one.
    $default = $old;
    $default['protocol_settings']['utls'] = ['enabled'=>true];
    $candidate = $new;
    $candidate['protocol_settings']['utls'] = ['enabled'=>true];
    $authorized = [$default, $candidate];
    $original = base64_decode(serve(101)->getContent(), true);
    verify(str_contains($original, 'fp=chrome'), 'Xboard enabled fingerprint default');
    $response = serve(101, $preview);
    verify($response->getStatusCode() === 200, 'missing fingerprint keeps the enabled trial');
    $trial = base64_decode($response->getContent(), true);
    verify(str_contains($trial, 'fp=chrome') && base64_decode(serve(102)->getContent(), true) === $original . $trial,
        'use the Xboard default without rewriting the existing subscription');

    $candidate = $new;
    $candidate['protocol_settings']['utls'] = ['enabled'=>true, 'fingerprint'=>'random'];
    $authorized = [$candidate, $old];
    foreach (['chrome','safari','firefox','ios','edge','qq'] as $pick) {
        \Illuminate\Support\Arr::$pick = $pick;
        $link = base64_decode(serve(101, $preview)->getContent(), true);
        parse_str(parse_url(trim($link), PHP_URL_QUERY), $fields);
        verify(($fields['fp'] ?? '') === $pick, 'panel resolves random to an explicit fp');
        verify(base64_decode(serve(102)->getContent(), true) === $legacy . $link, 'random preserves old link');
    }
    foreach ([['enabled'=>true, 'fingerprint'=>'unsupported'], ['enabled'=>true, 'fingerprint'=>'qq'],
        ['enabled'=>true, 'fingerprint'=>null], ['enabled'=>true, 'fingerprint'=>''], ['enabled'=>'false'], 'bad'] as $utls) {
        $candidate = $new;
        $candidate['protocol_settings']['utls'] = $utls;
        $authorized = [$candidate, $old];
        verify(serve(101, $preview)->getStatusCode() === 422, 'invalid panel fingerprint');
        verify(serve(102)->getContent() === $base, 'invalid setting leaves original intact');
    }
    $plugin->setConfig($cfg);
    $p['network']='xhttp';$p['flow']='none';
    $p['network_settings']=['mode'=>'packet-up','path'=>'/a b?c','host'=>'node.example.org',
        'extra'=>['xPaddingBytes'=>'50-90','xmux'=>['maxConcurrency'=>8]]];
    $p['encryption']=['enabled'=>true,'encryption'=>'mlkem768x25519plus.native.0rtt.'.str_repeat('a',43),'decryption'=>'only-server-decryption-test'];
    $new['protocol_settings']=$p;
    $url=Subscription::uri($new,'auto');
    parse_str(parse_url($url, PHP_URL_QUERY),$q);
    verify(!isset($q['fp'],$q['flow']) && !array_key_exists('fp',$q) && !array_key_exists('flow',$q)
      && $q['path']==='/a b?c' && $q['encryption']===$p['encryption']['encryption']
      && $q['sid']==='00112233' && $q['mode']==='packet-up' && $q['type']==='xhttp'
      && json_decode($q['extra'],true)===$p['network_settings']['extra'],'standard encoding');
    verify(!str_contains(rawurldecode($url),'only-server-'),'no private values');
    // A failed trial must not drop its valid sibling or change the original
    // subscription. Exercise the XHTTP path through the full dispatcher.
    $disabled = $new;
    $disabled['protocol_settings']['utls'] = ['enabled'=>false, 'fingerprint'=>'random'];
    $invalid = $disabled;
    $invalid['id'] = 23;
    $invalid['protocol_settings']['utls'] = ['enabled'=>true, 'fingerprint'=>'unsupported'];
    $authorized = [$invalid, $old, $disabled];
    $plugin->setConfig(['node_ids'=>'22,23', 'fingerprint'=>'panel'] + $cfg);
    $expected = $url . "\r\n";
    verify(base64_decode(serve(101, $preview)->getContent(), true) === $expected, 'only valid XHTTP trial without fp');
    verify(base64_decode(serve(102)->getContent(), true) === $legacy . $expected, 'mixed XHTTP append');
    verify(serve(101)->getContent() === $base, 'mixed trials stay isolated');
    $plugin->setConfig($cfg);
    $new['protocol_settings']['network_settings']['extra']=json_encode($p['network_settings']['extra']);
    verify($url===Subscription::uri($new,'auto') && str_contains(Subscription::uri($new,'panel'),'fp=safari'),'JSON string + panel mode');
    foreach ([['tls'=>0],['tls'=>1],['flow'=>'xtls-rprx-vision'],['network'=>'ws'],['reality_settings'=>[]],
      ['encryption'=>['enabled'=>true]],['network_settings'=>['extra'=>'broken']],
      ['network_settings'=>['extra'=>['downloadSettings'=>['realitySettings'=>['privateKey'=>$secret]]]]],
      ['network_settings'=>['extra'=>['headers'=>['Authorization'=>'value']]]]] as $patch) {
        $bad=$new;$bad['protocol_settings']=$patch+$p;
        $authorized=[$old,$bad];
        verify(serve(102)->getContent()===$base && serve(101,$preview)->getStatusCode()===422,'fail closed');
    }
    $authorized=[$old,$new];
    $plugin->setConfig(['append_user_ids'=>'']+$cfg);
    verify(serve(102)->getContent()===$base,'rollback');
    HookManager::registerFilter('protocol.servers.filtered',fn($rows)=>array_filter($rows,fn($s)=>$s['id']!==22));
    verify(serve(101,$preview)->getStatusCode()===422,'protocol filters respected');
    echo "PASS: Xboard dispatcher, unchanged legacy bytes, isolation, append, URI, invalid settings, rollback\n";
}
