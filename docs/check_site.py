"""Catch dangling links, duplicate anchors and accidentally staged server files."""
from html import unescape
from html.parser import HTMLParser
import json
import re
from pathlib import Path
from urllib.parse import urlsplit
import sys
import zipfile


class Page(HTMLParser):
    def __init__(self, file):
        super().__init__()
        self.ids = set()
        self.urls = []
        self.stack = []
        self.figures = self.h1s = self.fields = 0
        self.feed(file.read_text())
        self.close()
        assert not self.stack, (file.name, self.stack)

    def handle_endtag(self, tag):
        assert self.stack and self.stack.pop() == tag, (tag, self.getpos())

    def handle_starttag(self, tag, attrs):
        if tag not in {'br', 'hr', 'img', 'input', 'link', 'meta', 'source', 'wbr'}:
            self.stack.append(tag)
        attr = dict(attrs)
        if 'id' in attr:
            key = attr['id']
            assert key not in self.ids, key
            self.ids.add(key)
        for name in ('href', 'src'):
            if name in attr:
                self.urls.append(urlsplit(attr[name]))
        self.figures += tag == 'figure'
        self.h1s += tag == 'h1'
        self.fields += tag == 'article' and attr.get('class') == 'field'


root = Path(sys.argv[1])
pages = {path.name: Page(path) for path in root.glob('*.html')}
assert len(pages) == 22
for name in ('config', 'multi-sni', 'inbound', 'outbound', 'routing', 'dns', 'rules', 'geo'):
    assert name + '.html' in pages
for file in ('config.yml', 'custom_inbound.json', 'custom_outbound.json', 'route.json', 'dns.json'):
    assert (root / file).is_file()
files = {
    'config': ('主配置', 'config.yml'),
    'multi-sni': ('Multi-SNI 多域名', 'multi-sni.yml'),
    'inbound': ('自定义本机入口', 'custom_inbound.json'),
    'outbound': ('自定义出口', 'custom_outbound.json'),
    'routing': ('路由策略', 'route.json'),
    'dns': ('DNS 分流', 'dns.json'),
    'rules': ('本地拦截规则', 'rulelist'),
    'geo': ('IP 和域名库', 'geoip.dat / geosite.dat'),
}
files = {k: f'{label}<span class="filename">{file}</span>' for k, (label, file) in files.items()}
for name, page in pages.items():
    assert page.h1s == 1, name
    source = (root / name).read_text()
    nav = source.split('id="contents">')[1].split('</nav>')[0]
    for slug, entry in files.items():
        tag = re.search(r'<a href="\./' + slug + r'\.html"[^>]*>(.*?)</a>', nav)
        assert tag and tag[1] == entry, (name, slug)
    for example in re.findall(r'<pre data-lang="JSON[^"]*"><code[^>]*>(.*?)</code>', source, re.S):
        json.loads(unescape(example))
    for url in page.urls:
        if url.scheme == 'https':
            continue
        assert not url.scheme and not url.netloc, url
        to = name if not url.path else 'index.html' if url.path == './' else url.path.removeprefix('./')
        assert '/' not in to and (root / to).is_file(), (name, to)
        if url.fragment:
            assert url.fragment in pages[to].ids, (name, to, url)
# Check the rendered files so a stale client, cross-link or route fails the build.
inbound = (root / 'inbound.html').read_text()
outbound = (root / 'outbound.html').read_text()
pairs = re.search(r'<table id="in-pairs">(.*?)</table>', inbound, re.S)[1]
assert set(re.findall(r'href="#(in-[\w-]+)"', pairs)) == set(
    re.findall(r'<details class="example" id="(in-[\w-]+)"', inbound))


def example(source, key):
    return json.loads(unescape(re.search(rf'<code id="{key}">(.*?)</code>', source, re.S)[1]))


server, = example(inbound, 'json-in-vision')
client = example(inbound, 'vision-client')
proxy, = client['inbounds']
upstream, = client['outbounds']
assert upstream == example(outbound, 'json-out-vision')
assert (proxy['listen'], proxy['port'], proxy['settings']['auth']) == ('127.0.0.1', 10891, 'password')
account, = server['settings']['clients']
peer = upstream['settings']
assert (peer['address'], peer['port']) == (server['listen'], server['port'])
assert account['id'] == peer['id'] == 'REPLACE_UUID'
assert account['flow'] == peer['flow'] == 'xtls-rprx-vision'
for endpoint in (server, upstream):
    stream = endpoint['streamSettings']
    assert stream['network'] == 'tcp' and stream['security'] == 'reality'
local = server['streamSettings']['realitySettings']
remote = upstream['streamSettings']['realitySettings']
assert local['target'] == '127.0.0.1:18444' and server['port'] == 18443
assert local['privateKey'] == 'REPLACE_PRIVATE_KEY' and remote['password'] == 'REPLACE_PUBLIC_KEY'
assert remote['serverName'] in local['serverNames'] and remote['shortId'] in local['shortIds']
rule = example(outbound, 'vision-rule')
socks, = example(inbound, 'local-socks')
assert rule['inboundTag'] == [socks['tag']] and rule['outboundTag'] == upstream['tag']
assert server['tag'] not in rule['inboundTag']

# Check every documented protocol against the names accepted by the pinned core.
common = {'http', 'socks', 'vless', 'vmess', 'trojan', 'shadowsocks', 'wireguard', 'hysteria'}
for page, protocols in (
    ('inbound', common | {'mixed', 'tunnel', 'dokodemo-door', 'tun'}),
    ('outbound', common | {'blackhole', 'freedom', 'dns', 'loopback'}),
):
    text = (root / (page + '.html')).read_text()
    seen, tags, ports = set(), set(), set()
    for key, raw in re.findall(r'<code id="([^"]+)">(.*?)</code>', text, re.S):
        if not key.startswith('json-') and key not in ('local-socks', 'fixed-v6'):
            continue
        obj = json.loads(unescape(raw))
        if page == 'inbound':
            obj, = obj
            if obj['protocol'] != 'tun':
                assert obj['listen'] == '127.0.0.1' and obj['port'] not in ports, key
                ports.add(obj['port'])
        assert obj['tag'] not in tags, key
        tags.add(obj['tag'])
        seen.add(obj['protocol'])
    assert seen == protocols, seen ^ protocols
assert sum(p.figures for p in pages.values()) == 8
assert pages['reference.html'].fields == 107
assert 'field-GeoUpdate-Enabled' in pages['reference.html'].ids
assert 'GeoUpdate:\n  Enabled: true' in (root / 'config.yml').read_text()
assert 'field-Nodes-ControllerConfig-RealityFallbackSpeedLimit' in pages['reference.html'].ids
assert 'RealityFallbackSpeedLimit: 100' in (root / 'config.yml').read_text()
assert all(x.is_file() and x.suffix in ('.css','.html','.js','.yml','.json','.zip','.sha256') for x in root.iterdir())
with zipfile.ZipFile(root / 'RealityPilot.zip') as package:
    assert set(package.namelist()) == {'RealityPilot/' + f for f in ('config.json', 'Plugin.php', 'Subscription.php')}
    assert package.testzip() is None
print('Links and anchors OK, 21 chapters, 8 figures, 107 fields, plugin archive verified')
