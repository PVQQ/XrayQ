"""Build the static guide and the Xboard plugin with python3 docs/build.py public."""
import hashlib
import html
import json
import os
import re
import shutil
import sys
import zipfile
from html import escape as esc
from pathlib import Path

import yaml
from diagrams import prefaces

DOC = Path(__file__).resolve().parent
CONFIG = DOC.parent / 'release/config'
PLUGIN = DOC.parent / 'integrations/xboard/RealityPilot'
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else DOC.parent / 'public'
OUT.mkdir(parents=True, exist_ok=True)
raw = (CONFIG / 'config.yml.example').read_text()
owner = os.getenv('GITHUB_REPOSITORY_OWNER') or 'PVQQ'
if not re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?', owner):
    raise SystemExit('Invalid GitHub owner')


def read_page(filename):
    body = (DOC / filename).read_text()
    return body.replace('{{OWNER}}', owner).replace('{{OWNER_LOWER}}', owner.lower())


source = read_page('index.html')
search = []
sections = dict(re.findall(r'<section id="(\w+)">\s*(.*?)</section>', source, re.S))
for slug in ('pilot', 'generator', 'multi-sni', 'inbound', 'outbound', 'dns', 'rules'):
    sections[slug] = read_page(slug + '.html')
groups = {
    '安装与连接': ['start', 'panel', 'protocol', 'tls'],
    '客户端与测试': ['client', 'pilot', 'generator'],
    '配置文件': ['config', 'multi-sni', 'inbound', 'outbound', 'routing', 'dns', 'rules', 'geo'],
    '常用设置': ['reference', 'sniff', 'sync', 'warp'],
    '维护与排错': ['ops', 'bench'],
}
order = [key for group in groups.values() for key in group]
ref_groups = [
    ('global', '日志、文件、规则更新与连接', 1, 25),
    ('nodes', '面板与独立节点', 26, 43),
    ('sync', '同步与计费', 44, 50),
    ('sniff', '嗅探、DNS 与路由', 51, 60),
    ('tls', 'REALITY 与证书', 61, 82),
    ('fallback', 'REALITY 限速与协议回落', 83, 90),
    ('limits', '限速与设备数', 91, 104),
]


def gather(data, prefix=''):
    if isinstance(data, list) and data and isinstance(data[0], dict):
        yield from gather(data[0], prefix + '[]')
    if isinstance(data, dict):
        for key, value in data.items():
            path = prefix + '.' + key if prefix else key
            yield path, key, value
            yield from gather(value, path)


def reference():
    expanded = re.sub(r'(?m)^([ ]*)# ([ ]*[A-Za-z0-9_]+:)', r'\1\2', raw)
    fields = list(gather(yaml.safe_load(expanded)))
    active = {r[0] for r in gather(yaml.safe_load(raw))}
    texts = (DOC / 'fields.tsv').read_text().splitlines()
    assert len(fields) == len(texts) == ref_groups[-1][-1]
    assert len(prefaces) == len(ref_groups)
    title = f'<h2>配置参数速查</h2>'
    nav = ''.join(f'<a href="#ref-{k}">{label}</a>' for k, label, _, _ in ref_groups)
    results = [title, f'<p>按英文名搜索 <code>config.yml</code> 中的 {len(fields)} 个参数，或按下方分类查找。路径中的 <code>Nodes[]</code> 指单个节点。</p><p>“模板”列出全新安装时写入的值。“注释示例”需要去掉行首的 <code>#</code> 才生效。省略字段时，程序的默认值可能与模板不同。</p>',
               f'<nav class="jump" aria-label="字段分组">{nav}</nav>']
    for (key, title, start, end), intro in zip(ref_groups, prefaces):
        results.append(f'<h2 class="group" id="ref-{key}">{title}<small>{end-start+1} 项</small></h2>' + intro)
        for i in range(start, end + 1):
            path, name, val = fields[i-1]
            field, kind, info = texts[i-1].split('|')
            assert name == field, (path, name, field)
            group = (isinstance(val, dict) and val) or (isinstance(val, list) and val and isinstance(val[0], dict))
            value = ('列表项' if isinstance(val, list) else '分组') if group else json.dumps(val, ensure_ascii=False)
            state = '模板' if path in active else '注释示例'
            anchor = 'field-' + re.sub(r'\[\]|\.', '-', path).replace('--', '-')
            search.append([f'reference.html#{anchor}', name, f'{path} · {kind} · {info}'])
            results.append(f'''<article id="{anchor}" class="field">
<div><h3><a href="#{anchor}">{esc(name)}</a></h3><span>{state} <code>{esc(value)}</code></span></div>
<small>{esc(path)}</small><b>{esc(kind)}</b><p>{esc(info)}</p></article>''')
    return '\n'.join(results)


def as_json(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':')).replace('<', r'\u003c')


def vision_client():
    # Keep the standalone client in sync with both copyable examples.
    def example(page, key):
        match = re.search(rf'<code id="{key}">(.*?)</code>', sections[page], re.S)
        return json.loads(html.unescape(match[1]))

    socks, = example('inbound', 'local-socks')
    socks.update(tag='vision-client-socks', port=10891)
    config = {'inbounds': [socks], 'outbounds': [example('outbound', 'json-out-vision')]}
    return esc(json.dumps(config, indent=2), quote=False)


def build_plugin():
    package = OUT / 'RealityPilot.zip'
    with zipfile.ZipFile(package, 'w') as z:
        for name in ('config.json', 'Plugin.php', 'Subscription.php'):
            info = zipfile.ZipInfo('RealityPilot/' + name)
            info.external_attr = 0o100644 << 16
            z.writestr(info, (PLUGIN / name).read_bytes())
    digest = hashlib.sha256(package.read_bytes()).hexdigest()
    package.with_suffix('.zip.sha256').write_text(f'{digest}  {package.name}\n')


def menu_label(key):
    label = labels[key]
    if key in files:
        label += f'<span class="filename">{files[key]}</span>'
    return label


def page(key, content):
    prefix = source.split('<div class="hero">')[0]
    suffix = source[source.index('<footer>'):]
    nav = '<a href="./"' + (' aria-current="page"' if key == 'index' else '') + '>手册首页</a>'
    for group, keys in groups.items():
        nav += f'<b>{group}</b>'
        for k in keys:
            current = ' aria-current="page"' if k == key else ''
            nav += f'<a href="./{k}.html"{current}>{menu_label(k)}</a>'
    if key != 'index':
        prefix = re.sub(r'<title>.*?</title>', '<title>' + titles[key] + ' · XrayQ 手册</title>', prefix)
    if key == 'generator':
        prefix = prefix.replace('</head>', '<script src="./generator.js" defer></script>\n</head>')
        # The independent service does not manage the main service's Geo timer.
        pilot = re.sub(r'(?m)^(?:#.*\n)*GeoUpdate:\n(?:[ \t].*\n|\n)*', '', raw)
        assert yaml.safe_load(pilot).keys() == yaml.safe_load(raw).keys() - {'GeoUpdate'}
        seed = {'template': pilot}
        for kind, name in [('route','route'), ('outbounds','custom_outbound'), ('dns','dns')]:
            seed[kind] = json.loads((CONFIG / (name + '.json')).read_text())
        content += '<script type="application/json" id="seed">' + as_json(seed) + '</script>'
    (OUT / (key + '.html')).write_text(prefix.replace('{{NAV}}', nav) + content + suffix)


def chapter(key):
    pos = order.index(key)
    body = sections[key]
    if key == 'inbound':
        body = body.replace('{{VISION_CLIENT}}', vision_client())
    heading = re.search(r'<h2>(.*?)</h2>', body).group(0)
    body = body.replace(heading,'',1)
    text = re.sub(r'<article .*?</article>', '', body, flags=re.S)
    text = ' '.join(html.unescape(re.sub(r'<[^>]+>', ' ', text)).split())
    name = files.get(key, '')
    terms = 'Routing ' if key == 'routing' else ''
    search.append([key + '.html', (labels[key] + ' ' + terms + name).strip(), text])
    for anchor, heading in re.findall(r'<details class="example" id="([\w-]+)"[^>]*><summary>([^<]+)</summary>', body):
        search.append([f'{key}.html#{anchor}', heading + ' · ' + labels[key], name])
    if key == 'ops':
        body = '''<div class="note">这里的命令管理 <code>xrayq.service</code>。另装的 <a href="./pilot.html#install">xrayq-pilot</a> 有独立的服务名和目录。</div>''' + body
    prev = order[pos-1] if pos else None
    nxt = order[pos+1] if pos+1 < len(order) else None
    before = f'<a href="./{prev}.html">← {labels[prev]}</a>' if prev else '<a href="./">← 手册首页</a>'
    after = f'<a href="./{nxt}.html">{labels[nxt]} →</a>' if nxt else '<a href="./">手册首页 →</a>'
    top = f'<div class="chapter">XRAYQ　/　{pos+1:02d}　·　{len(order):02d}</div><h1>{titles[key]}</h1>'
    if name:
        top += f'<p class="filetitle"><code>{name}</code></p>'
    return f'<section id="{key}">{top}{body.replace("{{YAML}}",esc(raw))}</section><nav class="next">{before}{after}</nav>'


def home():
    hero = source[source.index('<div class="hero">'):source.index('<section id="start">')]
    cards = [('start.html#fresh', '全新安装', '在新服务器上安装程序，填好面板信息后启动。'),
             ('start.html#migrate', '从 XrayR 迁移', '导入旧配置，核对 V2 节点编号，切换服务。'),
             ('config.html#files', '修改配置', '找到要改的文件，确认是否需要重启。'),
             ('client.html#shadowrocket', 'Shadowrocket 指纹', '对照订阅中的 fp 和实际握手。')]
    routes = ''.join(f'<a href="./{link}"><strong>{title} ↗</strong><span>{desc}</span></a>' for link,title,desc in cards)
    index = ''
    for group, keys in groups.items():
        index += f'<div><b>{group}</b>' + ''.join(
            f'<a href="./{k}.html"><small>{order.index(k)+1:02d}</small>{menu_label(k)}</a>' for k in keys) + '</div>'
    return hero + f'''<section class="home"><h2>常用操作</h2><div class="cards">{routes}</div>
<h2>章节目录</h2><nav class="sitemap">{index}</nav>
<h2>文件下载</h2><div class="downloads"><a download href="./RealityPilot.zip">RealityPilot.zip ↓</a>
<a download href="./RealityPilot.zip.sha256">SHA-256 ↓</a><a download href="./config.yml">通用 config.yml ↓</a></div>
<p>全新安装会自动写入模板。另开端口测试时，可用<a href="./generator.html">配置生成器</a>准备独立服务的文件。</p></section>'''


sections['reference'] = reference()
titles = {k: re.search(r'<h2>(.*?)</h2>', v).group(1) for k, v in sections.items()}
files = {'config': 'config.yml', 'multi-sni': 'multi-sni.yml', 'inbound': 'custom_inbound.json',
         'outbound': 'custom_outbound.json', 'routing': 'route.json', 'dns': 'dns.json',
         'rules': 'rulelist', 'geo': 'geoip.dat / geosite.dat'}
labels = dict(titles, pilot='REALITY 兼容性测试', generator='配置生成器')
assert set(order) == set(labels)
build_plugin()
page('index', home())
for slug in order:
    page(slug, chapter(slug))
(OUT / 'search.js').write_text('const handbook = ' + as_json(search) + ';\n')
for filename in ('guide.css', 'guide.js', 'generator.js'):
    shutil.copyfile(DOC / filename, OUT / filename)
for filename in ('route.json', 'custom_inbound.json', 'custom_outbound.json', 'dns.json'):
    shutil.copyfile(CONFIG / filename, OUT / filename)
(OUT / 'config.yml').write_text(raw)
print(f'Built {len(order)} chapters and {len(search)} search entries')
