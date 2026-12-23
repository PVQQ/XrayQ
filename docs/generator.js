'use strict';

function ensure(ok, message) {
  if (!ok) throw Error(message);
}

function integer(value, label, min, max) {
  const n = Number(value);
  ensure(/^(0|[1-9]\d*)$/.test(value) && Number.isInteger(n) && n >= min && n <= max,
    label + '请填 ' + min + ' 至 ' + max + ' 的整数。');
  return n;
}

function rootURL(value) {
  const str = String(value).trim();
  const error = '请输入面板 HTTPS 根地址，不含路径、账号、令牌或查询参数。';
  ensure(/^https:\/\/[a-z0-9.\-:[\]]+\/?$/i.test(str), error);
  let url;
  try { url = new URL(str); } catch { throw Error(error); }
  ensure(url.hostname && url.port !== '0' && url.hostname !== 'panel.example.com', '请填入实际面板地址。');
  return url.origin;
}

function warpDomains(value) {
  const entries = Array.from(new Set(value.toLowerCase().split(',').map(x => x.trim())));
  for (const host of entries) {
    ensure(host.length <= 253 && /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host)
      && !/\.(localhost|lan|home|local|localdomain|internal|arpa|onion|test|invalid|corp)$/.test(host),
    'WARP 只接受明确的完整公网域名。请检查拼写和逗号。');
  }
  return entries.map(host => 'full:' + host);
}

function generate(seed, form) {
  const api = rootURL(form.api);
  const id = integer(form.id, '新节点 ID ', 1, 2147483647);
  const port = integer(form.port, '试点端口', 1024, 65535);
  const exits = ['IPv4_out', 'IPv6v4_out', 'IPv6_out'];
  const sniff = {all: ['http', 'tls', 'quic'], tls: ['tls'], web: ['http', 'tls'], off: []};
  const dns = {default: seed.dns.servers, system: ['localhost'], cloudflare: ['1.1.1.1'], google: ['8.8.8.8']};
  ensure(['tcp','vision','xhttp'].includes(form.mode)
    && Object.hasOwn(sniff, form.sniff) && Object.hasOwn(dns, form.dns)
    && ['AsIs','IPOnDemand','IPIfNonMatch'].includes(form.strategy)
    && exits.includes(form.out) && [...exits,'block'].includes(form.geoOut), '选项无效，请重置。');
  const http = form.mode === 'xhttp';
  if (http) ensure(/^\/[a-zA-Z0-9/._~-]{0,127}$/.test(form.path), 'XHTTP 路径需从 / 开始，使用字母、数字或 / . _ ~ -。');

  const {outbounds, route} = JSON.parse(JSON.stringify(seed));
  route.domainStrategy = form.strategy;
  const final = route.rules.pop();
  ensure(final.network === 'udp,tcp' && final.outboundTag === 'IPv4_out', '模板已更新，请检查出口。');
  const selected = [];
  if (form.warp) {
    const domain = warpDomains(form.domains);
    route.rules.push({domain, network:'tcp', outboundTag:'WARP_out'});
    outbounds.push({tag:'WARP_out', protocol:'socks', settings:{servers:[{address:'127.0.0.1',port:40000}]}});
    selected.push('确认 WARP 只能访问允许的目标，列表里的域名都解析到公网 IP。');
  }
  const label = form.geo.trim().toLowerCase().replace(/^geosite:/,'');
  if (form.geo.trim()) {
    ensure(/^[a-z0-9][a-z0-9.-]{0,63}(?:@[\w-]+)?$/.test(label), '请输入一个 GeoSite 分类名。');
    route.rules.push({domain:['geosite:' + label], outboundTag:form.geoOut});
    selected.push('检查本机 geosite.dat 是否含有 ' + label + '。');
  }
  route.rules.push({...final, outboundTag:form.out});
  const dir = '/etc/xrayq-pilot/';
  const opts = {
    ApiHost:api, NodeID:id, RequireREALITY:true, EnableREALITY:false, DisableLocalREALITYConfig:true,
    PullInterval:integer(form.pull, '拉取间隔', 0, 86400),
    PushInterval:integer(form.push, '上报间隔', 0, 86400),
    SpeedLimit:integer(form.speed, '限速', 0, 1000000), DeviceLimit:integer(form.device, '设备数', 0, 1000000),
    DisableSniffing:form.sniff === 'off', DestOverride:sniff[form.sniff], RouteOnly:!!form.routeOnly,
    DnsConfigPath:form.dns === 'default' ? '' : dir + 'dns.json'
  };
  let yaml = seed.template.replaceAll('/etc/XrayQ/',dir)
    .replace('下面两个开关只控制本地覆盖。','EnableREALITY 和 DisableLocalREALITYConfig 控制本地覆盖。')
    .replace('本地覆盖需把上面两项分别改为 true、false 并取消下方注释。','试点要求面板下发 REALITY，保持下面的本地覆盖示例为注释。');
  for (const [key, val] of Object.entries(opts)) {
    const re = new RegExp('^( +|)'+key+':[ \\t]*[^#\\n]*?([ \\t]+#.*)?$', 'gm');
    ensure(yaml.match(re)?.length === 1, '模板字段已变化，请检查 ' + key);
    yaml = yaml.replace(re, (_, indent, help) => indent + key + ': ' + JSON.stringify(val) + (help || ''));
  }
  const transport = http ? 'XHTTP，flow 留空，mode 选 packet-up，路径 ' + form.path + '，核对 Host 和 extra'
    : 'TCP，flow ' + (form.mode === 'vision' ? '选 xtls-rprx-vision' : '留空');
  const enc = form.encryption ? '确认客户端支持 VLESS Encryption 后，在面板生成配套参数，关闭回落。'
    : '保持 REALITY 开启，关闭 VLESS Encryption。';
  const todo = [
    'XrayQ · REALITY 独立测试节点', '',
    '1. 在 Xboard 新建 VLESS 节点，核对 ID ' + id + ' 和端口 ' + port + '。只授权给测试组。使用插件时，给新节点加 xrayq-pilot 标签。',
    '2. 开启 REALITY（tls=2），核对目标和 SNI，为测试节点生成独立的密钥对和 Short ID。',
    '3. 面板选择 ' + transport + '。' + enc,
    '4. 首次安装请运行 sudo bash install-pilot.sh ' + port + '。把四个配置文件放在 ' + dir + '，文件所有者设为 root，用户组设为 xrayq-pilot，权限设为 0640。',
    '5. 在服务器上编辑测试目录中的 config.yml，用服务器通信密钥替换 CHANGE_ME。不要改动原节点的配置。',
    ...selected,
    '6. 检查配置。运行 sudo -u xrayq-pilot /opt/xrayq-pilot/xrayq check -c ' + dir + 'config.yml',
    '7. 确认新端口只对测试设备开放，再运行 sudo systemctl start xrayq-pilot。连接节点，核对握手结果、订阅和流量。',
    '要撤回新节点，先清空插件名单，在面板隐藏新节点并撤销授权，再运行 sudo systemctl disable --now xrayq-pilot。',
    '详细步骤见 XrayQ 节点手册的「REALITY 兼容性测试」。', ''
  ].join('\n');
  const json = data => JSON.stringify(data, null, 2) + '\n';
  return {
    'README.txt':todo,
    'config.yml':'# XrayQ · 仅用于独立试点。面板需开启 VLESS + REALITY，端口 ' + port + '。\n' + yaml,
    'route.json':json(route), 'custom_outbound.json':json(outbounds),
    'dns.json':json({...seed.dns, servers:dns[form.dns]})
  };
}

// ZIP STORE with a fixed DOS timestamp. All names and sizes are known locally.
function makeZip(files) {
  const encoder = new TextEncoder();
  const parts = [], directory = [];
  let offset = 0, dirSize = 0;
  const word = n => [n & 255, (n >>> 8) & 255];
  const dword = n => [...word(n), ...word(n >>> 16)];
  for (const [filename,text] of Object.entries(files)) {
    const data = encoder.encode(text), name = encoder.encode(filename);
    let crc = -1;
    for (const ch of data) {
      crc ^= ch;
      for (let i = 0; i < 8; i++) crc = (crc >>> 1) ^ ((crc & 1) ? 0xedb88320 : 0);
    }
    const meta = [20,0, 0,8, 0,0, 0,0, 33,0, ...dword(~crc), ...dword(data.length), ...dword(data.length), ...word(name.length), 0,0];
    const header = Uint8Array.from([80,75,3,4,...meta,...name]);
    const row = Uint8Array.from([80,75,1,2,20,0,...meta,0,0,0,0,0,0,0,0,0,0,...dword(offset),...name]);
    parts.push(header, data);
    directory.push(row);
    offset += header.length + data.length;
    dirSize += row.length;
  }
  const count = word(directory.length);
  const end = Uint8Array.from([80,75,5,6,0,0,0,0,...count,...count,...dword(dirSize),...dword(offset),0,0]);
  return new Blob([...parts,...directory,end], {type:'application/zip'});
}

// The offset of an IANA zone in minutes, from the browser's own database.
function zoneOffset(format, minute) {
  const p = Object.fromEntries(format.formatToParts(minute * 60000).map(x => [x.type, x.value]));
  return Math.floor(Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second) / 60000) - minute;
}

// Minutes on the local clock. While a clock change repeats an hour, stay at its
// last minute, like localMinute in common/compat/source_pool.go.
function zoneClock(format) {
  return minute => {
    const offset = zoneOffset(format, minute);
    let before = minute - 1440, after = minute;
    const old = zoneOffset(format, before);
    if (old <= offset) return minute + offset;
    while (after - before > 1) {
      const middle = Math.floor((before + after) / 2);
      if (zoneOffset(format, middle) === old) before = middle; else after = middle;
    }
    return Math.max(minute + offset, before + old);
  };
}

// Use the same Unix-minute slots as common/compat/source_pool.go.
function generatePool(seed, data, now = Date.now()) {
  const split = value => value.split(/[\s,，、]+/u).filter(Boolean);
  const pool = {};
  for (const family of ['ipv4', 'ipv6']) {
    const list = split(data[family]);
    if (!list.length) continue;
    const seen = new Set();
    const name = family === 'ipv4' ? 'IPv4' : 'IPv6';
    for (const [i, ip] of list.entries()) {
      let key;
      if (family === 'ipv4') {
        const octets = ip.split('.');
        if (octets.length === 4 && octets.every(x => /^(0|[1-9]\d{0,2})$/.test(x) && Number(x) < 256)
            && ip !== '0.0.0.0' && ip !== '255.255.255.255' && !ip.startsWith('169.254.')
            && (+octets[0] < 224 || +octets[0] > 239)) key = ip;
      } else if (/^[a-f\d:]+$/i.test(ip)) {
        // URL parsing canonicalizes IPv6 without making a network request.
        try { key = new URL('http://[' + ip + ']/').hostname.slice(1, -1); } catch {}
        if (key === '::' || /^(::ffff:|fe[89ab]|ff)/.test(key)) key = null;
      }
      const prefix = name + ' 第 ' + (i + 1) + ' 项';
      ensure(key, prefix + '不能用。请填单个本机地址，不带掩码或端口。');
      ensure(!seen.has(key), prefix + '重复了。');
      seen.add(key);
    }
    pool[family] = list;
  }
  ensure(pool.ipv4 || pool.ipv6, '请填入至少一个本机 IP。');
  const minute = Math.floor(now / 60000);
  let slotAt, nextSlot, suffix = ' UTC', wall = m => m;
  if (data.schedule === 'interval') {
    const interval = pool.intervalMinutes = integer(data.minutes, '轮换间隔', 1, 2147483647);
    slotAt = m => Math.floor(m / interval);
    nextSlot = m => (slotAt(m) + 1) * interval;
  } else {
    ensure(data.schedule === 'daily', '请选择轮换方式。');
    const clock = s => Number(s.slice(0, 2)) * 60 + Number(s.slice(3));
    const daily = split(data.times).sort();
    ensure(daily.length && daily.every(s => /^([01]\d|2[0-3]):[0-5]\d$/.test(s)),
      '请按 24 小时制填写时间，例如 08:00、23:30。');
    ensure(new Set(daily).size === daily.length, '每天的轮换时间不能重复。');
    const zone = data.zone.trim();
    pool.dailyAt = daily;
    if (/^[+-]/.test(zone)) {
      ensure(/^[+-]\d\d:[0-5]\d$/.test(zone) && clock(zone.slice(1)) <= 840,
        '固定时差请写成 +08:00 或 -05:00，最多相差 14 小时。');
      const offset = (zone[0] === '-' ? -1 : 1) * clock(zone.slice(1));
      pool.utcOffset = zone;
      wall = m => m + offset;
      if (offset) suffix += zone;
    } else {
      let format;
      try {
        format = new Intl.DateTimeFormat('en-US', {timeZone:zone, calendar:'gregory', numberingSystem:'latn', hourCycle:'h23',
          year:'numeric', month:'2-digit', day:'2-digit', hour:'2-digit', minute:'2-digit', second:'2-digit'});
      } catch {}
      // Browsers ignore letter case, but time zone files on the server do not.
      // Use the browser's spelling, even if that is another name of the zone.
      const exact = format?.resolvedOptions().timeZone;
      const known = name => name?.toUpperCase() === 'UTC' || name?.includes('/');
      ensure(known(zone) && known(exact),
        '请填时区名，例如 America/New_York、Asia/Shanghai 或 UTC。');
      pool.timeZone = exact;
      wall = zoneClock(format);
      if (exact !== 'UTC') suffix = '（' + exact + ' 时间）';
    }
    const times = daily.map(clock);
    slotAt = m => {
      const local = wall(m), day = Math.floor(local / 1440);
      return day * daily.length + times.filter(t => t <= local - day * 1440).length - 1;
    };
    // Search the slots themselves, so that a clock change cannot confuse this.
    nextSlot = m => {
      let before = m, after = m + 3 * 1440;
      const now = slotAt(m);
      while (after - before > 1) {
        const middle = Math.floor((before + after) / 2);
        if (slotAt(middle) > now) after = middle; else before = middle;
      }
      return after;
    };
  }
  const outbounds = JSON.parse(JSON.stringify(seed.outbounds));
  const entry = outbounds.find(o => o.tag === data.tag);
  ensure(entry?.protocol === 'freedom' && !('sendThrough' in entry) && !('sendThroughPool' in entry),
    '请选择没有固定源地址的直连出口。');
  entry.sendThroughPool = pool;
  const schedule = [];
  for (const family of ['ipv4', 'ipv6']) {
    const list = pool[family];
    if (!list) continue;
    const at = m => list[((slotAt(m) % list.length) + list.length) % list.length];
    let next = nextSlot(minute);
    // Skipped times can go all the way round a short list.
    while (list.length > 1 && at(next) === at(minute)) next = nextSlot(next);
    const time = new Date(wall(next) * 60000).toISOString().slice(0, 16).replace('T', ' ');
    schedule.push({family, current:at(minute), next:list.length > 1 ? at(next) : null,
      at:list.length > 1 ? time + suffix : null});
  }
  return {outbounds, entry, schedule};
}

function installPool(seed, save) {
  const byId = id => document.getElementById(id);
  const form = byId('pool-builder'), download = byId('pool-save');
  const status = byId('pool-status'), output = byId('pool-output');
  let file;
  // Suggest the visitor's own zone. It stays in this page.
  const local = Intl.DateTimeFormat().resolvedOptions().timeZone;
  if (local?.includes('/')) form.elements.zone.defaultValue = local;
  function update() {
    const data = Object.fromEntries(new FormData(form));
    const daily = data.schedule === 'daily';
    byId('pool-minutes').hidden = daily;
    byId('pool-times').hidden = byId('pool-zone').hidden = !daily;
    try {
      const result = generatePool(seed, data);
      const lines = result.schedule.map(({family, current, next, at}) => {
        const name = family === 'ipv4' ? 'IPv4' : 'IPv6';
        return name + (next ? ' 现在用 ' + current + '，' + at + ' 换成 ' + next : ' 固定用 ' + current);
      });
      status.textContent = lines.join('\n');
      output.textContent = JSON.stringify(result.entry, null, 2);
      file = JSON.stringify(result.outbounds, null, 2) + '\n';
    } catch (err) {
      status.textContent = err.message;
      output.textContent = '';
      file = null;
    }
    download.disabled = byId('pool-preview').hidden = !file;
  }
  form.addEventListener('submit', event => event.preventDefault());
  form.addEventListener('input', update);
  form.addEventListener('reset', () => setTimeout(update, 0));
  download.onclick = () => {
    update();
    if (file) save('custom_outbound.json', new Blob([file], {type:'application/json'}));
  };
  update();
  // Recompute from the current clock after a tab has slept.
  const tick = () => {
    setTimeout(() => { if (!document.hidden) update(); tick(); }, 60025 - Date.now() % 60000);
  };
  tick();
  document.addEventListener('visibilitychange', () => { if (!document.hidden) update(); });
}

function installGenerator() {
  const byId = id => document.getElementById(id);
  const form = byId('builder'), seed = JSON.parse(byId('seed').textContent);
  let files;
  const preview = () => { byId('output').textContent = files?.[byId('filename').value] ?? ''; };
  const update = () => {
    const data = Object.fromEntries(new FormData(form));
    byId('warp-row').hidden = !data.warp;
    byId('path-row').hidden = data.mode !== 'xhttp';
    form.elements.routeOnly.disabled = data.sniff === 'off';
    data.routeOnly = form.elements.routeOnly.checked;
    try {
      files = generate(seed, data);
      const menu = byId('filename');
      if (!menu.options.length) for (const name of Object.keys(files)) menu.add(new Option(name, name));
      byId('feedback').textContent = 'ZIP 内含 4 份配置和 1 份清单。请核对面板设置和新端口。';
    } catch (err) {
      files = null;
      byId('feedback').textContent = err.message;
    }
    byId('zip').disabled = byId('preview').hidden = !files;
    preview();
  };
  const save = (name, blob) => {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 10000);
  };
  form.addEventListener('submit', event => event.preventDefault());
  form.addEventListener('input', update);
  form.addEventListener('reset', () => setTimeout(update, 0));
  byId('filename').addEventListener('change', preview);
  byId('zip').onclick = () => { if (files) save('xrayq-pilot.zip', makeZip(files)); };
  byId('download').onclick = () => {
    const name = byId('filename').value;
    if (files) save(name, new Blob([files[name]], {type:'text/plain;charset=utf-8'}));
  };
  update();
  installPool(seed, save);
}

if (typeof module !== 'undefined') module.exports = {generate, makeZip, generatePool};
else installGenerator();
