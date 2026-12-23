'use strict';
const {readFileSync,writeFileSync} = require('node:fs');
const assert = require('node:assert/strict');
const {generate, makeZip} = require('./generator.js');
const page = readFileSync(process.argv[2] + '/generator.html','utf8');
const seed = JSON.parse(page.match(/<script type="application\/json" id="seed">(.*?)<\/script>/s)[1]);
const sniffDefault = page.match(/<select name="sniff">\s*<option value="([^"]+)" selected>/)?.[1];
assert.equal(sniffDefault, 'all');
assert.match(page, /name="routeOnly" checked>/);
assert.match(seed.template, /RouteOnly: true/);
assert.match(seed.template, /DestOverride: \[http, tls, quic\]/);
const expectedSniff = {web:['http','tls'], tls:['tls'], all:['http','tls','quic'], off:[]};
const f = {api:'https://node.invalid/', id:'108', port:'24443', mode:'vision', path:'/transport', sniff:sniffDefault,
  strategy:'AsIs', routeOnly:false, out:'IPv4_out', dns:'default', geo:'', geoOut:'IPv6v4_out',
  pull:'0', push:'0', speed:'0', device:'0', warp:false, domains:''};
let n = 0;
for (const mode of ['vision','tcp','xhttp']) for (const sniff of ['all','tls','web','off'])
  for (const dns of ['default','system','cloudflare','google']) for (const out of ['IPv4_out','IPv6_out','IPv6v4_out']) {
    const files = generate(seed,{...f,mode,sniff,dns,out});
    const yaml = files['config.yml'];
    assert.match(yaml,/ApiKey: "CHANGE_ME"/);
    assert.match(yaml,/RequireREALITY: true/);
    assert.match(yaml, /RealityFallbackSpeedLimit: 100/);
    assert.doesNotMatch(yaml, /GeoUpdate|geo_schedule|GeoIPURL|GeoSiteURL/);
    assert.match(yaml,/RouteOnly: false/);
    assert.match(yaml,/DisableLocalREALITYConfig: true/);
    assert.equal(yaml.includes('DisableSniffing: true'),sniff === 'off');
    assert.deepEqual(JSON.parse(yaml.match(/DestOverride: (\[[^\]]*\])/)[1]),expectedSniff[sniff]);
    assert.equal(yaml.includes('DnsConfigPath: ""'),dns === 'default');
    assert(!yaml.includes('/etc/XrayQ/'));
    assert.equal(JSON.parse(files['route.json']).rules.at(-1).outboundTag,out);
    assert.deepEqual(JSON.parse(files['custom_outbound.json']),seed.outbounds);
    assert(files['README.txt'].includes('24443'));
    n++;
  }
const extra = {...f, routeOnly:true, mode:'xhttp', encryption:true, sniff:'tls', strategy:'IPOnDemand', dns:'system', warp:true, domains:'www.example.org', geo:'geosite:cn', pull:'120',push:'30'};
const b = generate(seed,extra);
assert.match(b['config.yml'],/RouteOnly: true/);
assert.deepEqual(JSON.parse(b['route.json']).rules.map(x => x.outboundTag),['block','block','WARP_out','IPv6v4_out','IPv4_out']);
assert.match(b['config.yml'],/DestOverride: \["tls"\]/);
assert.match(b['config.yml'],/PullInterval: 120/);
assert.match(b['README.txt'],/XHTTP.*\/transport.*VLESS Encryption/);
for (const invalid of [{api:'https://key@node.invalid'}, {api:'http://node.invalid'}, {api:'https://example.org?key=abc'},
  {id:'0'}, {id:'3\nNodeID: 1'}, {port:'443'}, {port:'65536'}, {pull:'999999'}, {push:'-1'},
  {mode:'plaintext'}, {path:'/\nx'}, {geo:'geosite:'}, {geo:'cn,a'}, {out:'bogus'}, {domains:'*.org'}, {domains:'localhost'},
  {domains:'127.0.0.1'}, {domains:'example.local'}, {domains:'bad.invalid'}, {domains:''}]) {
  assert.throws(() => generate(seed,{...extra,...invalid}));
}
assert.deepEqual(generate(seed,f)['route.json'],JSON.stringify(seed.route,null,2)+'\n');
async function testZip() {
  const archives = [generate(seed,f), b, generate(seed,{...f, mode:'tcp',sniff:'off',out:'IPv6v4_out',strategy:'IPIfNonMatch',dns:'google'})];
  for (const [i, files] of archives.entries()) {
    const bytes = new Uint8Array(await makeZip(files).arrayBuffer());
    assert.equal(bytes[0],80);
    assert.equal(bytes[1],75);
    if (process.argv[3]) writeFileSync(process.argv[3] + '/trial' + i + '.zip', bytes);
  }
  console.log(n + ' combinations, scoped WARP, validation and export passed');
}
testZip().catch(error => { console.error(error); process.exitCode = 1; });

const {generatePool} = require('./generator.js');
const sample = {tag:'IPv6v4_out', ipv4:'192.0.2.1,192.0.2.2',
  ipv6:Array.from({length:10}, (_, i) => '2001:db8::' + (i + 1)).join('\n'),
  schedule:'interval', minutes:'30'};
const beforePool = JSON.stringify(seed);
const beforeEpoch = generatePool(seed, sample, -1).schedule[1];
assert.equal(beforeEpoch.current, '2001:db8::10');
assert.equal(beforeEpoch.at, '1970-01-01 00:00 UTC');
for (let i = 0; i <= 10; i++) {
  const result = generatePool(seed, sample, i * 1800000);
  assert.equal(result.schedule[0].current, '192.0.2.' + (i % 2 + 1));
  assert.equal(result.schedule[1].current, '2001:db8::' + (i % 10 + 1));
  assert.equal(result.schedule[1].next, '2001:db8::' + ((i+1) % 10 + 1));
  assert.deepEqual(result.entry.settings.finalRules, seed.outbounds.find(o => o.tag === sample.tag).settings.finalRules);
}
const daily = {...sample, schedule:'daily', times:'23:30, 08:00', zone:'+08:00', ipv4:'192.0.2.1'};
const start = generatePool(seed, daily, 0);
assert.deepEqual(start.entry.sendThroughPool.dailyAt, ['08:00','23:30']);
assert.equal(start.schedule[0].next, null);
assert.equal(start.schedule[1].at, '1970-01-01 23:30 UTC+08:00');
assert.equal(generatePool(seed, daily, 16*3600000).schedule[1].at, '1970-01-02 08:00 UTC+08:00');
assert.equal(generatePool(seed, {...daily,zone:'-05:00'}, 0).schedule[1].current, '2001:db8::9');
for (const invalid of [{ipv6:'',ipv4:''},{ipv6:'::1 0::1'}, {ipv6:'fe80::1'}, {ipv6:'::ffff:c000:201'},
  {ipv6:'2001:db8::/64'}, {ipv4:'192.0.2.256'}, {ipv4:'192.00.2.1'}, {ipv4:'224.1.1.1'},
  {tag:'block'}, {minutes:'0'}, {minutes:'2147483648'}, {...daily,times:'25:00'}, {...daily,times:'07:00 07:00'}, {...daily,zone:'+14:01'},
  {...daily,zone:''}, {...daily,zone:'EST'}, {...daily,zone:'America/Nowhere'}, {...daily,zone:'Local'}]) {
  assert.throws(() => generatePool(seed, {...sample,...invalid}));
}
// The same clock changes as TestXboardSourceTimeZone in the program.
const five = Array.from({length:5}, (_, i) => '2001:db8::' + (i + 1)).join('\n');
for (const [times, zone, from, to, want] of [
  ['00:30 08:00 16:00', 'America/New_York', '2027-03-13T12:00-05:00', '2027-03-15T00:00-04:00',
    ['2027-03-13 16:00', '2027-03-14 00:30', '2027-03-14 08:00', '2027-03-14 16:00']],
  ['00:30 08:00 16:00', 'america/new_york', '2027-11-07T00:00-04:00', '2027-11-08T01:00-05:00',
    ['2027-11-07 00:30', '2027-11-07 08:00', '2027-11-07 16:00', '2027-11-08 00:30']],
  ['02:10 02:40 03:05', 'America/New_York', '2027-03-14T00:00-05:00', '2027-03-15T02:20-04:00',
    ['2027-03-14 03:00', '2027-03-14 03:05', '2027-03-15 02:10']],
  ['01:00 01:30 02:00', 'America/New_York', '2027-11-07T00:00-04:00', '2027-11-08T01:10-05:00',
    ['2027-11-07 01:00', '2027-11-07 01:30', '2027-11-07 02:00', '2027-11-08 01:00']],
  ['00:00 23:30', 'America/Havana', '2027-11-06T23:00-04:00', '2027-11-08T00:10-05:00',
    ['2027-11-06 23:30', '2027-11-07 00:00', '2027-11-07 23:30', '2027-11-08 00:00']],
]) {
  const form = {...daily, ipv4:'', ipv6:five, times, zone}, got = [];
  let last = generatePool(seed, form, Date.parse(from)).schedule[0];
  for (let at = Date.parse(from); at < Date.parse(to); at += 300000) {
    const now = generatePool(seed, form, at).schedule[0];
    if (now.current === last.current) continue;
    assert.equal(now.current, last.next, zone + ' at ' + new Date(at).toISOString());
    got.push(last.at.slice(0, 16));
    last = now;
  }
  assert.deepEqual(got, want);
}
const zoned = generatePool(seed, {...daily, zone:'america/new_york'}, 0).entry.sendThroughPool;
assert.equal(zoned.timeZone, 'America/New_York');
assert(!('utcOffset' in zoned));
for (const zone of ['ASIA/KOLKATA', 'us/eastern', 'ETC/UTC']) {
  const name = generatePool(seed, {...daily, zone}, 0).entry.sendThroughPool.timeZone;
  assert(name === 'UTC' || /^[A-Z][a-z]+\/[A-Z][a-z]+/.test(name), name);
}
// Two skipped times go round a list of two. Announce the next real change.
const round = generatePool(seed, {...daily, ipv4:'', ipv6:'2001:db8::1 2001:db8::2', times:'02:10 02:40 12:00', zone:'America/New_York'},
  Date.parse('2027-03-14T01:00-05:00')).schedule[0];
assert.notEqual(round.current, round.next);
assert.equal(round.at.slice(0, 16), '2027-03-14 12:00');
assert.equal(JSON.stringify(seed), beforePool);
console.log('Source address pools, daily schedules and validation passed');
