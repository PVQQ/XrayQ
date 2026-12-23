'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const html = fs.readFileSync(__dirname+'/index.html','utf8');
const variants = vm.runInNewContext(html.match(/<script id="converter">([\s\S]*?)<\/script>/)[1]+'\nvariants', {URLSearchParams});
const lines = Buffer.from(fs.readFileSync(__dirname+'/demo.txt','utf8').trim(),'base64').toString().trim().split(/\r?\n/);
assert.equal(lines.length,3);
for (const line of lines) {
  const rows = variants(line);
  const endpoint = Buffer.from(line.split('?')[0].slice(8),'base64').toString();
  assert.ok(endpoint.endsWith('@vision.example.invalid:443'));
  rows.forEach(({uri},i) => {
    const split = url => url.split('?');
    const params = url => [...new URLSearchParams(split(url)[1])].sort();
    assert.equal(split(uri)[0],split(lines[i])[0]);
    assert.deepEqual(params(uri),params(lines[i]));
    assert.equal(new URLSearchParams(split(uri)[1]).get('fp'),[null,'chrome','safari'][i]);
  });
}
const std = 'vless://id@example.invalid:443?security=reality&flow=xtls-rprx-vision&sni=x&pbk=y&sid=00&custom=%2B&fp=ios&fp=qq#test';
for (const {uri} of variants(std)) {
  assert.ok(uri.includes('&sid=00&custom=%2B'));
  assert.doesNotMatch(uri,/ios|qq|test/);
}
for(const bad of ['https://example.invalid',std+'\n'+std,std.replace('vision','direct'),std.replace('fp=ios','type=xhttp'),std.replace('fp=ios','allowInsecure=1')]) assert.throws(()=>variants(bad));
console.log('PASS: three Shadowrocket variants, encoding, input isolation');
