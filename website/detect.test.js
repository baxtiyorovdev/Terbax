// Run with: node --test website/detect.test.js
const test = require('node:test');
const assert = require('node:assert/strict');
const { detectPlatform } = require('./detect.js');

const MAC = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko)';
const WIN = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/140.0.0.0';
const LINUX = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/140.0.0.0';

const cases = [
  ['Windows x64, Chromium', { ua: WIN, hints: { platform: 'Windows', architecture: 'x86', bitness: '64' } }, 'windows', 'x64', true],
  ['Windows on ARM hides behind an x64 user agent', { ua: WIN, hints: { platform: 'Windows', architecture: 'arm', bitness: '64' } }, 'windows', 'arm64', true],
  ['Windows, Firefox gives no hints', { ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0' }, 'windows', 'x64', false],
  ['Apple silicon, Chromium', { ua: MAC, platform: 'MacIntel', hints: { platform: 'macOS', architecture: 'arm', bitness: '64' } }, 'macos', 'arm64', true],
  ['Intel Mac, Chromium', { ua: MAC, platform: 'MacIntel', hints: { platform: 'macOS', architecture: 'x86', bitness: '64' } }, 'macos', 'x64', true],
  ['Apple silicon by GPU', { ua: MAC, platform: 'MacIntel', gpu: 'Apple M2 Pro' }, 'macos', 'arm64', true],
  ['Intel Mac by GPU', { ua: MAC, platform: 'MacIntel', gpu: 'Intel(R) Iris(TM) Plus Graphics' }, 'macos', 'x64', true],
  ['Safari masks the GPU', { ua: MAC, platform: 'MacIntel', gpu: 'Apple GPU' }, 'macos', 'arm64', false],
  ['iPhone', { ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)', platform: 'iPhone', touchPoints: 5 }, 'ios', 'arm64', true],
  ['iPad pretends to be a Mac', { ua: MAC, platform: 'MacIntel', touchPoints: 5 }, 'ios', 'arm64', true],
  ['Android is not desktop Linux', { ua: 'Mozilla/5.0 (Linux; Android 15; Pixel 9)', platform: 'Linux aarch64', touchPoints: 5 }, 'android', 'universal', true],
  ['Linux x64', { ua: LINUX, platform: 'Linux x86_64' }, 'linux', 'x64', true],
  ['Linux ARM64', { ua: 'Mozilla/5.0 (X11; Linux aarch64; rv:140.0) Gecko/20100101 Firefox/140.0' }, 'linux', 'arm64', true],
  ['Unknown system', { ua: 'SomeBot/1.0' }, null, null, false],
];

for (const [name, input, os, arch, sure] of cases) {
  test(name, () => {
    const got = detectPlatform(input);
    assert.deepEqual([got.os, got.arch, got.sure], [os, arch, sure]);
  });
}

test('Ubuntu prefers the .deb package', () => {
  assert.equal(detectPlatform({ ua: 'Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:140.0)' }).debian, true);
});
