// Works out the visitor's operating system and CPU architecture.
// Pure function: everything it needs is passed in, so detect.test.js can run it in Node.
//
// `hints` is the result of navigator.userAgentData.getHighEntropyValues() (Chromium only).
// `gpu` is the unmasked WebGL renderer, the only way to tell Apple silicon from Intel
// when the browser gives no hints: every Mac reports "Intel Mac OS X" in its user agent.
//
// Returns { os, arch, sure }. `sure` is false when the architecture is an assumption.
function detectPlatform({ ua = '', platform = '', touchPoints = 0, hints = null, gpu = '' }) {
  const hintOs = (hints && hints.platform) || '';
  const hintArm = hints && hints.architecture === 'arm';
  const hintX64 = hints && hints.architecture === 'x86' && hints.bitness !== '32';

  if (/Android/i.test(ua) || hintOs === 'Android') return { os: 'android', arch: 'universal', sure: true };

  // iPadOS introduces itself as a Mac, but no Mac has a touchscreen.
  const macLike = /Mac/i.test(platform) || /Macintosh/i.test(ua);
  if (/iPhone|iPad|iPod/i.test(ua) || (macLike && touchPoints > 1)) {
    return { os: null, arch: null, sure: true }; // there is no Terbax for iPhone and iPad
  }

  if (/Windows/i.test(ua) || hintOs === 'Windows') {
    if (hintArm || /ARM64/i.test(ua)) return { os: 'windows', arch: 'arm64', sure: true };
    return { os: 'windows', arch: 'x64', sure: Boolean(hintX64) };
  }

  if (macLike || hintOs === 'macOS') {
    if (hintArm || /Apple M\d/i.test(gpu)) return { os: 'macos', arch: 'arm64', sure: true };
    if (hintX64 || /Intel|AMD|Radeon|NVIDIA/i.test(gpu)) return { os: 'macos', arch: 'x64', sure: true };
    return { os: 'macos', arch: 'arm64', sure: false };
  }

  if (/Linux|X11|CrOS/i.test(ua) || /Linux/i.test(platform) || hintOs === 'Linux') {
    const debian = /Ubuntu|Debian|CrOS/i.test(ua);
    if (hintArm || /aarch64|arm64|armv8/i.test(ua + platform)) return { os: 'linux', arch: 'arm64', sure: true, debian };
    return { os: 'linux', arch: 'x64', sure: Boolean(hintX64) || /x86_64|amd64/i.test(ua + platform), debian };
  }

  return { os: null, arch: null, sure: false };
}

if (typeof module !== 'undefined') module.exports = { detectPlatform };
