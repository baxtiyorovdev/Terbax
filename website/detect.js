// Works out the visitor's operating system and CPU architecture.
// Pure function: everything it needs is passed in, so detect.test.js can run it in Node.
//
// `hints` is the result of navigator.userAgentData.getHighEntropyValues() (Chromium only).
//
// Returns { os, arch, sure }. `sure` is false when the architecture is an assumption.
function detectPlatform({ ua = '', platform = '', hints = null }) {
  const hintOs = (hints && hints.platform) || '';
  const hintArm = hints && hints.architecture === 'arm';
  const hintX64 = hints && hints.architecture === 'x86' && hints.bitness !== '32';

  if (/Android/i.test(ua) || hintOs === 'Android') return { os: 'android', arch: 'universal', sure: true };

  // There is no Terbax for Apple devices.
  if (/iPhone|iPad|iPod|Macintosh/i.test(ua) || /Mac/i.test(platform) || hintOs === 'macOS') {
    return { os: null, arch: null, sure: true };
  }

  if (/Windows/i.test(ua) || hintOs === 'Windows') {
    if (hintArm || /ARM64/i.test(ua)) return { os: 'windows', arch: 'arm64', sure: true };
    return { os: 'windows', arch: 'x64', sure: Boolean(hintX64) };
  }

  if (/Linux|X11|CrOS/i.test(ua) || /Linux/i.test(platform) || hintOs === 'Linux') {
    const debian = /Ubuntu|Debian|CrOS/i.test(ua);
    if (hintArm || /aarch64|arm64|armv8/i.test(ua + platform)) return { os: 'linux', arch: 'arm64', sure: true, debian };
    return { os: 'linux', arch: 'x64', sure: Boolean(hintX64) || /x86_64|amd64/i.test(ua + platform), debian };
  }

  return { os: null, arch: null, sure: false };
}

if (typeof module !== 'undefined') module.exports = { detectPlatform };
