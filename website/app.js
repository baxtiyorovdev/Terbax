{
  const REPO = 'baxtiyorovdev/Terbax';
  const OS_NAMES = { windows: 'Windows', macos: 'macOS', linux: 'Linux', android: 'Android', ios: 'iOS' };

  // Release files by the end of their name. The first entry for an OS and architecture is the default.
  const FILES = [
    ['windows', 'x64', 'msi', 'windows-x64.msi'], ['windows', 'arm64', 'msi', 'windows-arm64.msi'],
    ['windows', 'x64', 'zip', 'windows-x64.zip'], ['windows', 'arm64', 'zip', 'windows-arm64.zip'],
    ['macos', 'arm64', 'dmg', 'macos-arm64.dmg'], ['macos', 'x64', 'dmg', 'macos-x64.dmg'],
    ['macos', 'arm64', 'macgz', 'macos-arm64.tar.gz'], ['macos', 'x64', 'macgz', 'macos-x64.tar.gz'],
    ['linux', 'x64', 'appimage', 'linux-x64.AppImage'], ['linux', 'arm64', 'appimage', 'linux-arm64.AppImage'],
    ['linux', 'x64', 'deb', 'linux-amd64.deb'], ['linux', 'arm64', 'deb', 'linux-arm64.deb'],
    ['linux', 'x64', 'targz', 'linux-x64.tar.gz'], ['linux', 'arm64', 'targz', 'linux-arm64.tar.gz'],
    ['android', 'universal', 'apk', 'android.apk'], ['ios', 'arm64', 'ipa', 'ios-unsigned.ipa'],
  ].map(([os, arch, kind, suffix]) => ({ os, arch, kind, suffix }));

  // Used until GitHub answers, and when it does not (offline, or its hourly limit is reached).
  const FALLBACK = {
    tag: 'v0.1.0-build.14', date: null,
    sizes: {
      'windows-x64.msi': 14966784, 'windows-arm64.msi': 13746176, 'windows-x64.zip': 19162170, 'windows-arm64.zip': 17736658,
      'macos-arm64.dmg': 17675147, 'macos-x64.dmg': 19503062, 'macos-arm64.tar.gz': 16284167, 'macos-x64.tar.gz': 17920933,
      'linux-x64.AppImage': 20048376, 'linux-arm64.AppImage': 19163656, 'linux-amd64.deb': 15918158, 'linux-arm64.deb': 15193770,
      'linux-x64.tar.gz': 21289497, 'linux-arm64.tar.gz': 20238195, 'android.apk': 81776553, 'ios-unsigned.ipa': 14095747,
    },
  };

  const $ = (s) => document.querySelector(s);
  const el = (tag, props = {}, ...kids) => {
    const node = Object.assign(document.createElement(tag), props);
    node.append(...kids);
    return node;
  };
  const store = {
    get(k) { try { return localStorage.getItem(k); } catch { return null; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch { /* private mode */ } },
  };

  const releaseUrl = (tag, name) => `https://github.com/${REPO}/releases/download/${encodeURIComponent(tag)}/${encodeURIComponent(name)}`;

  function fromFallback() {
    const files = FILES.map((f) => {
      const name = `terbax-${FALLBACK.tag}-${f.suffix}`;
      return { ...f, name, url: releaseUrl(FALLBACK.tag, name), size: FALLBACK.sizes[f.suffix], sha: '' };
    });
    return { tag: FALLBACK.tag, date: null, files };
  }

  function fromApi(json) {
    const files = FILES.flatMap((f) => {
      const a = json.assets.find((x) => x.name.endsWith(`-${f.suffix}`));
      if (!a) return [];
      return [{ ...f, name: a.name, url: releaseUrl(json.tag_name, a.name), size: a.size, sha: (a.digest || '').replace(/^sha256:/, '') }];
    });
    return { tag: json.tag_name, date: json.published_at, files };
  }

  const texts = {}; // English text as written in index.html
  document.querySelectorAll('[data-i18n]').forEach((n) => { texts[n.dataset.i18n] = n.innerHTML; });
  document.querySelectorAll('[data-i18n-alt]').forEach((n) => { texts[n.dataset.i18nAlt] = n.alt; });
  texts.title = document.title;

  const asked = new URLSearchParams(location.search).get('lang') || store.get('lang') || (navigator.languages || [navigator.language])[0] || 'en';
  let lang = /^(ru|uk|be|kk|ky|uz|tg)/i.test(asked) ? 'ru' : 'en';
  let release = fromFallback();
  let me = { os: null, arch: null, sure: false };
  let tab = 'windows';
  let picked = false;

  const t = () => UI[lang];
  const mb = (bytes) => `${new Intl.NumberFormat(lang, { maximumFractionDigits: 1, minimumFractionDigits: 1 }).format(bytes / 1048576)} ${t().mb}`;
  const archName = (f) => t().arch[`${f.os}-${f.arch}`] || t().arch[f.arch];
  const ext = (f) => ({ msi: '.msi', zip: '.zip', dmg: '.dmg', targz: '.tar.gz', macgz: '.tar.gz', deb: '.deb', appimage: '.AppImage', apk: '.apk', ipa: '.ipa' })[f.kind];

  function best(os, arch) {
    const fits = release.files.filter((f) => f.os === os && f.arch === arch);
    return (os === 'linux' && me.debian && fits.find((f) => f.kind === 'deb')) || fits[0];
  }

  function renderText() {
    document.documentElement.lang = lang;
    const src = lang === 'ru' ? RU : texts;
    document.title = src.title;
    document.querySelectorAll('[data-i18n]').forEach((n) => { n.innerHTML = src[n.dataset.i18n]; });
    document.querySelectorAll('[data-i18n-alt]').forEach((n) => { n.alt = src[n.dataset.i18nAlt]; });
    document.querySelectorAll('[data-lang]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.lang === lang)));
    document.querySelectorAll('[data-asset]').forEach((a) => { a.href = releaseUrl(release.tag, a.dataset.asset); });
    $('#notes').href = `https://github.com/${REPO}/releases/tag/${encodeURIComponent(release.tag)}`;
    const date = release.date && new Intl.DateTimeFormat(lang, { dateStyle: 'long' }).format(new Date(release.date));
    $('#version').textContent = t().version(release.tag.replace(/^v/, ''), date);
  }

  function renderHero() {
    const file = me.os && best(me.os, me.arch);
    const main = $('#get');
    const alt = $('#alt');
    alt.hidden = true;
    if (!file) {
      main.href = '#download';
      $('#get-label').textContent = t().pick;
      $('#get-meta').textContent = '';
      $('#detected').textContent = t().unknown;
      return;
    }
    // An unsigned .ipa cannot be opened on the phone, so send iOS visitors to the instructions first.
    main.href = me.os === 'ios' ? '#download' : file.url;
    $('#get-label').textContent = me.os === 'ios' ? t().iosGet : t().get(OS_NAMES[me.os]);
    $('#get-meta').textContent = `${ext(file)}, ${mb(file.size)}`;
    const system = me.os === 'android' || me.os === 'ios' ? OS_NAMES[me.os] : `${OS_NAMES[me.os]}, ${archName(file)}`;
    $('#detected').textContent = me.os === 'macos' && !me.sure ? t().macGuess : t().detected(system);
    const other = best(me.os, me.arch === 'x64' ? 'arm64' : 'x64');
    if (other && other !== file && !me.sure) {
      alt.hidden = false;
      alt.href = other.url;
      alt.textContent = t().switchTo[`${other.os}-${other.arch}`];
    }
  }

  async function copy(button, value, label) {
    try { await navigator.clipboard.writeText(value); } catch {
      const area = el('textarea', { value });
      document.body.append(area);
      area.select();
      document.execCommand('copy');
      area.remove();
      button.focus();
    }
    button.textContent = t().copied;
    setTimeout(() => { button.textContent = label; }, 1600);
  }

  function renderTab() {
    document.querySelectorAll('[role=tab]').forEach((b) => {
      const on = b.dataset.os === tab;
      b.setAttribute('aria-selected', String(on));
      b.tabIndex = on ? 0 : -1;
    });
    $('#panel').setAttribute('aria-labelledby', `tab-${tab}`);
    $('#req').textContent = t().req[tab];

    const mine = tab === me.os && best(me.os, me.arch);
    const files = release.files.filter((f) => f.os === tab).sort((a, b) => (b === mine) - (a === mine));
    $('#files').replaceChildren(...files.map((f) => {
      const row = el('li', { className: f === mine ? 'mine' : '' });
      const info = el('div', {}, el('strong', { textContent: `${ext(f)}, ${archName(f)}` }), el('span', { textContent: `${t().kind[f.kind]}, ${mb(f.size)}` }));
      if (f === mine) info.prepend(el('em', { textContent: t().rec }));
      const get = el('a', { className: 'btn', href: f.url, textContent: t().dl });
      get.setAttribute('aria-label', `${t().dl} ${f.name}`);
      const acts = el('div', { className: 'acts' }, get);
      if (f.sha) {
        const b = el('button', { type: 'button', className: 'quiet', textContent: t().sha });
        b.addEventListener('click', () => copy(b, f.sha, t().sha));
        acts.prepend(b);
      }
      row.append(info, acts);
      return row;
    }));

    const arch = tab === me.os ? me.arch : 'x64';
    const name = (kind) => (release.files.find((f) => f.os === tab && f.arch === arch && f.kind === kind) || {}).name || '';
    $('#steps').replaceChildren(...t().steps[tab].map((s) => {
      if (typeof s === 'string') return el('p', { textContent: s });
      const cmd = s.cmd.replace('DEB', name('deb')).replaceAll('APPIMAGE', name('appimage'));
      const b = el('button', { type: 'button', className: 'quiet', textContent: t().copy });
      b.addEventListener('click', () => copy(b, cmd, t().copy));
      return el('div', { className: 'cmd' }, el('pre', { tabIndex: 0 }, el('code', { textContent: cmd })), b);
    }));
  }

  const render = () => { renderText(); renderHero(); renderTab(); };

  document.querySelectorAll('[data-lang]').forEach((b) => b.addEventListener('click', () => {
    lang = b.dataset.lang;
    store.set('lang', lang);
    render();
  }));

  const tabs = [...document.querySelectorAll('[role=tab]')];
  const openTab = (os) => { tab = os; picked = true; renderTab(); };
  tabs.forEach((b, i) => {
    b.addEventListener('click', () => openTab(b.dataset.os));
    b.addEventListener('keydown', (e) => {
      const to = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
      if (to === undefined) return;
      e.preventDefault();
      const next = tabs[(to + tabs.length) % tabs.length];
      openTab(next.dataset.os);
      next.focus();
    });
  });

  function gpuName() {
    try {
      const gl = document.createElement('canvas').getContext('webgl');
      const info = gl && gl.getExtension('WEBGL_debug_renderer_info');
      return info ? String(gl.getParameter(info.UNMASKED_RENDERER_WEBGL)) : '';
    } catch { return ''; }
  }

  async function findPlatform() {
    const nav = navigator;
    const input = { ua: nav.userAgent, platform: nav.platform, touchPoints: nav.maxTouchPoints };
    const apply = (found) => {
      me = found;
      if (me.os && !picked) tab = me.os;
      render();
    };
    apply(detectPlatform(input));
    let hints = null;
    try { hints = await nav.userAgentData.getHighEntropyValues(['architecture', 'bitness']); } catch { /* not Chromium */ }
    const gpu = me.os === 'macos' && !(hints && hints.architecture) ? gpuName() : '';
    if (hints || gpu) apply(detectPlatform({ ...input, hints, gpu }));
  }

  async function findRelease() {
    const KEY = 'terbax-release';
    try {
      const saved = JSON.parse(sessionStorage.getItem(KEY));
      if (saved && Date.now() - saved.at < 600000) { release = saved.release; render(); return; }
    } catch { /* nothing cached */ }
    try {
      const res = await fetch(`https://api.github.com/repos/${REPO}/releases/latest`, { headers: { Accept: 'application/vnd.github+json' } });
      if (!res.ok) return;
      const fresh = fromApi(await res.json());
      if (!fresh.files.length) return;
      release = fresh;
      render();
      try { sessionStorage.setItem(KEY, JSON.stringify({ at: Date.now(), release })); } catch { /* private mode */ }
    } catch { /* the fallback links stay in place */ }
  }

  findPlatform();
  findRelease();
}
