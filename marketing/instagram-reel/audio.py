import numpy as np, wave, sys, os
SR = 48000
DUR = 36.5
N = int(SR * DUR)
rng = np.random.default_rng(7)
VO_DIR = sys.argv[1]

def t_(d): return np.arange(int(SR * d)) / SR
def mtof(m): return 440 * 2 ** ((m - 69) / 12)
def lp(x, fc):
    a = np.exp(-2 * np.pi * np.asarray(fc) / SR)
    y = np.empty_like(x); s = 0.0
    if np.ndim(a) == 0:
        a = np.full(len(x), a)
    for i in range(len(x)):
        s = (1 - a[i]) * x[i] + a[i] * s; y[i] = s
    return y
def lp_fast(x, fc):  # constant cutoff, vectorised via scipy-free IIR approximation (two passes of moving average)
    k = max(1, int(SR / fc / 2))
    ker = np.ones(k) / k
    return np.convolve(np.convolve(x, ker, 'same'), ker, 'same')
def hp_fast(x, fc): return x - lp_fast(x, fc)
def env(n, a=0.005, r=0.2, curve=4):
    t = np.arange(n) / SR
    e = np.minimum(1, t / max(a, 1e-4)) * np.exp(-curve * np.maximum(0, t - a) / max(r, 1e-4))
    return e
def add(buf, x, at, g=1.0):
    i = int(at * SR)
    if i >= len(buf): return
    x = x[: len(buf) - i]
    buf[i:i + len(x)] += x * g

music = np.zeros(N); sfx = np.zeros(N); vo = np.zeros(N)

# ---------------- SFX primitives ----------------
def ping(f1=1320, f2=1760):
    d = t_(0.6)
    a = np.sin(2*np.pi*f1*d) * env(len(d), .002, .12)
    b = np.sin(2*np.pi*f2*d) * env(len(d), .002, .18)
    out = np.zeros(len(d)); out += a * 0.5
    sh = int(0.09*SR); out[sh:] += b[:-sh] * 0.5
    return out
def buzz(d=0.35):
    x = t_(d); s = np.sign(np.sin(2*np.pi*160*x)) * 0.5 + np.sin(2*np.pi*80*x)
    am = (np.sin(2*np.pi*25*x) > 0).astype(float)
    return lp_fast(s * am, 900) * np.minimum(1, (d - x) * 20) * 0.4
def whoosh(d=0.5, up=True):
    x = t_(d); n = rng.standard_normal(len(x))
    sh = np.sin(np.pi * x / d) ** 2
    lo = lp_fast(n, 600 if up else 1500); hi = hp_fast(lp_fast(n, 5000), 1500)
    mix = (x / d) if up else (1 - x / d)
    return (lo * (1 - mix) + hi * mix * 1.6) * sh * 0.8
def pop(f0=700, f1=160, d=0.18):
    x = t_(d); f = f1 + (f0 - f1) * np.exp(-x * 40)
    ph = 2*np.pi*np.cumsum(f)/SR
    return np.sin(ph) * env(len(x), .001, .05) * 0.9
def click(f=3000, d=0.03):
    x = t_(d); n = rng.standard_normal(len(x))
    return hp_fast(n, f*0.5) * env(len(x), .0005, .006) * 0.8 + np.sin(2*np.pi*f*0.4*x)*env(len(x), .0005, .01)*0.3
def key():
    return click(rng.uniform(1800, 3200), 0.04) * rng.uniform(0.6, 1.0) + np.pad(pop(rng.uniform(260, 340), 120, 0.04), (0, 0)) * 0.25
def ding(m, d=0.9, g=1.0):
    x = t_(d); f = mtof(m)
    s = np.sin(2*np.pi*f*x) + 0.35*np.sin(2*np.pi*2*f*x)*np.exp(-x*6) + 0.12*np.sin(2*np.pi*3.01*f*x)*np.exp(-x*9)
    return s * env(len(x), .002, .25) * 0.4 * g
def chime(ms, gap=0.07, g=1.0):
    out = np.zeros(int(SR*(len(ms)*gap + 1.2)))
    for i, m in enumerate(ms):
        d = ding(m, 1.1, g); s = int(i*gap*SR); out[s:s+len(d)] += d
    return out
def error_buzz():
    x = t_(0.26)
    s = np.sign(np.sin(2*np.pi*98*x)) + np.sign(np.sin(2*np.pi*104*x)) + 0.6*np.sign(np.sin(2*np.pi*196*x))
    s = np.round(s * 4) / 4  # bitcrush
    g = env(len(x), .003, .12, 2)
    gl = hp_fast(rng.standard_normal(len(x)), 2000) * (rng.random(len(x)) > 0.97) * 1.5
    return (lp_fast(s, 3000) * 0.25 + gl * 0.3) * g
def impact(d=2.5, sub=48):
    x = t_(d)
    f = sub + 60 * np.exp(-x * 18)
    b = np.sin(2*np.pi*np.cumsum(f)/SR) * np.exp(-x * 2.2)
    n = lp_fast(rng.standard_normal(len(x)), 2500) * np.exp(-x * 9) * 0.7
    return np.tanh((b * 1.4 + n) * 1.3) * 0.8
def riser(d=1.0):
    x = t_(d); n = rng.standard_normal(len(x))
    p = x / d
    lo = lp_fast(n, 800); hi = hp_fast(n, 2500)
    tone = np.sin(2*np.pi*np.cumsum(200 + 1400 * p**2)/SR) * 0.15
    return (lo * (1 - p) + hi * p * 1.5) * p ** 2.2 * 0.7 + tone * p**2
def shimmer(d=2.2):
    out = np.zeros(int(SR*d)); x = t_(d)
    for m in [84, 88, 91, 96, 100]:
        out += np.sin(2*np.pi*mtof(m)*x + rng.uniform(0, 6)) * np.exp(-x * rng.uniform(1.5, 3)) * (0.5 + 0.5*np.sin(2*np.pi*rng.uniform(4, 9)*x))
    return out * np.minimum(1, x/0.02) * 0.08

# ---------------- place SFX ----------------
for a in [0.25, 0.75, 1.25]:
    add(sfx, ping(), a, 0.55); add(sfx, buzz(), a, 0.35)
add(sfx, whoosh(0.5, False), 2.35, 0.5)
add(sfx, pop(520, 140), 2.85, 0.7); add(sfx, whoosh(0.3), 2.75, 0.3)
add(sfx, hp_fast(rng.standard_normal(int(.08*SR)), 800) * env(int(.08*SR), .001, .02) , 3.6, 0.6)
add(sfx, pop(560, 150), 4.55, 0.7); add(sfx, whoosh(0.3), 4.45, 0.3)
for i in range(4): add(sfx, pop(1300, 900, .08), 4.8 + i*0.3, 0.25)
add(sfx, pop(480, 130), 6.0, 0.7); add(sfx, whoosh(0.3), 5.9, 0.3)
for i, a in enumerate([7.0, 7.25, 7.5]): add(sfx, pop(900 + 200*i, 300, .15), a, 0.5)
for i in range(7):
    add(sfx, error_buzz(), 9.6 + i*0.36, 0.55)
    add(sfx, pop(300, 60, .2), 9.6 + i*0.36, 0.5)
add(sfx, riser(0.9)[::-1] * 0 + riser(0.9), 12.25, 0.8)
add(sfx, impact(2.8, 42), 13.15, 1.0)
add(sfx, impact(2.4, 50), 14.6, 0.85); add(sfx, shimmer(2.6), 14.6, 1.0)
add(sfx, whoosh(0.55), 15.35, 0.45)
add(sfx, whoosh(0.6), 16.85, 0.5)
for i in range(6): add(sfx, click(2500, .03), 17.3 + i*0.06, 0.25)
add(sfx, click(1500, .05), 18.62, 0.8); add(sfx, pop(400, 200, .08), 18.62, 0.4)
for a, m in [(19.2, 84), (19.45, 88), (19.75, 91)]: add(sfx, ding(m, .6), a, 0.55)
add(sfx, chime([84, 88, 91, 96], .06), 19.95, 0.7)
for n in range(len('systemctl restart api')): add(sfx, key(), 20.35 + n*0.040, 0.35)
add(sfx, click(1200, .05), 21.25, 0.6)
add(sfx, ding(91, .5), 21.3, 0.35)
for n in range(len('curl -s localhost/health')): add(sfx, key(), 21.55 + n*0.035, 0.32)
add(sfx, click(1200, .05), 22.45, 0.6)
add(sfx, whoosh(0.4), 22.05, 0.45)
for i in range(10): add(sfx, click(4000, .015), 22.5 + i*0.095, 0.18)
add(sfx, chime([91, 96], .07), 23.45, 0.6)
add(sfx, pop(800, 400, .12), 22.95, 0.5)
add(sfx, whoosh(0.4, False), 23.55, 0.4)
add(sfx, whoosh(0.4), 23.95, 0.45)
for a in [25.05, 25.25, 25.45]:
    add(sfx, click(5000, .02), a, 0.5); add(sfx, click(2500, .03), a + 0.035, 0.45)
add(sfx, shimmer(1.4), 25.6, 0.6)
add(sfx, whoosh(0.4), 26.2, 0.45)
for i in range(11): add(sfx, click(4000, .015), 26.6 + i*0.1, 0.16)
add(sfx, chime([84, 88, 91, 96, 100], .06), 27.7, 0.7)
add(sfx, whoosh(0.5, False), 28.3, 0.5)
add(sfx, whoosh(0.5), 28.5, 0.35)
for a, m in [(28.6, 79), (29.25, 81), (29.8, 84), (30.35, 86), (31.15, 88)]:
    add(sfx, pop(900, 400, .1), a, 0.35); add(sfx, ding(m, .7), a, 0.5)
add(sfx, riser(0.6), 31.7, 0.7)
add(sfx, impact(3.5, 45), 32.25, 1.0); add(sfx, shimmer(3.5), 32.25, 1.3)

# ---------------- MUSIC ----------------
def saw(f, x):
    ph = (f * x) % 1.0
    return 2 * ph - 1
# Part A: tense drone 0..13.1
xa = t_(13.1)
drone = (saw(mtof(33), xa) + saw(mtof(33) * 1.004, xa) + 0.6 * saw(mtof(40), xa) + 0.35 * saw(mtof(46), xa)) * 0.18
cut = 250 + 900 * (xa / 13.1) ** 2
drone = lp(drone, cut)
drone *= np.minimum(1, xa / 0.8) * (1 - np.clip((xa - 12.9) / 0.2, 0, 1))
add(music, drone, 0, 0.9)
# heartbeat-ish pulse + clock tick
bpmA = 100; b = 60 / bpmA
for k in range(int(13.0 / b)):
    at = k * b
    if at > 12.9: break
    kk = impact(0.35, 50) * 0.7
    add(music, kk, at, 0.55 if at < 9.6 else 0.8)
    add(music, kk, at + 0.18, 0.3 if at < 9.6 else 0.5)
    add(music, click(6000, .02), at + b/2, 0.18)
    if at >= 9.6:
        for j in range(4): add(music, click(7000, .015), at + j*b/4, 0.15)

# Part B: uplifting, 120bpm from 14.6
T0 = 14.6; beat = 0.5; bar = 2.0
prog = [(57, [57, 60, 64]), (53, [53, 57, 60]), (48, [55, 60, 64]), (55, [55, 59, 62])]  # Am F C G
endB = 35.8
nbars = int(np.ceil((endB - T0) / bar))
for bi in range(nbars):
    s = T0 + bi * bar
    root, ch = prog[bi % 4]
    x = t_(bar + 0.6)
    pad = sum(saw(mtof(m), x) + saw(mtof(m) * 1.006, x) for m in ch + [ch[0] + 12]) * 0.05
    pad = lp_fast(pad, 1800 if s > 17 else 900)
    pad *= np.minimum(1, x / 0.25) * np.clip((bar + 0.6 - x) / 0.6, 0, 1)
    add(music, pad, s, 0.8)
    # bass 8ths
    if s >= 17.0:
        for e in range(8):
            xb = t_(0.24)
            bs = np.sin(2*np.pi*mtof(root - 24)*xb) + 0.3*saw(mtof(root - 12), xb)
            add(music, lp_fast(bs, 600) * env(len(xb), .005, .15, 3), s + e*0.25, 0.45)
    # arp 16ths
    arp = ch + [ch[0] + 12, ch[1] + 12, ch[2] + 12, ch[1] + 12, ch[0] + 12]
    for e in range(16):
        m = arp[e % len(arp)] + 12
        xp = t_(0.3)
        pl = (saw(mtof(m), xp) * 0.5 + np.sin(2*np.pi*mtof(m)*xp)) * env(len(xp), .002, .09)
        add(music, lp_fast(pl, 4000), s + e * 0.125, 0.10 if s < 17 else 0.13)
    # drums
    if s >= 17.0 and s < 31.95 or s >= 32.25 and s < 34.5:
        for q in range(4):
            add(music, impact(0.4, 52), s + q*beat, 0.7)
            add(music, hp_fast(rng.standard_normal(int(.06*SR)), 6000) * env(int(.06*SR), .001, .02), s + q*beat + 0.25, 0.25)
            if q % 2 == 1:
                xc = t_(0.25)
                clap = hp_fast(lp_fast(rng.standard_normal(len(xc)), 5000), 900) * env(len(xc), .002, .07)
                add(music, clap, s + q*beat, 0.45)
# final chord tail
xf = t_(3.5)
fin = sum(saw(mtof(m), xf) + saw(mtof(m)*1.005, xf) for m in [57, 64, 69, 72, 76]) * 0.05
add(music, lp_fast(fin, 2000) * np.exp(-xf * 0.9) * np.minimum(1, xf/0.05), 32.25, 0.9)

# ---------------- VO ----------------
def load(p):
    w = wave.open(p); sr = w.getframerate(); ch = w.getnchannels()
    a = np.frombuffer(w.readframes(w.getnframes()), dtype=np.int16).astype(float) / 32768
    if ch == 2: a = a.reshape(-1, 2).mean(1)
    if sr != SR:
        a = np.interp(np.arange(int(len(a) * SR / sr)) / SR, np.arange(len(a)) / sr, a)
    return a
VO = [('01', 0.30), ('02', 2.80), ('03', 9.70), ('04', 13.10), ('05', 14.80), ('06', 18.30), ('07', 24.20), ('08', 28.60), ('09', 32.30)]
for idx, at in VO:
    a = load(os.path.join(VO_DIR, idx + '.wav'))
    a = a / (np.max(np.abs(a)) + 1e-9)
    # presence: slight low cut + gentle saturation
    a = hp_fast(a, 90)
    a = np.tanh(a * 1.6) / np.tanh(1.6)
    add(vo, a, at, 0.85)
# tiny room reverb on VO
rv = np.zeros(N)
for d, g in [(0.031, .18), (0.047, .14), (0.071, .1), (0.097, .07), (0.13, .05)]:
    s = int(d * SR); rv[s:] += vo[:-s] * g
vo = vo + lp_fast(rv, 4000)

# ducking
ve = lp_fast(np.abs(vo), 6)
ve = ve / (ve.max() + 1e-9)
duck = 1 - 0.6 * np.clip(ve * 3, 0, 1)
music *= duck
sfx *= (1 - 0.25 * np.clip(ve * 3, 0, 1))

# master
fade = np.ones(N); fl = int(1.2 * SR); fade[-fl:] = np.linspace(1, 0, fl)
mix = (music * 0.55 + sfx * 0.75 + vo * 1.0) * fade
# stereo: widen music/sfx slightly via short delay
d = int(0.012 * SR)
L = mix.copy(); R = mix.copy()
side = np.zeros(N); side[d:] = (music * 0.55 + sfx * 0.3)[:-d] * fade[:-d]
L += side * 0.25; R -= side * 0.25
st = np.stack([L, R], 1)
st = np.tanh(st / np.max(np.abs(st)) * 1.4) / np.tanh(1.4) * 0.93
out = (st * 32767).astype(np.int16)
w = wave.open('audio.wav', 'wb'); w.setnchannels(2); w.setsampwidth(2); w.setframerate(SR); w.writeframes(out.tobytes()); w.close()
print('ok', out.shape)
