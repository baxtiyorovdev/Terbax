# Terbax website

Static landing page: no build step, no dependencies, English and Russian.

| File | Purpose |
| --- | --- |
| `index.html` | Page structure and the English text |
| `i18n.js` | Russian text, plus strings built by script in both languages |
| `detect.js` | Works out the visitor's OS and CPU architecture |
| `app.js` | Loads the latest GitHub release and renders the download section |
| `motion.js` | 3D scenes (three.js) and scroll motion (GSAP) |
| `vendor/` | three.js 0.180.0 and GSAP 3.13.0, unmodified |
| `detect.test.js` | Tests for `detect.js` |

## Run locally

```sh
python3 -m http.server 8000 --directory website
```

## Test

```sh
node --test website/detect.test.js
```

## How downloads stay current

On load the page asks the GitHub API for the latest release and matches files by the end of
their names (`windows-x64.msi`, `linux-x64.AppImage`, ...). A new release needs no change here.
If you rename the release files in `.github/workflows/release.yml`, update `FILES` in `app.js`.

If GitHub does not answer, the page links to the release in `FALLBACK` (`app.js`).

## 3D and motion

`motion.js` loads after the page and only adds to it. Visitors who ask for reduced motion or data
saving, or have no WebGL, get the same content as images and a plain list.

- **Hero:** `img/terminal.webp` is cut into interface panels (`PANELS`) stacked in depth. If you replace
  the screenshot with a different layout, update those rectangles.
- **Route:** scrolling moves a connection through jump hosts to the server (`STOPS`).

The modules need a web server; opening `index.html` as a file shows the page without 3D.

## Publish

`.github/workflows/pages.yml` publishes this folder to GitHub Pages on every push to `main` that
touches it. Enable it once in the repository: **Settings → Pages → Source → GitHub Actions**.
Any other static host works too: serve this folder as the site root.
