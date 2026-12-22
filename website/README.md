# Terbax website

Static landing page: no build step, no dependencies, English and Russian.

| File | Purpose |
| --- | --- |
| `index.html` | Page structure and the English text |
| `i18n.js` | Russian text, plus strings built by script in both languages |
| `detect.js` | Works out the visitor's OS and CPU architecture |
| `app.js` | Loads the latest GitHub release and renders the download section |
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
their names (`windows-x64.msi`, `macos-arm64.dmg`, ...). A new release needs no change here.
If you rename the release files in `.github/workflows/release.yml`, update `FILES` in `app.js`.

If GitHub does not answer, the page links to the release in `FALLBACK` (`app.js`).

## Publish

`.github/workflows/pages.yml` publishes this folder to GitHub Pages on every push to `main` that
touches it. Enable it once in the repository: **Settings → Pages → Source → GitHub Actions**.
Any other static host works too: serve this folder as the site root.
