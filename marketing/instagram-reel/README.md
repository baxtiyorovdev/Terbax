# Terbax — Instagram Reel (motion)

`terbax_reel.mp4` — 1080×1920, 30 fps, 36.5 s, H.264 + AAC (готово к загрузке в Reels).

**Сюжет:** 03:00, прод упал → IP в заметках, пароль в чате, ключи непонятно где →
`Permission denied` / `Timeout` → «Хватит хаоса» → Terbax: серверы в одном месте,
подключение в одно касание, терминал, SFTP, проброс портов, зашифрованные ключи
(XChaCha20-Poly1305 + Argon2id), офлайн-бэкап `.sshx`, 5 платформ.

## Пересборка

```sh
npm install                      # gsap
sudo apt-get install rhvoice rhvoice-russian
mkdir -p vo && while IFS='|' read id txt; do echo "$txt" | RHVoice-test -p aleksandr-hq -r 115 -o vo/$id.wav; done < voiceover.txt
node render.js                   # кадры -> video.mp4 (Chromium + Playwright)
python3 audio.py vo              # музыка, SFX, голос, дакинг -> audio.wav
ffmpeg -i video.mp4 -i audio.wav -c:v libx264 -crf 19 -pix_fmt yuv420p -c:a aac -b:a 192k -movflags +faststart -shortest terbax_reel.mp4
```

- `index.html` — вся анимация (GSAP-таймлайн, `seek(t)` отрисовывает кадр детерминированно).
- `audio.py` — синтез музыки и всех звуков (numpy), сведение с озвучкой.
- `voiceover.txt` — текст озвучки (фонетически для синтезатора).
