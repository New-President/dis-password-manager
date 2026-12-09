# Legacy Flask version (not deployed)

This folder holds the original server-side Flask implementation. It is kept for reference only.

It stored data in files on the server (`users.csv`, `passwords/*.json`, `key.key`). That does not work on Vercel, because Vercel's serverless functions have a read-only, temporary filesystem.

The live site is now the static app in [`../public`](../public). It keeps all data in each visitor's browser. `.vercelignore` excludes this folder so Vercel's Python/Flask auto-detection never picks it up.

To run the old version locally anyway:

```sh
cd legacy
pip install -r requirements.txt
python main.py
```
