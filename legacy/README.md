# Legacy Flask version (not deployed)

This folder holds the original server-side Flask implementation. It is kept for reference only.

It stored data in files on the server (`users.csv`, `passwords/*.json`, `key.key`). That does not work on Vercel, because Vercel's serverless functions have a read-only, temporary filesystem.

The active app is Flask in [`../main.py`](../main.py), rendering [`../templates`](../templates) and using browser-side encryption and storage from [`../public`](../public). It never imports these archived managers. `.vercelignore` excludes this folder and its data from deployment.

To run the old version locally anyway:

```sh
cd legacy
pip install -r requirements.txt
python main.py
```
