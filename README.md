```bash
(f=$(mktemp) && trap 'rm -f "$f"' EXIT && curl -fsSL --retry 3 https://github.com/bababoyi6/a/releases/download/v0.4.1/quick.sh -o "$f" && echo "075891a19325d5fbccaf03667babdb7c6840430ecd5d643b9e797e7a372a2ab9  $f" | sha256sum -c - && bash "$f")
```
