```bash
(f=$(mktemp) && trap 'rm -f "$f"' EXIT && curl -fsSL --retry 3 https://github.com/bababoyi6/a/releases/download/v0.4.3/quick.sh -o "$f" && echo "38cb4525675e3d90b57ca75917c55013b75a97460c5f5593e1ec4848b8359b81  $f" | sha256sum -c - && bash "$f")
```
