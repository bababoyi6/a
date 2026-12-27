```bash
(f=$(mktemp) && trap 'rm -f "$f"' EXIT && curl -fsSL --retry 3 https://github.com/bababoyi6/a/releases/download/v0.4.2/quick.sh -o "$f" && echo "bc260335e77c50a97dbf94d440596bcf07b384d6d8a57b29c518b7c34a263e56  $f" | sha256sum -c - && bash "$f")
```
