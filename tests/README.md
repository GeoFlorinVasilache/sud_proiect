# DroidTriage tests

The fixture in `tests/fixtures/sample_workspace` mimics the output created by apktool and JADX.
It can be scanned without Docker:

```bash
python3 container/scan.py \
  --workdir tests/fixtures/sample_workspace \
  --rules-dir rules \
  --output /tmp/droidtriage-results.json
```

