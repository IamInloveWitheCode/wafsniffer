# Examples

| File | What it is |
|---|---|
| `demo-server.js` | A local website (127.0.0.1 only) with a pretend WAF called "DemoShield", which blocks attack-looking requests with a 403 block page. Lets you try wafsniffer without scanning anyone else's site. |
| `demo-signatures.json` | A custom signature file that teaches wafsniffer to recognise DemoShield. |

```bash
node examples/demo-server.js                      # terminal 1
node src/cli.js http://127.0.0.1:8080 --i-have-permission                                          # terminal 2: "Generic WAF"
node src/cli.js http://127.0.0.1:8080 --i-have-permission --signatures examples/demo-signatures.json   # names DemoShield
```

DemoShield is invented for this demo and does not imitate any real product.
The full walkthrough is in [`docs/GUIDE.md`](../docs/GUIDE.md), section 4.
