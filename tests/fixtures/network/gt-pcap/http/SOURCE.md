# GT-PCAP: plain HTTP (D6, brief P4-4-SB-G1)

| Output | Origin | Nature | Terms |
| --- | --- | --- | --- |
| `http-plain.pcap`, `http-redirect-only.pcap`, `http-login-basic.pcap`, `http-login-form.pcap` and `http-login-multipart.pcap`, pinned by `http.sha256` | Written by D6, 2026-12-01, with `tests/integration/gt_pcap/kinds.py` (stdlib only: `synth.py`, `pcapfile.py`) | Synthesized frame by frame, never recorded through a kernel and never sent. TEST-NET-1 addresses (RFC 5737), locally administered MACs, and names under `.test` (RFC 6761) | This project's own. Not committed: `kinds.py` rebuilds them byte for byte |
| `<capture>.tsv` for each | `kinds.py`'s labels, written from its construction. The pinned tshark 4.2.2 reads every row in `a6-gt-pcap.yml`'s `kinds` job (`kinds_tshark.py`), which fails on any row it reads differently | `flow`, `service`, `identity`, `insecure` and `secret-slot` rows | `desk` until D4 accepts each label file and D2 reviews it. Every result on them is `simulated` |

**What they hold** (plan §2B), each one TCP connection from W1, 192.0.2.60, with every HTTP message in one segment:
- **`http-plain`:** `GET /` to R1, 192.0.2.40:80, answered 200 with `Server: gt-relay-httpd/1.0`.
- **`http-redirect-only`:** `GET /` to G1, 192.0.2.41:80, answered `301` to `https://gw1.example.test/`, as the RTAC, SEL-2488, SEL-2730M and SEL-2731 offer. `insecure`, with `redirect_only=true`: plain HTTP stays on the list whatever it serves (D1's ruling, 2026-11-07).
- **`http-login-basic`:** a request to R1 with `Authorization: Basic`, the user `gt-web-user` and a test password.
- **`http-login-form`:** a urlencoded form `POST /login` to R1, answered `302` with `Set-Cookie: session=...`, then a `GET /` whose `Cookie` carries that session cookie and a second cookie, `theme`.
- **`http-login-multipart`:** the same login as `multipart/form-data`.

Which login the SEL-751 and SEL-787-4 web servers use is `unknown` (S22, S34 p. 3.2; D2 on #528), so both forms are here.

**Labels.** One `flow` and one `service` each, with the `Server` header as `version` and an `identity` row (`http-server`) that lists every response showing it (in `http-login-form`, the `302` and the `200`; D2's N2 on #856); one `insecure` row, `reason=http-plain`, with `login=placed`, `attempts` and `user` only for Basic (C13 0.1 §4.3: `login` is present for Telnet, FTP and HTTP Basic). The `secret-slot` rows (C13 0.1 §3.2, as D4-68 extended it): the Basic value; the whole body of each form POST; the `Set-Cookie` value; and each `Cookie` value, its name left in clear.

**`inference`:** the `Server` values and the page are this builder's (the page text is `HTTPBAN`'s default). No SEL device's `Server` header is held. The assets are R1 `6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a40`, G1 `6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a41` and W1 `6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a60`. The cookie and form cases that must fail closed (a chunked body, a cut body, a folded header, a split `Set-Cookie`, the 16-slot bound) belong to the `secret` set.
