# GT-PCAP: FTP (D6, brief P4-4-SB-G1)

| Output | Origin | Nature | Terms |
| --- | --- | --- | --- |
| `ftp-login.pcap`, pinned by `ftp.sha256` | Written by D6, 2026-12-01, with `tests/integration/gt_pcap/kinds.py` (stdlib only: `synth.py`, `pcapfile.py`) | Synthesized frame by frame, never recorded through a kernel and never sent. TEST-NET-1 addresses (RFC 5737) and locally administered MACs | This project's own. Not committed: `kinds.py` rebuilds it byte for byte |
| `ftp-login.tsv` | `kinds.py`'s labels, written from its construction. The pinned tshark 4.2.2 reads every row in `a6-gt-pcap.yml`'s `kinds` job (`kinds_tshark.py`), which fails on any row it reads differently | `flow`, `service`, `identity`, `insecure` and `secret-slot` rows | `desk` until D4 accepts the label file and D2 reviews it. Every result on it is `simulated` |

**What it holds.** A third party's FTP login to R1's FTP server (plan §2B): W1, an engineering workstation at 192.0.2.60, connects to R1, 192.0.2.40:21. R1 sends `220 FTP SERVER`; W1 sends `USER gt-ftp-user` and `PASS` with a test password, then `PWD` and `QUIT`. No data connection is opened.

**Labels.** One `flow`; one `service` with the banner `FTP SERVER` as its `version`, and an `identity` row for it; one `insecure` row, `reason=ftp`, `login=placed`, `attempts=1`, `user=gt-ftp-user`; and one `secret-slot` over `PASS`'s argument.

**`inference`:** the banner is `FTPCBAN`'s default (Table 4.104, in `tests/safety/recording_simulator/documented/sel-751/`), and the reply texts after it are this builder's. How a SEL-751 words its FTP replies is not held. R1 is `6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a40` and W1 `6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a60`.
