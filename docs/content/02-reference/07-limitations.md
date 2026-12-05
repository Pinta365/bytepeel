---
title: Known limitations
description: "What bytepeel does not decode, and the cases where auto-detection needs help."
---

- A protobuf message whose bytes are all printable (possible when every tag is
  for field 4 or higher and every length is ≥32) is reported as text. Use
  `--as protobuf`.
- JWT time claims are read only from a JWS payload that is a JSON object;
  fractional seconds are truncated, exponent notation is ignored, and JWE
  tokens have no claims.
- `od` and plain `hexdump` (non `-C`) are not parsed.
- CBOR and MessagePack are auto-detected only when the top level is a map or
  array (CBOR also accepts a self-describe tag); a bare scalar needs
  `--as cbor` / `--as msgpack`. JSON floats print `-0.0` as `0`.
- DER: only OIDs in a built-in table (~175) are named; BER indefinite
  lengths and constructed strings are not supported.
