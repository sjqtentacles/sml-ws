# sml-ws

[![CI](https://github.com/sjqtentacles/sml-ws/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-ws/actions/workflows/ci.yml)

Pure, I/O-free WebSocket protocol bits for Standard ML
([RFC 6455](https://www.rfc-editor.org/rfc/rfc6455)): the opening-handshake
`Sec-WebSocket-Accept` computation and a complete frame encoder/decoder with
masking and fragmentation reassembly. No sockets - just `string -> string`
codecs, so the protocol is fully testable without a network.

Builds and tests identically under **MLton** and **Poly/ML**. Vendors
[`sml-codec`](https://github.com/sjqtentacles/sml-codec) (SHA-1 + Base64) and
[`sml-http`](https://github.com/sjqtentacles/sml-http).

## Features

- **`WsHandshake`**: `acceptKey` computes `base64(sha1(key ^ GUID))`
  (RFC 6455 §4.2.2); `responseHeaders` builds the 101 header set.
- **`WsFrame`**: decode/encode single frames across the 7 / 7+16 / 7+64-bit
  length forms, with client masking; `decodeAll` drains a buffer into complete
  frames plus leftover bytes; `reassemble` joins a fragmented message.
  `decodeRaw`/`encodeRaw` also carry the RSV bits and the mask key, which a
  receiver needs to reject reserved bits or unmasked client frames.

## API sketch

```sml
(* WsHandshake *)
val acceptKey       : string -> string
val responseHeaders : string -> (string * string) list

(* WsFrame *)
datatype opcode = Continuation | Text | Binary | Close | Ping | Pong | Other of int
type frame = { fin : bool, opcode : opcode, payload : string }

val decode        : string -> (frame * string) option
val decodeAll     : string -> frame list * string
val encode        : frame -> string
val encodeMasked  : { maskKey : string, frame : frame } -> string
val reassemble    : frame list -> (opcode * string) option

type rawFrame = { fin : bool, rsv1 : bool, rsv2 : bool, rsv3 : bool
                , opcode : opcode, mask : string option, payload : string }
val decodeRaw     : string -> (rawFrame * string) option
val encodeRaw     : rawFrame -> string

exception BadMaskKey          (* encoding with a mask key that is not 4 bytes *)
exception BadOpcode of int    (* encoding, or opcodeFromInt, outside 0..15 *)
```

## Usage example

```sml
(* server handshake *)
val accept = WsHandshake.acceptKey "dGhlIHNhbXBsZSBub25jZQ=="
(* "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" *)

(* decode a frame off the wire *)
val SOME (frame, leftover) = WsFrame.decode bytesFromSocket
val "Hello" = #payload frame

(* build a server text frame *)
val out = WsFrame.encode { fin = true, opcode = WsFrame.Text, payload = "Hi" }
```

## Example

`make example` builds and runs [`examples/demo.sml`](examples/demo.sml), which
computes the opening-handshake accept key and response headers, then encodes/
decodes a plain and a masked frame, exercises all three extended-length
header forms, and reassembles a fragmented message, entirely in memory
(output is byte-identical under MLton and Poly/ML):

```
Opening handshake (RFC 6455 4.2.2 test vector):
  Sec-WebSocket-Key:    dGhlIHNhbXBsZSBub25jZQ==
  Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=
  Response headers:
    Upgrade: websocket
    Connection: Upgrade
    Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=

Server text frame, encoded then decoded:
  encoded (hex):   810548656C6C6F
  decoded payload: Hello
  leftover bytes:  0

Masked client frame, encoded then decoded back to plaintext:
  encoded (hex):     81850001020348646E6F6F
  unmasked payload:  Hello

Extended payload-length forms (7 / 7+16 / 7+64 bit):
  payload     10 bytes -> 2-byte header
  payload    300 bytes -> 4-byte header
  payload  70000 bytes -> 10-byte header

Fragmented message reassembly:
  opcode = 1, body = "Hello, world"
```

## Build

```sh
make test        # MLton
make test-poly   # Poly/ML
make all-tests   # both
```

**57 deterministic checks** against RFC 6455 examples, green under both
compilers.

## Installation

```
require {
  github.com/sjqtentacles/sml-ws
}
```

then `smlpkg sync`, or vendor under `lib/github.com/sjqtentacles/sml-ws/` and
reference `sml-ws.mlb`.

## Layout

```
lib/github.com/sjqtentacles/
  sml-ws/
    handshake.{sig,sml}  RFC 6455 Sec-WebSocket-Accept
    frame.{sig,sml}      RFC 6455 frame codec + reassembly
    sources.mlb sml-ws.mlb
  sml-codec/ sml-http/ sml-uri/   vendored dependencies (committed)
test/                    Harness suite (57 checks)
```

## License

MIT. See [LICENSE](LICENSE).
