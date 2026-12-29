(* frame.sig

   RFC 6455 5 framing. A pure encoder/decoder over byte strings.

   Opcodes: continuation(0), text(1), binary(2), close(8), ping(9), pong(10).
   Decoding handles the 7 / 7+16 / 7+64-bit payload-length forms and optional
   masking (client->server frames are masked). Encoding produces a single
   frame; `decodeAll` parses a buffer into as many complete frames as it can,
   returning any trailing bytes. `reassemble` joins a fragmented message
   sequence (an initial data frame followed by continuation frames). *)

signature WS_FRAME =
sig
  datatype opcode =
      Continuation | Text | Binary | Close | Ping | Pong | Other of int

  type frame =
    { fin : bool
    , opcode : opcode
    , payload : string }   (* unmasked application data *)

  (* A frame with every header bit. `mask` is the 4-byte key of a masked frame
     and NONE for an unmasked one; `payload` is unmasked either way. *)
  type rawFrame =
    { fin : bool, rsv1 : bool, rsv2 : bool, rsv3 : bool
    , opcode : opcode
    , mask : string option
    , payload : string }

  (* Raised when encoding with a mask key that is not 4 bytes long. *)
  exception BadMaskKey
  (* Raised when encoding `Other n`, or by `opcodeFromInt n`, unless
     0 <= n <= 15 (the opcode field has 4 bits). *)
  exception BadOpcode of int

  (* Decode one frame from the front of `buf`. Returns the frame plus the
     unconsumed remainder, or NONE if `buf` does not yet hold a full frame.
     The reserved bits and the masking are not reported: a receiver that has to
     fail such frames (RFC 6455 5.1, 5.2) should use `decodeRaw`. *)
  val decode : string -> (frame * string) option

  (* As `decode`, but keeps the reserved bits and the mask key. *)
  val decodeRaw : string -> (rawFrame * string) option

  (* Decode as many complete frames as possible; returns (frames, leftover). *)
  val decodeAll : string -> frame list * string

  (* Encode a server frame (unmasked, RFC 6455 5.1). *)
  val encode : frame -> string
  (* Encode a client frame, masked with the given 4-byte mask key. *)
  val encodeMasked : { maskKey : string, frame : frame } -> string
  (* Encode a frame with the given reserved bits, masked if `mask` is a key. *)
  val encodeRaw : rawFrame -> string

  (* Join a complete fragmented message into a single payload + its opcode.
     The first frame carries the opcode; the rest must be continuations and the
     last must have fin=true. NONE if the sequence is not a complete message. *)
  val reassemble : frame list -> (opcode * string) option

  val opcodeToInt : opcode -> int
  val opcodeFromInt : int -> opcode
end
