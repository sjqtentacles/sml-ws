(* frame.sml -- RFC 6455 5 frame codec. *)

structure WsFrame :> WS_FRAME =
struct
  datatype opcode =
      Continuation | Text | Binary | Close | Ping | Pong | Other of int

  type frame = { fin : bool, opcode : opcode, payload : string }

  fun opcodeToInt Continuation = 0
    | opcodeToInt Text = 1
    | opcodeToInt Binary = 2
    | opcodeToInt Close = 8
    | opcodeToInt Ping = 9
    | opcodeToInt Pong = 10
    | opcodeToInt (Other n) = n

  fun opcodeFromInt 0 = Continuation
    | opcodeFromInt 1 = Text
    | opcodeFromInt 2 = Binary
    | opcodeFromInt 8 = Close
    | opcodeFromInt 9 = Ping
    | opcodeFromInt 10 = Pong
    | opcodeFromInt n = Other n

  fun byte s i = Char.ord (String.sub (s, i))

  (* XOR `data` with the repeating 4-byte `key`. *)
  fun applyMask (key, data) =
    CharVector.tabulate
      (String.size data,
       fn i =>
         Char.chr
           (Word.toInt
              (Word.xorb
                 (Word.fromInt (byte data i),
                  Word.fromInt (byte key (i mod 4))))))

  (* big-endian integer from `n` bytes of `s` starting at `off` *)
  fun beInt (s, off, n) =
    let
      fun loop (i, acc) =
        if i >= n then acc
        else loop (i + 1, acc * 256 + byte s (off + i))
    in
      loop (0, 0)
    end

  fun decode buf =
    let
      val len = String.size buf
    in
      if len < 2 then NONE
      else
        let
          val b0 = byte buf 0
          val b1 = byte buf 1
          val fin = b0 div 128 = 1
          val opcode = opcodeFromInt (b0 mod 16)
          val masked = b1 div 128 = 1
          val len7 = b1 mod 128
          (* determine payload length and where the mask/payload start *)
          val (payloadLen, lenBytes) =
            if len7 < 126 then (len7, 0)
            else if len7 = 126 then
              (if len < 4 then (~1, 2) else (beInt (buf, 2, 2), 2))
            else
              (if len < 10 then (~1, 8) else (beInt (buf, 2, 8), 8))
          val maskOff = 2 + lenBytes
          val maskLen = if masked then 4 else 0
          val payloadOff = maskOff + maskLen
        in
          if payloadLen < 0 then NONE
          else if payloadOff + payloadLen > len then NONE
          else
            let
              val rawPayload = String.substring (buf, payloadOff, payloadLen)
              val payload =
                if masked
                then applyMask (String.substring (buf, maskOff, 4), rawPayload)
                else rawPayload
              val consumed = payloadOff + payloadLen
              val rest = String.extract (buf, consumed, NONE)
            in
              SOME ({ fin = fin, opcode = opcode, payload = payload }, rest)
            end
        end
    end

  fun decodeAll buf =
    let
      fun loop (b, acc) =
        case decode b of
            NONE => (List.rev acc, b)
          | SOME (fr, rest) => loop (rest, fr :: acc)
    in
      loop (buf, [])
    end

  fun chr n = String.str (Char.chr n)

  (* big-endian encoding of `v` in `n` bytes. Peels off the low byte of `v`
     with plain int div/mod (rather than a `Word` left-shift) so this is not
     sensitive to the default `Word` width: MLton's is 32 bits, which cannot
     represent a 56-bit shift (needed for the 8-byte length-prefix form) and
     would otherwise divide by zero. *)
  fun beBytes (v, n) =
    let
      fun loop (i, v, acc) =
        if i >= n then acc
        else loop (i + 1, v div 256, chr (v mod 256) ^ acc)
    in
      loop (0, v, "")
    end

  fun header (fin, opcode, masked, payloadLen) =
    let
      val b0 = (if fin then 128 else 0) + opcodeToInt opcode
      val maskBit = if masked then 128 else 0
      val lenPart =
        if payloadLen < 126 then chr (maskBit + payloadLen)
        else if payloadLen < 65536 then chr (maskBit + 126) ^ beBytes (payloadLen, 2)
        else chr (maskBit + 127) ^ beBytes (payloadLen, 8)
    in
      chr b0 ^ lenPart
    end

  fun encode ({ fin, opcode, payload } : frame) =
    header (fin, opcode, false, String.size payload) ^ payload

  fun encodeMasked { maskKey, frame = { fin, opcode, payload } } =
    header (fin, opcode, true, String.size payload) ^
    maskKey ^ applyMask (maskKey, payload)

  fun reassemble [] = NONE
    | reassemble ((first : frame) :: rest) =
        let
          val op0 = #opcode first
          fun gather (prev : frame, [], acc) =
                (* the previous frame must be the final one *)
                if #fin prev then SOME (String.concat (List.rev acc)) else NONE
            | gather (prev : frame, (f : frame) :: fs, acc) =
                if #fin prev then NONE   (* message already ended but more frames *)
                else if #opcode f = Continuation
                then gather (f, fs, #payload f :: acc)
                else NONE
        in
          case (op0, rest) of
              (Continuation, _) => NONE   (* a message can't start with a continuation *)
            | (_, []) =>
                if #fin first then SOME (op0, #payload first) else NONE
            | _ =>
                (case gather (first, rest, [#payload first]) of
                     NONE => NONE
                   | SOME body => SOME (op0, body))
        end
end
