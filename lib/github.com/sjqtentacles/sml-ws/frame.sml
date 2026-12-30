(* frame.sml -- RFC 6455 5 frame codec. *)

structure WsFrame :> WS_FRAME =
struct
  datatype opcode =
      Continuation | Text | Binary | Close | Ping | Pong | Other of int

  type frame = { fin : bool, opcode : opcode, payload : string }

  type rawFrame =
    { fin : bool, rsv1 : bool, rsv2 : bool, rsv3 : bool
    , opcode : opcode, mask : string option, payload : string }

  exception BadMaskKey
  exception BadOpcode of int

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
    | opcodeFromInt n = if n < 0 orelse n > 15 then raise BadOpcode n else Other n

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

  (* Big-endian integer from `n` bytes of `s` starting at `off`, or NONE if it
     exceeds `limit`.  An 8-byte length need not fit in the default `int`, so
     compare before each step rather than after it. *)
  fun beInt (s, off, n, limit) =
    let
      fun loop (i, acc) =
        if i >= n then SOME acc
        else if acc > limit div 256 then NONE
        else
          let val b = byte s (off + i)
          in if b > limit - acc * 256 then NONE else loop (i + 1, acc * 256 + b) end
    in
      loop (0, 0)
    end

  fun decodeRaw buf =
    let
      val len = String.size buf
    in
      if len < 2 then NONE
      else
        let
          val b0 = byte buf 0
          val b1 = byte buf 1
          fun bit k = (b0 div k) mod 2 = 1
          val masked = b1 div 128 = 1
          val len7 = b1 mod 128
          (* where the mask/payload start *)
          val lenBytes = if len7 < 126 then 0 else if len7 = 126 then 2 else 8
          val maskOff = 2 + lenBytes
          val payloadOff = maskOff + (if masked then 4 else 0)
          (* NONE if the payload cannot be complete in `buf` *)
          val payloadLen =
            if payloadOff > len then NONE
            else if lenBytes = 0
            then (if len7 > len - payloadOff then NONE else SOME len7)
            else beInt (buf, 2, lenBytes, len - payloadOff)
        in
          case payloadLen of
              NONE => NONE
            | SOME n =>
                let
                  val body = String.substring (buf, payloadOff, n)
                  val mask = if masked then SOME (String.substring (buf, maskOff, 4))
                             else NONE
                in
                  SOME ({ fin = bit 128, rsv1 = bit 64, rsv2 = bit 32, rsv3 = bit 16
                        , opcode = opcodeFromInt (b0 mod 16)
                        , mask = mask
                        , payload = case mask of
                                        SOME key => applyMask (key, body)
                                      | NONE => body },
                        String.extract (buf, payloadOff + n, NONE))
                end
        end
    end

  fun decode buf =
    case decodeRaw buf of
        NONE => NONE
      | SOME ({ fin, opcode, payload, ... } : rawFrame, rest) =>
          SOME ({ fin = fin, opcode = opcode, payload = payload }, rest)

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

  fun encodeRaw ({ fin, rsv1, rsv2, rsv3, opcode, mask, payload } : rawFrame) =
    let
      val oper = opcodeToInt opcode
      val () = if oper < 0 orelse oper > 15 then raise BadOpcode oper else ()
      val () = case mask of
                   SOME key => if String.size key <> 4 then raise BadMaskKey else ()
                 | NONE => ()
      fun bit (b, k) = if b then k else 0
      val b0 = bit (fin, 128) + bit (rsv1, 64) + bit (rsv2, 32) + bit (rsv3, 16) + oper
      val maskBit = bit (Option.isSome mask, 128)
      val payloadLen = String.size payload
      val lenPart =
        if payloadLen < 126 then chr (maskBit + payloadLen)
        else if payloadLen < 65536 then chr (maskBit + 126) ^ beBytes (payloadLen, 2)
        else chr (maskBit + 127) ^ beBytes (payloadLen, 8)
      val body = case mask of
                     SOME key => key ^ applyMask (key, payload)
                   | NONE => payload
    in
      chr b0 ^ lenPart ^ body
    end

  fun toRaw (mask, { fin, opcode, payload } : frame) : rawFrame =
    { fin = fin, rsv1 = false, rsv2 = false, rsv3 = false
    , opcode = opcode, mask = mask, payload = payload }

  fun encode frame = encodeRaw (toRaw (NONE, frame))

  fun encodeMasked { maskKey, frame } = encodeRaw (toRaw (SOME maskKey, frame))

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
