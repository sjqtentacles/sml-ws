(* Tests for sml-ws, against RFC 6455 examples. *)

structure WsTests =
struct
  open Harness
  open WsFrame

  fun run () =
    let
      val () = section "handshake (RFC 6455 1.3)"
      (* The canonical example: key "dGhlIHNhbXBsZSBub25jZQ=="
         -> accept "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" *)
      val () = checkString "accept key"
                 ("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
                  WsHandshake.acceptKey "dGhlIHNhbXBsZSBub25jZQ==")

      val () = section "decode unmasked text frame (RFC 6455 5.7)"
      (* 0x81 0x05 "Hello" : single unmasked text frame *)
      val helloFrame = "\129\005Hello"
      val SOME (f1, rest1) = decode helloFrame
      val () = checkBool "fin" (true, #fin f1)
      val () = checkBool "opcode text" (true, #opcode f1 = Text)
      val () = checkString "payload" ("Hello", #payload f1)
      val () = checkString "no leftover" ("", rest1)

      val () = section "decode masked text frame (RFC 6455 5.7)"
      (* 0x81 0x85 mask=0x37fa213d then masked "Hello" *)
      val maskedHello = "\129\133\055\250\033\061\127\159\077\081\088"
      val SOME (f2, _) = decode maskedHello
      val () = checkBool "masked opcode" (true, #opcode f2 = Text)
      val () = checkString "masked payload" ("Hello", #payload f2)

      val () = section "encode round-trips"
      val enc = encode { fin = true, opcode = Text, payload = "Hello" }
      val () = checkString "encode equals unmasked vector" (helloFrame, enc)
      val SOME (f3, _) = decode enc
      val () = checkString "encode/decode payload" ("Hello", #payload f3)

      val () = section "encodeMasked round-trips"
      val maskKey = "\055\250\033\061"
      val encM = encodeMasked
                   { maskKey = maskKey
                   , frame = { fin = true, opcode = Text, payload = "Hello" } }
      val () = checkString "encodeMasked equals masked vector" (maskedHello, encM)
      val SOME (f4, _) = decode encM
      val () = checkString "encodeMasked decodes" ("Hello", #payload f4)

      val () = section "extended length (126-byte payload)"
      val big = String.implode (List.tabulate (300, fn i => Char.chr (i mod 256)))
      val encBig = encode { fin = true, opcode = Binary, payload = big }
      (* second byte should be 127? no, 300 < 65536 -> 126 + 2-byte length *)
      val () = checkInt "uses 126 form" (126, Char.ord (String.sub (encBig, 1)))
      val SOME (fBig, _) = decode encBig
      val () = checkBool "big payload round-trip" (true, #payload fBig = big)
      val () = checkBool "big opcode binary" (true, #opcode fBig = Binary)

      val () = section "decodeAll over a buffer of two frames"
      val twoFrames = enc ^ encode { fin = true, opcode = Pong, payload = "" }
      val (frames, leftover) = decodeAll twoFrames
      val () = checkInt "two frames" (2, List.length frames)
      val () = checkString "no leftover" ("", leftover)
      val () = checkBool "second is pong"
                 (true, #opcode (List.nth (frames, 1)) = Pong)

      val () = section "partial frame -> NONE"
      val () = checkBool "incomplete header" (true, decode "\129" = NONE)
      val () = checkBool "incomplete payload" (true, decode "\129\005He" = NONE)

      val () = section "fragmentation reassembly (RFC 6455 5.4)"
      (* "Hel" (text, fin=0) + "lo" (continuation, fin=1) -> "Hello" *)
      val frag1 = { fin = false, opcode = Text, payload = "Hel" }
      val frag2 = { fin = true, opcode = Continuation, payload = "lo" }
      val () = checkBool "reassemble message"
                 (true, reassemble [frag1, frag2] = SOME (Text, "Hello"))
      val () = checkBool "single complete frame reassembles"
                 (true, reassemble [{ fin = true, opcode = Binary, payload = "x" }]
                          = SOME (Binary, "x"))
      val () = checkBool "starting with continuation is invalid"
                 (true, reassemble [{ fin = true, opcode = Continuation, payload = "x" }] = NONE)
      val () = checkBool "unfinished message is incomplete"
                 (true, reassemble [frag1] = NONE)

      val () = section "payload lengths beyond the buffer -> NONE"
      (* 82 7F, then an 8-byte length *)
      fun long bytes = "\130\127" ^ String.implode (map Char.chr bytes)
      fun none name buf =
        checkBool name (true, (decode buf = NONE) handle _ => false)
      val () = none "2^31" (long [0,0,0,0,128,0,0,0])
      val () = none "2^31 - 1" (long [0,0,0,0,127,255,255,255])
      val () = none "2^62" (long [64,0,0,0,0,0,0,0])
      val () = none "2^64 - 1" (long [255,255,255,255,255,255,255,255])
      val () = none "2^32, low bytes zero" (long [0,0,0,1,0,0,0,0] ^ "abc")
      val () = none "masked, 2^31 - 1"
                 ("\130\255\000\000\000\000\127\255\255\255abcdefgh")
      val () = none "8-byte length cut off" (long [0,0,0,0,0,0,0])
      val () = none "2-byte length cut off" "\130\126\000"
      val () = none "mask key cut off" "\129\128abc"
      val () = none "one byte short, 8-byte length" (long [0,0,0,0,0,0,0,3] ^ "ab")
      val () = checkBool "exact, 8-byte length"
                 (true, decode (long [0,0,0,0,0,0,0,2] ^ "abc")
                          = SOME ({ fin = true, opcode = Binary, payload = "ab" }, "c"))
      val huge = long [0,0,0,0,128,0,0,0]
      val () = checkBool "decodeAll keeps the frames before it"
                 (true, (decodeAll (enc ^ huge)
                          = ([{ fin = true, opcode = Text, payload = "Hello" }], huge))
                        handle _ => false)
      val body64k = CharVector.tabulate (65536, fn i => Char.chr (i mod 251))
      val () = checkBool "65536-byte frame round-trip"
                 (true, case decode (encode { fin = true, opcode = Binary, payload = body64k }) of
                            SOME (f, "") => #payload f = body64k
                          | _ => false)

      val () = section "decodeRaw / encodeRaw keep the RSV and MASK bits"
      fun raw (rsv1, rsv2, rsv3, mask) =
        { fin = true, rsv1 = rsv1, rsv2 = rsv2, rsv3 = rsv3
        , opcode = Text, mask = mask, payload = "Hello" }
      fun both name (bytes, fr) =
        ( checkBool ("decodeRaw " ^ name) (true, decodeRaw bytes = SOME (fr, ""))
        ; checkString ("encodeRaw " ^ name) (bytes, encodeRaw fr) )
      val () = both "plain" (helloFrame, raw (false, false, false, NONE))
      val () = both "RSV1" ("\193\005Hello", raw (true, false, false, NONE))
      val () = both "RSV2" ("\161\005Hello", raw (false, true, false, NONE))
      val () = both "RSV3" ("\145\005Hello", raw (false, false, true, NONE))
      val () = both "masked" (maskedHello, raw (false, false, false, SOME maskKey))
      val () = checkBool "decode still ignores RSV1"
                 (true, decode "\193\005Hello" = decode helloFrame)

      val () = section "bad mask keys and opcodes"
      fun badKey name (key, payload) =
        checkBool name
          (true, (encodeMasked { maskKey = key
                               , frame = { fin = true, opcode = Text, payload = payload } }
                  ; false)
                 handle BadMaskKey => true | _ => false)
      val () = badKey "2-byte key" ("ab", "Hello")
      val () = badKey "2-byte key, 1-byte payload" ("ab", "x")
      val () = badKey "empty key, empty payload" ("", "")
      val () = badKey "5-byte key" ("abcde", "Hello")
      fun badOp name (n, f) =
        checkBool name (true, (f (); false) handle BadOpcode m => m = n | _ => false)
      fun enc0 n () = ignore (encode { fin = true, opcode = Other n, payload = "" })
      val () = badOp "encode Other 16" (16, enc0 16)
      val () = badOp "encode Other 128" (128, enc0 128)
      val () = badOp "encode Other ~1" (~1, enc0 ~1)
      val () = badOp "encodeMasked Other 16"
                 (16, fn () => ignore (encodeMasked
                        { maskKey = maskKey
                        , frame = { fin = true, opcode = Other 16, payload = "" } }))
      val () = badOp "opcodeFromInt 16" (16, fn () => ignore (opcodeFromInt 16))
      val () = checkString "encode Other 15"
                 ("\143\000", encode { fin = true, opcode = Other 15, payload = "" })
    in
      ()
    end
end
