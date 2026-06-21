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
    in
      ()
    end
end
