(* demo.sml - RFC 6455 opening handshake and frame codec, all in memory (no
   sockets). Deterministic: identical output on every run and both
   compilers. *)

structure H = WsHandshake
structure F = WsFrame

fun hex s =
  String.concat
    (map (fn c => StringCvt.padLeft #"0" 2 (Int.fmt StringCvt.HEX (Char.ord c)))
         (String.explode s))

val () = print "Opening handshake (RFC 6455 4.2.2 test vector):\n"
val key = "dGhlIHNhbXBsZSBub25jZQ=="
val () = print ("  Sec-WebSocket-Key:    " ^ key ^ "\n")
val () = print ("  Sec-WebSocket-Accept: " ^ H.acceptKey key ^ "\n")
val () = print "  Response headers:\n"
val () =
  List.app (fn (k, v) => print ("    " ^ k ^ ": " ^ v ^ "\n")) (H.responseHeaders key)

val () = print "\nServer text frame, encoded then decoded:\n"
val f1 = { fin = true, opcode = F.Text, payload = "Hello" }
val enc1 = F.encode f1
val () = print ("  encoded (hex):   " ^ hex enc1 ^ "\n")
val (dec1, rest1) = valOf (F.decode enc1)
val () = print ("  decoded payload: " ^ #payload dec1 ^ "\n")
val () = print ("  leftover bytes:  " ^ Int.toString (String.size rest1) ^ "\n")

val () = print "\nMasked client frame, encoded then decoded back to plaintext:\n"
val maskKey = String.implode (map Char.chr [0, 1, 2, 3])
val encM = F.encodeMasked { maskKey = maskKey, frame = f1 }
val () = print ("  encoded (hex):     " ^ hex encM ^ "\n")
val (decM, _) = valOf (F.decode encM)
val () = print ("  unmasked payload:  " ^ #payload decM ^ "\n")

val () = print "\nExtended payload-length forms (7 / 7+16 / 7+64 bit):\n"
val () =
  List.app
    (fn n =>
       let
         val payload = CharVector.tabulate (n, fn i => Char.chr (65 + i mod 26))
         val enc = F.encode { fin = true, opcode = F.Binary, payload = payload }
         val headerLen = String.size enc - n
       in
         print ("  payload " ^ StringCvt.padLeft #" " 6 (Int.toString n)
                ^ " bytes -> " ^ Int.toString headerLen ^ "-byte header\n")
       end)
    [10, 300, 70000]

val () = print "\nFragmented message reassembly:\n"
val frames =
  [ { fin = false, opcode = F.Text, payload = "Hel" }
  , { fin = false, opcode = F.Continuation, payload = "lo, " }
  , { fin = true,  opcode = F.Continuation, payload = "world" } ]
val (msgOp, body) = valOf (F.reassemble frames)
val () =
  print ("  opcode = " ^ Int.toString (F.opcodeToInt msgOp) ^ ", body = \"" ^ body ^ "\"\n")
