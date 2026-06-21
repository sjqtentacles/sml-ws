(* handshake.sml -- RFC 6455 4.2.2 opening handshake. *)

structure WsHandshake :> WS_HANDSHAKE =
struct
  val guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

  fun acceptKey key = Base64.encode (Sha1.digest (key ^ guid))

  fun responseHeaders key =
    [ ("Upgrade", "websocket")
    , ("Connection", "Upgrade")
    , ("Sec-WebSocket-Accept", acceptKey key) ]
end
