(* handshake.sig

   RFC 6455 4.2.2 opening-handshake helpers. The server computes
   Sec-WebSocket-Accept from the client's Sec-WebSocket-Key:

     accept = base64(sha1(key ^ "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))

   Pure: no sockets. `acceptKey` is the core primitive; `responseHeaders`
   builds the 101 Switching Protocols header set. *)

signature WS_HANDSHAKE =
sig
  val guid : string   (* the RFC 6455 magic GUID *)

  (* Compute Sec-WebSocket-Accept for a given Sec-WebSocket-Key. *)
  val acceptKey : string -> string

  (* Given the client key, the 101 response headers (as name/value pairs). *)
  val responseHeaders : string -> (string * string) list
end
