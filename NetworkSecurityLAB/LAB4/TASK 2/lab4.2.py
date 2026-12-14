import socket, zlib, re

#Fixed values extracted from the pcap
challenge     = bytes.fromhex("32551b06")
cmd_cipher    = bytes.fromhex("985ce5b5756b9fa6bd341c")
status_cipher = bytes.fromhex("995ce5b5756b9f12b643ba")
counter_used  = 847                      #counter_read(846) + 1
counter_le    = counter_used.to_bytes(2, "little")
opcode        = 0x01                     

#XORs to recover the key
key_status    = status_cipher[0] ^ 0x00
key_counter   = bytes(a ^ b for a, b in zip(cmd_cipher[1:3], counter_le))
key_challenge = bytes(a ^ b for a, b in zip(cmd_cipher[3:7], challenge))
plain7 = bytes([opcode]) + counter_le + challenge  # plaintext frame without CRC
crc    = zlib.crc32(plain7).to_bytes(4, "little")
key_crc = bytes(a ^ b for a, b in zip(cmd_cipher[7:11], crc))

KEY = bytes([key_status]) + key_counter + key_challenge + key_crc  # reassemble the 11-byte key
print("KEY =", KEY.hex())

#TCP bridge on port 9101
counter = 851  #max value seen in the pcap
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  #allow quick restarts
srv.bind(("0.0.0.0", 9101)); srv.listen(5)

while True:
    conn, _ = srv.accept()
    f = conn.makefile("rw")  #text-mode reader/writer on the connection
    #Last line is the hex challenge (8 hex chars = 4 bytes)
    chal = bytes.fromhex(re.search(r"([0-9a-fA-F]{8})$", f.readline()).group(1))
    counter += 1
    pt = bytes([0x01]) + counter.to_bytes(2, "little") + chal  
    pt += zlib.crc32(pt).to_bytes(4, "little")  #append little-endian CRC32
    frame = bytes(a ^ b for a, b in zip(pt, KEY))  #encrypt with the recovered key
    f.write(f"WRITE 0x002d {frame.hex()}\n"); f.flush()
    print("status:", f.readline().strip())
    conn.close()
