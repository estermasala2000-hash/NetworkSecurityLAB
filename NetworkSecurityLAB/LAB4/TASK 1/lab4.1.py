import struct
import uuid
from scapy.all import rdpcap
from scapy.layers.bluetooth import ATT_Hdr
from scapy.layers.bluetooth4LE import BTLE

PCAP = "file-export-specified-files.pcap"  #capture to analyze
AA = 0xda0e3cb8  #BLE access address of the target connection
UUID_LE = uuid.UUID("6e400001-b5a3-f393-e0a9-e50e24dc4179").bytes[::-1]  #target UUID in little-endian

handle = None  #value handle discovered from the characteristic declaration
chunks = {}  #sequence number -> decoded text chunk

for pkt in rdpcap(PCAP):
  #Keep only ATT packets from the target BLE connection
  if pkt.haslayer(BTLE) and pkt[BTLE].access_addr == AA and pkt.haslayer(ATT_Hdr):
    att = pkt[ATT_Hdr]
    raw = bytes(att.payload)

    #0x09 = Read By Type Response: find the UUID to get the value handle
    if att.opcode == 0x09 and len(raw) >= 1 and raw[0] == 21:
      for i in range(1, len(raw), 21):
        entry = raw[i : i + 21]  #one 21-byte entry
        #entry layout: declaration handle (2) + properties (1) + value handle (2) + UUID (16)
        if len(entry) == 21 and entry[5:21] == UUID_LE:
          handle = struct.unpack("<H", entry[3:5])[0]

    #0x1b = Handle Value Notification: extract sequence + text
    elif att.opcode == 0x1B:
      h = struct.unpack("<H", raw[:2])[0]  #attribute handle
      if handle is not None and h == handle:
        seq = struct.unpack("<H", raw[2:4])[0]  #sequence number
        chunks[seq] = raw[4:].decode("utf-8", errors="replace")  #text fragment

#Reassemble the fragments in sequence order
print("".join(chunks[k] for k in sorted(chunks)))
