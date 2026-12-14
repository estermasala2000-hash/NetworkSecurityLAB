
Convert the capture into Hashcat format:

  - hcxpcapngtool -o cap3-1.22000 capture-3-1.pcap

Perform a Hashcat mask attack using the known password pattern (Acme followed by six digits):

  - hashcat -m 22000 -a 3 cap3-1.22000 'Acme?d?d?d?d?d?d'

Add the recovered passwords in Wireshark under Preferences → Protocols → IEEE 802.11 → Decryption Keys, using wpa-pwd and the format password:SSID.

Filter HTTP requests:

   - http.request

Inspect the text/plain field in the relevant frame to retrieve the flag.
