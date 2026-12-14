The token was retrieved entirely using Wireshark, without Python scripts.

Filters used:

    Identify TLS ClientHello messages:

      - tls.handshake.type == 1

    Identify the reference domain bde580.syncbridge.example and extract its JA4 fingerprint:

      - t13d1516h2_8daaf6152771_9829734ff3cf

    Find all connections sharing the same JA4 fingerprint:

      - tls.handshake.ja4 == "t13d1516h2_8daaf6152771_9829734ff3cf"

The token was reconstructed by concatenating the first hexadecimal characters of the SNI fields in chronological order.
