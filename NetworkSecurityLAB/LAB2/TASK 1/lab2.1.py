
import re
import subprocess

TSHARK = "/opt/homebrew/bin/tshark"
SEP = "\t"

# Fingerprint filter: only SYN packets matching the challenge parameters
FILTER = (
    "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.ttl==63 && "
    "tcp.window_size_value==65535 && tcp.options.mss_val==1400 && "
    "tcp.options.wscale.shift==2 && "
    "tcp.options.timestamp.tsval > 1600000000"
)

 #Run tshark on the capture and return its output lines."""
def tshark_lines(display_filter, *fields):
    cmd = [TSHARK, "-r", "capture-3.1.pcap", "-Y", display_filter,
           "-T", "fields", "-E", f"separator={SEP}"]
    for field in fields:
        cmd += ["-e", field]
    return subprocess.run(cmd, capture_output=True, text=True).stdout.splitlines()


#Map each matching stream to the first timestamp value seen
streams, seen = {}, set()
for line in tshark_lines(FILTER, "tcp.stream", "tcp.options.timestamp.tsval"):
    fields = line.split(SEP)
    if len(fields) >= 2 and fields[1] not in seen:
        seen.add(fields[1])
        streams[fields[0]] = fields[1]

#Collect the X-Trace headers of every matching stream
xtraces = set()
for stream_id in streams:
    request_lines = tshark_lines(f"tcp.stream=={stream_id}", "http.request.line")
    for line in request_lines:
        match = re.search(r"X-Trace:\s*([0-9]+)-([0-9a-f]+)", line)
        if match:
            xtraces.add((int(match.group(1)), match.group(2)))

flag = "".join(suffix for _, suffix in sorted(xtraces))
print(f"netsec{{{flag}}}")
