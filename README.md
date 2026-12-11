# Task 1: Basic Network Sniffer

This is my network sniffer for the CodeAlpha Cybersecurity Internship. It is written in Python with the Scapy library. The program listens to the network, catches packets and prints the main information about each one.

## What it shows

For every IPv4 packet the program prints:

- the time
- source and destination IP
- protocol (TCP, UDP or ICMP)
- packet size
- source and destination ports
- TCP flags (S, SA, A, PA, FA)
- DNS queries
- the payload, if it is readable text

If the payload is not readable (for example encrypted HTTPS data), the program does not print garbage. It prints only the size, like `[binary/encrypted data, 39 bytes]`.

## What you need

1. Python 3
2. Scapy: `pip install scapy`
3. Npcap on Windows (https://npcap.com)
4. Administrator rights on Windows, or root on Linux

## How to run

Normal mode, catches 25 packets of any traffic:

```
python sniffer.py
```

HTTP mode, catches only HTTP (port 80) and DNS (port 53):

```
python sniffer.py --http
```

Other options:

- `--count 50` changes the number of packets (default is 25)
- `--timeout 30` stops the program after 30 seconds (default is 60)

You can stop the program at any time with Ctrl+C.

## Results

### 1. Normal traffic

Most of the packets go to port 443. This is HTTPS, so the data is encrypted and the sniffer cannot read it. The program shows the size of the data instead.

![Normal traffic](sniffer_output1.png)

### 2. Readable traffic inside the local network

Some packets are not encrypted. Here you can see:

- `NOTIFY * HTTP/1.1` from my router (192.168.0.1) to port 1900. It is the UPnP/SSDP protocol, where devices announce themselves in the network.
- `SEARCH BSDP/0.1 ...` from another device in my network.
- a DNS query `_googlecast._tcp.local.` on port 5353 (mDNS). A device is looking for Chromecast devices.

![Local network traffic](sniffer_output2.png)

### 3. HTTP request

To catch a real HTTP request I started the sniffer in HTTP mode and ran `curl http://example.com` in another window.

![HTTP traffic](sniffer_http.png)

Here the whole connection is visible, step by step:

1. `S`, `SA`, `A`: the TCP three-way handshake. My computer says hello (SYN), the server answers (SYN-ACK), and my computer confirms (ACK).
2. `PA` with `GET / HTTP/1.1 Host: example.com`: my request. It is plain text, so anyone in the middle can read it.
3. `PA` with `HTTP/1.1 200 OK`: the answer from the server.
4. `FA` in both directions: the connection is closed.

## What I learned

- HTTP is not encrypted. Anyone who can see the traffic can read the request and the answer. HTTPS fixes this, and that is why port 443 shows only unreadable data.
- Every TCP connection starts with a handshake and ends with FIN packets.
- DNS is used to turn a site name into an IP address.
- A lot of traffic in a home network is just devices talking to each other (SSDP, mDNS).

## Limits

- Only IPv4 packets are shown. IPv6 and ARP packets are skipped.
- The payload is cut to 100 characters to keep the output short.
- The program does not save packets to a file.

## Warning

Use this tool only in your own network or where you have permission. Capturing other people's traffic without permission is illegal. All screenshots here are from my own home network.