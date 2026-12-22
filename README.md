
# DNS Server — Python

A minimal DNS server implemented in Python to explore DNS internals, binary protocols, and network programming using UDP sockets.

## Features

- DNS packet parsing and serialization
- DNS header and flag manipulation
- Domain name encoding and compression pointer decoding
- Question and resource record parsing
- Query forwarding to an upstream DNS resolver
- Experimental multi-question handling

## Getting Started

```sh
python3 app/main.py --resolver 8.8.8.8:53
```

The server listens on `127.0.0.1:2053`.

Test it using:

```sh
dig @127.0.0.1 -p 2053 example.com
```

## Project Status

An educational implementation focused on understanding the DNS wire format and query forwarding. It is not a production-ready DNS resolver.

## Acknowledgments

Developed as part of the [Build Your Own DNS Server](https://codecrafters.io/challenges/dns-server) challenge by CodeCrafters.
