# PeerFileSharing

This project allows peers to send messages and files across a local network. Initially, I wrote the program in C++ for a networking class at WSU. I had Claude help me with making the messages more beautiful and adding some quality-of-life updates (transfer statistics, text colors, etc.). Little of the actual core functionality was written by an AI.

I picked the project up again in December of 2026 to learn Rust. All the Rust code was written fully by hand. It's funny that I need to specify that now; programming has changed so much. I'm sure Claude could one-shot the Rust version, but I wanted to learn the language, and doing it by hand reminded me of the joy programming used to give me. Finding solutions yourself gives you a satisfaction that is not possible when someone else (Claude) does the work for you.

The Rust implementation uses threads and networking concepts to establish peer-to-peer connections with the use of an initial discovery server. It was quite fun seeing the differences between Rust and C++. I appreciate the heavy emphasis on type safety and error checking, and ownership as the basis of memory management is elegant and intuitive.

[Watch the C++ implementation on YouTube.](https://www.youtube.com/watch?v=KLlXYoRJ2I8)

## Using the Rust implementation

Run these commands from the `rust` folder.

Start the server. By default, it runs on port 6767.

```
cargo run --bin server
```

Run a client on the same computer as the server:

```
cargo run --bin client
```

Run a client on a different computer from the server, using the server's private IP address given by DHCP and its port:

```
cargo run --bin client -- <server_ip>:6767
```

For example:

```
cargo run --bin client -- 192.168.68.6:6767
```

### Commands

Type these into a running client:

| Command | What it does |
| --- | --- |
| `list` | Get a list of connected clients from the server. |
| `connect <user_id>` | Ask to connect to a client. |
| `accept <user_id>` | Accept a connection request from a peer. |
| `upload <path>` | Send a file to the peer you're connected to. |

## What's next

There is more work to do here, but the proof of concept is done: P2P file transfer!! Next up is better error handling, a more usable CLI, and a GUI if I'm feeling crazy.
