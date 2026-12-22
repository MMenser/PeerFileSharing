# PeerFileSharing

This project allows peers to send messages and files across a local network. Initially, I wrote the program in C++ for a networking class at WSU. I had Claude help me with making the messages more beautiful and adding some quality-of-life updates (transfer statistics, text colors, etc.). Little of the actual core functionality was written by an AI.

I picked the project up again in December of 2026 to learn Rust. All the Rust code was written fully by hand. It's funny that I need to specify that now; programming has changed so much. I'm sure Claude could one-shot the Rust version, but I needed to learn the language, and doing it by hand reminded me of the joy programming used to give me. Crafting solutions yourself, refining your code like you're in a high-school English class revising a draft: it gives you a satisfaction that is not possible when someone else (Claude) does the work for you.

The Rust implementation uses threads and networking concepts to establish peer-to-peer connections with the use of an initial discovery server. It was quite fun seeing the differences between Rust and C++. I appreciate the heavy emphasis on type safety and error checking, and ownership as the basis of memory management is elegant and intuitive.
