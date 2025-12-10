# P2P File Sharing

To run the server - 
g++ -o server main.cpp
./server

To run the client - 
g++ -o client Client.cpp -lssl -lcrypto
./client <username>

To faciliate LAN transfer. If you're just testing on one computer, you don't need to do this.
The computer running the server must open port 4000 and 3490 to TCP communication. 
Depending on OS, these steps look differently. An LLM is a great resource to guide you through this process.
These are the steps I had to run for WSL. 

# Get your WSL IP address first
wsl hostname -I

# Forward port 3490 (server) from Windows to WSL
netsh interface portproxy add v4tov4 listenport=3490 listenaddress=0.0.0.0 connectport=3490 connectaddress=[WSL_IP]

# Forward port 4000 (peer connections)
netsh interface portproxy add v4tov4 listenport=4000 listenaddress=0.0.0.0 connectport=4000 connectaddress=[WSL_IP]

# View your port forwarding rules
netsh interface portproxy show all

# To delete later if needed:
# netsh interface portproxy delete v4tov4 listenport=3490 listenaddress=0.0.0.0

# Allow port 3490
New-NetFirewallRule -DisplayName "WSL Server Port 3490" -Direction Inbound -LocalPort 3490 -Protocol TCP -Action Allow

# Allow port 4000
New-NetFirewallRule -DisplayName "WSL Peer Port 4000" -Direction Inbound -LocalPort 4000 -Protocol TCP -Action Allow