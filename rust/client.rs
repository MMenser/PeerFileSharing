use std::net::Shutdown::Both;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::fs;
use std::io::{BufReader, BufRead, Write, stdin};
use std::thread;
use std::fmt;
use std::sync::{Arc, Mutex};

pub struct Client {
    server_stream: TcpStream,
    peer_stream: Arc<Mutex<Option<TcpStream>>>,
    username: String,
    ip_address: Ipv4Addr,
    port: u16,
}

impl Client {
    pub fn new() -> Self {
        let server_stream = TcpStream::connect("127.0.0.1:6969").expect("Couldn't connect to the server.");
        let mut reader = BufReader::new(&server_stream);
        let mut socket_address = String::new();
        let _  = reader.read_line(&mut socket_address);
        let addr: SocketAddrV4 = socket_address.trim().parse().expect("Server didn't send IPv4 with port.");

        fs::remove_dir_all("files").expect("Failed to remove files from /files.");
        fs::create_dir("files").expect("Couldn't create file folder.");
        Client {server_stream, peer_stream: Arc::new(Mutex::new(None)), username: "mason".to_string(), ip_address: *addr.ip(), port: addr.port() }
    }

    pub fn talk(&self) {
        let server_stream_cpy = self.server_stream.try_clone().expect("Could not clone client's TCP stream.");
        let peer_stream_cpy = Arc::clone(&self.peer_stream);
        Client::read_from_server(server_stream_cpy, peer_stream_cpy);

        // Writer thread
        let mut input = String::new();
        while stdin().read_line(&mut input).expect("Failed to read line") > 0 {
            let words: Vec<&str> = input.split_whitespace().collect();
            if words.len() > 0 && words.as_slice()[0] == "connect" {
                let peer_listener = TcpListener::bind("0.0.0.0:0").unwrap();
                let peer_stream_cpy = Arc::clone(&self.peer_stream);
                let peer_port = peer_listener.local_addr().expect("Couldn't create peer listener.").port();
                let listener_server_stream_cpy = self.server_stream.try_clone().expect("Could not clone client's TCP stream.");
                thread::spawn(move || { // Thread to listen for a connection to the peer stream
                    if let Ok ((stream, addr)) = peer_listener.accept() {
                        println!("Accepted connection from {addr}");
                        let reader_copy = stream.try_clone().expect("Couldn't clone peer stream.");
                        listener_server_stream_cpy.shutdown(Both).expect("Couldn't shutdown server stream.");
                        *peer_stream_cpy.lock().unwrap() = Some(stream);
                        Client::read_from_peer(reader_copy);

                    }

                });
                let _ = writeln!(&self.server_stream, "{} {peer_port}", input.trim()); 
            }
            else {
                if let Some(stream) = &*self.peer_stream.lock().unwrap() {  // Write to peer if connected, otherwise write to server
                    let _ = writeln!(&*stream, "{}", input.trim());
                }
                else {
                    let _ = writeln!(&self.server_stream, "{}", input.trim());
                }
                 
            }
            
            input.clear();
        }      
    }

    pub fn read_from_peer(peer_stream: TcpStream) {
        let mut reader = BufReader::new(&peer_stream);
        let mut command = String::new();

        while reader.read_line(&mut command).unwrap_or(0) > 0 {
            print!("From peer: {command}");
            command.clear();
        }
        println!("Peer stream has closed.");
    }

    pub fn read_from_server(cloned_server_stream: TcpStream, cloned_peer_stream: Arc<Mutex<Option<TcpStream>>>) {
        // Reader thread
        thread::spawn( move || {
            let mut reader = BufReader::new(&cloned_server_stream);
            let mut command = String::new();

            while reader.read_line(&mut command).unwrap_or(0) > 0 {
                let words: Vec<&str> = command.split_whitespace().collect();
                match words.as_slice() {
                    ["peer", ip, port] => {
                        println!("Entered accept loop.");
                        let peer_address = format!("{ip}:{port}");
                        let peer_stream = TcpStream::connect(peer_address).expect("Couldn't connect to the server.");
                        let reader_copy = peer_stream.try_clone().expect("Couldn't clone peer stream.");
                        *cloned_peer_stream.lock().unwrap() = Some(peer_stream);
                        Client::read_from_peer(reader_copy);
                    }
                    _ => {
                        print!("From server: {command}");
                    }
                }
                command.clear();
            }
            println!("Server stream has closed.");
        });
    }   

    pub fn get_username(&self) -> &str {
        &self.username  // without the & here, whoever calls the function would take ownership of the string
    }

    pub fn get_ip(&self) -> Ipv4Addr {
        self.ip_address
    }

    pub fn get_port(&self) -> u16 {
        self.port
    }
}

impl fmt::Display for Client {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{} @ {}:{}", self.username, self.ip_address, self.port)
    }
}

fn main() {
    let client = Client::new();
    let ip = client.get_ip();
    let port = client.get_port();
    println!("IP: {ip}\nPort: {port}");
    client.talk();
}