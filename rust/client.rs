use std::net::Shutdown::Both;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::fs::{File};
use std::io::{BufRead, BufReader, Read, Write, stdin};
use std::thread;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::env;

pub struct Client {
    server_stream: TcpStream,
    peer_stream: Arc<Mutex<Option<TcpStream>>>,
    username: String,
    ip_address: Ipv4Addr,
    port: u16,
}

impl Client {
    pub fn new(server_ip: String) -> Self {
        println!("Connecting to server at {server_ip}");
        let server_stream = TcpStream::connect(server_ip).expect("Couldn't connect to the server.");
        let mut reader = BufReader::new(&server_stream);
        let mut socket_address = String::new();
        let _  = reader.read_line(&mut socket_address);
        let addr: SocketAddrV4 = socket_address.trim().parse().expect("Server didn't send IPv4 with port.");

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
            else if words.len() > 0 && words.as_slice()[0] == "upload" && let Some(stream) = &*self.peer_stream.lock().unwrap() {
                let path = words.as_slice()[1];
                let mut file = File::open(path).expect("Failed to open file.");
                let metadata = file.metadata().expect("Failed to get metadata about the file.");
                let mut file_size = metadata.len();
                let _ = writeln!(&*stream, "file {path} {file_size}");

                let mut chunk: [u8; 8192] = [0; 8192];

                while file_size != 0 {
                    let chunk_size_usize = file.read(&mut chunk).expect("Failed to read chunk from file.");
                    let chunk_size:u64 = chunk_size_usize.try_into().expect("Failed to convert chunk usize into u64.");
                    println!("Writing {chunk_size} bytes...");
                    (&*stream).write_all(&chunk[..chunk_size_usize]).expect("Failed to write to the peer."); // Only send the bytes that were just read
                    file_size -= chunk_size;
                }
                println!("File finished uploading to peer!");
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
            let words: Vec<&str> = command.split_whitespace().collect();
            match words.as_slice() {
                ["file", path, size] => {
                    let mut size: u64 = size.parse().expect("Couldn't parse file size into integer.");
                    println!("Recieving {path} of size {size} from peer.");

                    let mut path_segments: Vec<&str> = path.split("\\").collect();
                    let file_name = path_segments.pop().expect("Could not pop file name.");
                    let path = format!("downloads/{}", file_name.to_string());

                    let mut created_file = File::create(path).expect("Couldn't create new file.");
                    while size != 0 {
                        let mut file_chunk: [u8; 1] = [0];
                        let chunk_size_usize = reader.read(&mut file_chunk).unwrap();
                        let chunk_size:u64 = chunk_size_usize.try_into().expect("Couldn't convert chunk size to u64.");
                        created_file.write_all(&file_chunk).expect("Failed to write bytes into file.");
                        size -= chunk_size;
                    }
                    println!("File finished transferring.");
                }
                _ => {
                    print!("From peer: {command}");
                }
            }
            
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
                        let peer_address = format!("{ip}:{port}");
                        println!("Attempting to connect to {peer_address}.");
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
    let args: Vec<String> = env::args().collect();
    let server_ip: String;
    if args.len() > 1 { // args[0] is the program's path
        server_ip = args[1].to_string();
    }
    else {
        server_ip = "127.0.0.1:6767".to_string();
    }

    let client = Client::new(server_ip);
    let ip = client.get_ip();
    let port = client.get_port();
    println!("IP: {ip}\nPort: {port}");
    client.talk();
}